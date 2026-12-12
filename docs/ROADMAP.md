# SentryWatch v2 — Roadmap

**Status:** draft for review. Nothing here has been built yet.
**Goal:** turn SentryWatch into a small IDS project that shows real understanding of network detection, and that one person can finish in about 8–12 weeks part-time.

---

## 1. The one-sentence pitch (what this is building toward)

> "I built a network IDS, set up a reproducible attack lab to measure it, found that its rules mostly fired on normal traffic, redesigned detection to track behaviour over time, made automatic blocking safe against spoofing, and compared the result with Suricata on the same traffic. Here are the numbers."

Every phase below exists to make one part of that sentence true and backed by evidence. If a piece of work doesn't serve it, it's out of scope.

## 2. Who it's aimed at

Assumed target roles: **junior SOC analyst, detection engineer, or security-minded software engineer**. (Decision D1 below: tell me if that's wrong, because it shifts the emphasis.)

What those reviewers check, and where this plan shows it:

| What a reviewer looks for | Where the project shows it |
|---|---|
| Understands TCP/IP and what attacks look like on the network | Behaviour-based detectors (Phase 3), notes on each detection (`DETECTIONS.md`) |
| Can write detections that aren't noisy | Before/after false-alarm numbers (Phases 2 → 3 → 4) |
| Tests and measures instead of guessing | Labelled lab dataset, evaluation script, checks in CI (Phases 2, 7) |
| Knows evasion and their own blind spots | "Known evasions" per detection, a slow-scan test that's *expected* to be missed |
| Understands that automatic responses can be used against you | Anti-spoofing blocking rules, allowlist, block expiry (Phase 5) |
| Uses the shared vocabulary | MITRE ATT&CK technique IDs on every detection |
| Knows the industry tools | Suricata comparison on the same traffic (Phase 6) |
| Knows how sensors are deployed, with least privilege | Demo setup for any platform plus a Linux sensor setup with only the permissions it needs (Phase 7a) |
| Communicates clearly | README results table, short write-ups, 3-minute demo |

The research I found agrees: reviewers skim, prefer hands-on proof to claims, and value ATT&CK mapping and documented detection logic ([TryHackMe portfolio guide](https://tryhackme.com/resources/blog/how-to-build-a-cyber-security-portfolio-that-gets-you-hired-in-2027)). Treat that as practitioner opinion, not survey data.

## 3. Where the project stands today (baseline audit)

Strengths to keep: a clean FastAPI/SQLAlchemy structure, JWT auth on every non-auth route, 196 tests, a separate writer thread with batching, a working React dashboard, and a lab guide.

Problems this plan fixes, ordered by how much they undermine the project's credibility:

| # | Problem | Where | Why it matters |
|---|---|---|---|
| P1 | Every packet is judged on its own, with no counting over time. "SYN Scan" flags every connection opening, "SSH Brute Force" flags every packet to port 22, "Ping Sweep" flags every ping | `services/matcher.py`, `signatures/default.json` | Detects almost nothing correctly; the first thing an experienced reviewer notices |
| P2 | "Critical" regex rules (`SELECT.*FROM`, `$(...)`, `on\w+=`) match ordinary traffic on any TCP port | `default.json` | False alarms, which then trigger P3 |
| P3 | Automatic blocking is **on by default** and fires on single-packet regex matches, with no allowlist and no expiry | `config.py:58`, `detector.py:236` | Easy to get legitimate users blocked; a spoofed packet can get a victim's IP blocked |
| P4 | `ufw deny from IP` *appends* the rule. UFW applies the first rule that matches, so an earlier `allow 22` still lets the "blocked" IP in | `services/firewall.py` | Blocking silently doesn't work on a typical server. Should be `ufw insert 1 deny from IP` |
| P5 | When the packet queue is full, packets are dropped without being counted | `detector.py` (`except queue.Full: pass`) | The IDS can be blind without knowing it. "How do you know your sensor is working?" is a standard interview question |
| P6 | All traffic from the local machine is dropped | `detector.py` (`_local_ips`) | No detection of anything leaving the machine (e.g. a reverse shell calling out). Fine if documented as a deliberate choice, a gap if not |
| P7 | No way to replay recorded traffic, so nothing can be measured or reproduced, and nothing can run on Windows | `services/sniffer.py` | Blocks the whole evaluation story |
| P8 | Default `SECRET_KEY = "change-me…"` is accepted; CORS allows `*` | `core/config.py` | Small, but a security tool with insecure defaults is a bad look |
| P9 | README says to clone `Cyberkid-30/IDS-project`; history shows 44 commits by Cyberkid-30, 9 by you | `README.md`, git log | You must be able to say clearly what you built (see D4) |
| P10 | 3 of 195 tests fail. Commit `09bc637` changed TCP flag matching to require an exact match, but the tests and the function's docstring still expect "these flags must be present" | `services/matcher.py`, `tests/test_services/test_matcher.py` | A red test suite in the repo's latest commit. Baseline left unchanged on purpose; resolved in Phase 3, which replaces the flag-based scan rule |
| P11 | README says `/auth/register` needs no login; the code requires an authenticated user (which is the safer behaviour) | `README.md`, `api/routes/auth.py` | Docs that disagree with the code. Fix the README, not the code |
| P12 | Python 3.13 warns about invalid escape sequences in docstrings; Pydantic warns about the class-based `Config` it has deprecated | `utils/regex_utils.py`, `schemas/*.py` | Minor cleanup; becomes an error in future Python/Pydantic versions |

## 4. Design decisions (and why)

These are the decisions most likely to come up in an interview, so each has a reason you can repeat.

1. **Detection runs on packet timestamps, not the system clock.** Time windows ("20 ports in 10 seconds") use the time recorded in each packet. Replaying a recording then gives exactly the same results as live capture, which is what makes testing and evaluation possible.
2. **Separate the detection logic from everything else.** A new `detection/` package takes parsed packets in and returns `Detection` results out, with no database, no threads and no firewall calls. The engine handles saving and responding. The evaluation script and unit tests call the detection logic directly: fast, deterministic, and no Linux needed.
3. **Two kinds of detector behind one interface:**
   - *Content* detectors: the existing regex rules, now limited to the ports and traffic direction they make sense for.
   - *Behaviour (threshold)* detectors: per-source state over a sliding time window (distinct ports, distinct hosts, connection attempts, unanswered SYNs).
4. **Track connections in a size-limited table.** Key: (src, dst, sport, dport, proto). Store: handshake state, first/last seen, bytes each way. When the table is full, evict the least-recently-used entry and count evictions. *Why:* an attacker can flood an IDS with fake connections to exhaust its memory. Saying "my state is capped and I count evictions" shows you've thought about that.
5. **Only block on evidence that can't be spoofed.** A SYN scan is just SYN packets, and the sender's address is trivially faked (`nmap -D` decoys). Brute force and payload attacks need a completed TCP handshake, which a spoofer can't easily fake. Rule: **automatic blocking is only allowed for detections on established connections**, plus allowlist, expiry and a rate cap. This is probably the strongest single talking point in the project.
6. **Alert once per incident, not once per packet.** Behaviour detectors raise one alert per (detector, source) and then stay quiet for a set period, updating a counter instead of creating new rows. That reduces alert fatigue, which is a core SOC concept.
7. **Store evidence on every alert.** For example: `{"distinct_ports": 47, "window_s": 10, "sample_ports": [...]}`. An analyst can then check the alert without opening a packet capture.
8. **Measure against episodes, not packets.** Ground truth is a list of *attack episodes* (source IP, ATT&CK technique, start, end). An episode is a true positive if a matching alert fires inside it; an alert that matches no episode is a false positive; an episode with no alert is a false negative. Also report **time to detect**. This is simple, defensible, and close to how SOC teams actually judge detections.
9. **Build your own lab dataset rather than relying on CIC-IDS2017.** CIC-IDS2017 is about 50 GB ([COMIDDS](https://fkie-cad.github.io/COMIDDS/content/datasets/cic_ids2017)), and published studies found that more than 20% of its traffic was mis-constructed or mislabelled ([Engelen et al., 2021](https://lirias.kuleuven.be/retrieve/713070); [Lanvin et al., 2022](https://hal.archives-ouvertes.fr/hal-03775466)). A small lab you can rebuild with one command, where you know exactly when each attack happened, is more trustworthy and more impressive. CIC-IDS2017 stays an optional extra (see 7.3), and knowing about its flaws is itself a talking point.

### Explicitly out of scope (and why that's a reasoned choice, not a gap)

| Not building | Reason |
|---|---|
| Machine-learning anomaly detection | Large scope, hard to evaluate honestly, and reviewers are wary of the many "99% accuracy on CIC-IDS2017" projects. Rule-based detection with honest numbers stands out more |
| Parsing Suricata/Snort rule syntax | A big parsing project that adds little understanding |
| TLS decryption, inline blocking (IPS mode), multiple sensors | Each is a project of its own |
| Rewriting the engine in Go or Rust | Measure and *state* the throughput instead (Phase 6) |
| Full TCP stream reassembly | A cheap partial version is a stretch goal (Phase 4) |
| Separating privileges (capture process vs. unprivileged API) | Valuable but a large refactor. Phase 7a gets part of the benefit cheaply (ordinary user, only the needed permissions); full separation is documented as the next step |
| Major dashboard redesign | The dashboard isn't what's being judged; small additions only |

## 5. Target architecture

```
           live: Scapy sniff()         offline: PcapReader(file)
                    \                       /
                     └──► packet source ◄──┘        (same parse step for both)
                               │  ParsedPacket (timestamp = packet time)
                               ▼
                    ┌───────── detection core (pure, no I/O) ─────────┐
                    │  ConnectionTable (capped, LRU, counts evictions)│
                    │        │                                        │
                    │  ┌─────┴──────────┐   ┌──────────────────────┐  │
                    │  │ Content rules  │   │ Behaviour detectors  │  │
                    │  │ (port/direction│   │ PortScan, HostSweep, │  │
                    │  │  scoped regex) │   │ BruteForce, SynFlood?│  │
                    │  └─────┬──────────┘   └──────────┬───────────┘  │
                    │        └──────► Detection ◄──────┘              │
                    │   (detector, ATT&CK id, src, dst, evidence,     │
                    │    established: bool, timestamp)                │
                    └───────────────────────┬─────────────────────────┘
                                            │
              ┌─────────────────────────────┼────────────────────────────┐
              ▼                             ▼                            ▼
     AlertManager (DB,             ResponsePolicy                 Eval harness
     one alert per incident)       (alert-only default; block    (episodes → TP/FP/FN,
                                   only if established, not      time-to-detect,
                                   allowlisted; TTL; rate cap;   per-technique table)
                                   ufw insert 1)
```

## 6. Phased plan

Each phase ends in a **working, committed, demonstrable state**, so you can stop after any milestone and still have something coherent to show. Work on a branch per phase and merge through a PR to `main`; a tidy PR history is itself a portfolio signal.

Hour estimates assume intermediate Python and about 10 hours a week. They're ranges, not promises.

---

### Phase 0 — Setup and sanity check (4–6 h)

- Get the backend running locally; run the 196 tests and record which pass.
- Confirm Scapy can *read* `.pcap` files on Windows without Npcap installed (it should; reading doesn't need capture drivers). If it can't, do development in WSL2.
- Install Docker Desktop (with the WSL2 backend), needed for the lab and for Suricata.
- Fix the README clone URL. Add a short "Project history" note (see D4).
- Write the first entries in an engineering log (`docs/LOG.md`): one dated line per decision or discovery. This costs about 2 minutes a day and becomes your interview preparation.

**Done when:** tests run, Docker works, and the problems table above is filed as GitHub issues (one per P-number). The issues double as a public to-do list.

---

### Phase 1 — Separate detection logic and add offline replay (10–14 h)

- Move `_parse_packet` out of `PacketSniffer` into a shared parse function used by both live capture and file replay.
- Create the `app/detection/` package: `Detection` dataclass, `Detector` interface, and wrap the existing `SignatureMatcher` as a content detector **without changing its behaviour yet**. Today's behaviour is the baseline to measure against.
- Add an offline replay path: `python -m app.cli replay <file.pcap> [--db | --json out.jsonl]`, using `PcapReader` to stream large files without loading them into memory. It processes packets in order and doesn't drop any.
- Count dropped packets when the queue is full (fixes P5) and show the count in `/system/status` and on the dashboard.
- Tests: synthetic packets built with Scapy go through the detection core, and give identical results whether run directly or through replay.

**Concepts shown:** testable architecture, deterministic replay, knowing when your sensor is blind.
**Done when:** `replay` on any pcap writes detections, on Windows, with no root access.

---

### Phase 2 — Reproducible attack lab and evaluation harness (14–20 h) ⚠ riskiest phase

**Lab (`lab/docker-compose.yml`):**
- `victim`: Ubuntu with `openssh-server`, `vsftpd`, and a deliberately simple web app (a ~40-line Flask app with a search box and a login form) so attacks have something to hit.
- `capture`: shares the victim's network (`network_mode: service:victim`) and runs `tcpdump -w /pcaps/run.pcap`, which records exactly what the victim sees.
- `attacker`: Debian with `nmap`, `hydra`, `curl`, `sqlmap`.
- `benign`: generates normal traffic, **including traffic deliberately designed to look suspicious**:
  - successful SSH logins (a few, spaced out)
  - an admin-style ping of a few hosts
  - normal web browsing, including a search for *"select from the menu"*
  - a `curl` request that includes `Authorization: Basic`
  - a connection to a few ports in a normal way (e.g. a health check)

  Designing benign traffic that's meant to cause false alarms is the point: it shows you understand where false positives come from.

**Scenario runner (`lab/run_scenarios.py`):** runs each attack in turn, records its start and end time and source IP, and writes `labels.csv`:
```
episode_id,technique,attck_id,src_ip,start_ts,end_ts,notes
1,port_scan_syn,T1046,172.28.0.10,...,...,nmap -sS top-1000
2,port_scan_slow,T1046,172.28.0.10,...,...,nmap -sS -T1 (EXPECTED MISS)
3,host_sweep,T1018,172.28.0.10,...
4,ssh_bruteforce,T1110.001,172.28.0.10,...,...,hydra 4 threads
5,ftp_bruteforce,T1110.001,...
6,sqli,T1190,...,...,sqlmap --level 1
7,cmd_injection,T1190 / T1059.004,...
8,dir_traversal,T1190,...
```
About 15–20 minutes of mixed traffic gives a recording of a few MB, small enough to commit to the repo.

**Evaluation script (`eval/evaluate.py`):** replay → detections → match against episodes → write `eval/results/<date>.md` with:
- per-technique table: episodes, detected, missed, false alarms, median time to detect
- overall precision and recall
- false alarms grouped by detector (this shows *which* rule is noisy)
- packets per second achieved (throughput)

**Run it on today's unchanged engine and commit the result as the baseline.** These are the "before" numbers. They'll probably look bad, and that's what makes the "after" numbers meaningful.

**Concepts shown:** ground truth, precision/recall, reproducible experiments, designing tests to provoke false alarms, ATT&CK mapping.
**Risk and fallback:** Docker networking on Windows can be fiddly. If the lab eats more than about 8 hours of debugging, fall back to the existing VM lab in `Lab_guide.md` and write `labels.csv` by hand from a timed script. The evaluation script doesn't care where the recording came from.

---

### Phase 3 — Behaviour-based detectors (14–18 h)

Build each detector with: logic, ATT&CK ID, adjustable parameters, unit tests (including *at* the threshold, just below it, and over it), and a `DETECTIONS.md` entry.

| Detector | Logic (per source, sliding window) | ATT&CK | Notes |
|---|---|---|---|
| **PortScan** | ≥ N distinct destination ports on one host within W seconds, *and* mostly unanswered or reset (half-open ratio) | T1046 | The half-open ratio separates scans from a busy normal client. Slow scans (`-T1`) are a **documented, tested miss** |
| **HostSweep** | ICMP echo or TCP SYN to ≥ N distinct hosts within W seconds | T1018 | The benign admin ping of a few hosts must stay below the threshold |
| **BruteForce** | ≥ N completed handshakes to an auth port (22, 21, 3389, 23) from one source within W seconds, each connection short | T1110.001 | Works even though SSH is encrypted: you're counting connections, not reading them. Spaced-out successful logins must not fire |
| **ConnectionTable** | (supporting component) capped size, LRU eviction, records whether each connection is `established` | — | Provides the flag the blocking rules depend on |

Then:
- Turn off the old single-packet scan/brute/ping rules (keep them in the file, marked `deprecated`, with a note pointing to their replacements: that history is itself part of the story).
- Database: add `detector_kind`, `attck_id` and `evidence` (JSON) to alerts, plus an Alembic migration. Store behaviour detectors as rows in the signatures table with `kind = threshold` and a `params` JSON field, so the existing Signatures page can list and toggle them (parameters read-only in the UI).
- One alert per incident: each (detector, source) raises one alert, then stays quiet for a set period while incrementing a counter.
- Re-run the evaluation and commit `eval/results/` showing the change from baseline.

**Further reading to cite (not implement):** Threshold Random Walk scan detection (Jung et al., 2004). Mentioning that you know a more advanced method exists and chose a simpler one is a good signal.

---

### Phase 4 — Clean up the content rules (6–10 h)

- Limit each rule to where it makes sense: web-attack rules only on traffic *to* web ports (80, 8080, 8000, 443 noted as unreadable because encrypted), and only on HTTP request lines and bodies.
- Decode the payload before matching (URL-decode, and decode `+` as space) so `%2e%2e%2f` and `../` are handled by one rule instead of a list of encodings.
- Rewrite the noisy regexes to require attack *structure*, not keywords: e.g. a quote character followed by `OR`/`UNION`, instead of `SELECT.*FROM`.
- Each rule gets: ATT&CK ID, false-positive notes, known evasions, and at least one positive and one negative test case.
- **Stretch goal (2–4 h):** keep the last ~64 bytes of the previous segment of each connection and match across the boundary. This catches the basic "split the attack across two packets" evasion and is a cheap partial version of TCP reassembly.
- Re-run the evaluation; the "select from the menu" benign search must not alert.

---

### Phase 5 — Make automatic blocking safe (8–12 h)

- `AUTO_BLOCK_CRITICAL` defaults to **False**. Alert-only is the safe default; README explains why.
- Response policy, applied in order:
  1. The detection must be on an **established** connection (anti-spoofing rule, see decision 5).
  2. Never block allowlisted addresses: the machine itself, the default gateway, configured admin networks. *Not* "all private IPs": attacks often come from inside the network, and the lab uses private addresses too.
  3. Blocks expire (TTL, default 1 hour); a background job removes expired UFW rules and database rows.
  4. Rate cap: at most N automatic blocks per minute, so an attack can't use the IDS to block a whole network.
- Fix the UFW rule order: `ufw insert 1 deny from IP` (fixes P4). Add a test checking the command that gets built.
- Tests: a spoofed SYN scan doesn't cause a block; a brute force on established connections does; an allowlisted IP is never blocked; blocks expire.
- In `DETECTIONS.md`, write a short "how an attacker could abuse automatic blocking" section. This is one of the most interview-friendly pieces in the project.

---

### Phase 6 — Compare with Suricata (4–6 h)

- Run Suricata in Docker, in offline mode, on the **same** recording with the free ET Open rules (`suricata -r run.pcap -l out/`, which writes `eve.json`; [Suricata manpage](https://docs.suricata.io/en/latest/manpages/suricata.html)). Check the exact `docker run` form in Phase 0; image entrypoints differ ([jasonish/docker-suricata](https://www.github.com/jasonish/docker-suricata)).
- Add an `eve.json` adapter to the evaluation script so Suricata's alerts are scored against the same episodes.
- Write `eval/COMPARISON.md`: a side-by-side table plus an honest discussion. Suricata will probably beat you on content rules and speed, and you may match it on scans and brute force because you tuned for those. Stating where you lose and why is the point.
- Also record your engine's throughput and Suricata's on the same file.

---

### Phase 7 — Docker packaging, CI, small security fixes, dashboard additions (12–20 h)

**7a. Docker packaging (6–10 h)**

Background: containers share the host's Linux kernel. On Windows and Mac, Docker Desktop runs a hidden Linux virtual machine, so a container there only sees that machine's network, not the real network card. So the packaging comes in two forms, and the README says plainly which one runs where:

| Setup | Runs on | Contains | Purpose |
|---|---|---|---|
| `compose.demo.yml` | **Any platform** with Docker | Engine + API in replay mode, dashboard, the Phase 2 lab, blocking off | What reviewers run: one command shows attacks → alerts → evaluation results |
| `compose.sensor.yml` | **Linux only** | Engine + API watching live traffic on the host's network, dashboard | How IDS sensors are really deployed (Suricata's images and Security Onion work this way) |

- **Images:**
  - `backend/Dockerfile`: multi-stage build on a slim Python base. Runs as an ordinary user (`USER sentry`), with a `HEALTHCHECK` on `/health` (add the route if it's missing). The database and logs go on a named volume.
  - `frontend/Dockerfile`: builds with Node, then serves the static files with nginx. nginx also forwards `/api` to the backend, so the browser talks to one address and CORS stays strict (supports the P8 fix).
- **Least privilege in the sensor setup:** `network_mode: host`, `cap_drop: [ALL]`, then add back only `NET_RAW` to capture packets, and `NET_ADMIN` **only** when automatic blocking is turned on. No `privileged: true`, and no running as root. Raw-socket permission has to be granted to the Python binary *inside the image* (`setcap cap_net_raw+ep`) for an ordinary user to capture. Expect some trial and error here, and write down what worked in `docs/LOG.md`.
- **Blocking from inside a container:** UFW in the container changes the *host's* firewall rules because it shares the host's network. That only works if the host uses UFW too. State that as a requirement of the sensor setup; it's a design question an interviewer may ask about.
- **Settings:** everything is configured through environment variables (`.env.example` committed; `.env` ignored by git). The demo setup generates a random `SECRET_KEY` on first start, so it never runs with the default.
- **Done when:** on a clean machine, `docker compose -f compose.demo.yml up` → open the dashboard → see lab alerts and the latest evaluation table, with no Python or Node installed. The sensor setup is tested once on a Linux VM, and that test is recorded in the docs.

**Concepts shown:** how IDS tools are actually deployed, container least privilege (only the permissions it needs, not root), knowing what containers can and can't do on Windows and Mac.

**7b. CI, small security fixes, dashboard additions (6–10 h)**

- **GitHub Actions:** run the tests, then replay the committed lab recording and **fail if recall drops or false alarms rise** above the committed baseline. "My detections are covered by regression tests in CI" is a detection-engineering practice many junior candidates don't know about. The same workflow builds both images and runs a smoke test of the demo setup (start it, wait for the health check, call `/health`), so the one-command demo can't break without CI noticing.
- Refuse to start with the default `SECRET_KEY` unless `DEBUG` is on; read CORS origins from config, defaulting to the frontend's address (fixes P8).
- Dashboard: show the ATT&CK ID and evidence on alert details, the dropped-packet and evicted-connection counters on the System page, and block expiry times on the Firewall page. No redesign.
- Document the local-traffic choice (P6) as deliberate, and list detecting outbound traffic as future work.

---

### Phase 8 — Write-up and demo (8–12 h)

This is the part reviewers actually see, so it isn't optional.

- **README rewrite**, in this order: one-paragraph pitch → results table (baseline vs. v2 vs. Suricata) → architecture diagram → quickstart (`docker compose -f compose.demo.yml up`, with a "which setup runs where" note and the Linux sensor setup listed separately) → links to the docs below.
- `docs/DETECTIONS.md`: one section per detection: logic, ATT&CK ID, parameters, false-positive sources, known evasions, tests.
- `docs/EVALUATION.md`: method, dataset, metrics definitions, results, limitations (small lab, synthetic benign traffic, encrypted traffic invisible).
- `docs/ARCHITECTURE.md`: the diagram plus the design decisions from section 4.
- A **3-minute demo video**: start the lab → attack runs → alert appears with evidence → spoofed scan is *not* blocked → evaluation table.
- One write-up post (LinkedIn or blog): "I measured my own IDS and most of its alerts were wrong. Here's what I changed."
- A one-line resume bullet, e.g. *"Rebuilt a Python network IDS around behaviour-based detection (port scans, brute force, host sweeps) with a reproducible Docker attack lab and CI-enforced evaluation; cut false alarms from X to Y and documented a head-to-head comparison with Suricata."*

---

## 7. Schedule, cut line, and stretch goals

### 7.1 Effort summary

| Phase | Hours | Running total (upper estimate) | Milestone you can show |
|---|---|---|---|
| 0 Setup | 4–6 | 6 | |
| 1 Detection core + replay | 10–14 | 20 | **M1:** replay any pcap on Windows |
| 2 Lab + evaluation | 14–20 | 40 | **M2:** "I measured my IDS": baseline numbers |
| 3 Behaviour detectors | 14–18 | 58 | **M3:** before/after numbers, core story complete |
| 4 Content rules | 6–10 | 68 | |
| 5 Safe blocking | 8–12 | 80 | **M4:** anti-spoofing story complete |
| 6 Suricata comparison | 4–6 | 86 | |
| 7a Docker packaging | 6–10 | 96 | **M4.5:** anyone can run the demo with one command |
| 7b CI + fixes + UI | 6–10 | 106 | |
| 8 Write-up + demo | 8–12 | 118 | **M5:** ready to put on a CV |

Total: **80–118 hours**. At ~10 h/week that's roughly **8–12 weeks**.

### 7.2 Cut line if you're short on time

Must have: Phases **0, 1, 2, 3, 5, 8**, plus **the demo setup from 7a** (about 65–86 h). That's a complete, defensible story that reviewers can actually run.
Drop first, in this order: the dashboard part of 7b → Phase 6 → the Linux sensor setup from 7a (keep it as a documented design instead) → Phase 4's stretch goal → the rest of Phase 4.
Never drop: the baseline measurement (Phase 2) or the write-up (Phase 8). Without them the rest can't be seen.

### 7.3 Stretch goals (only after M5)

- Score a slice of CIC-IDS2017 (the benign-only Monday recording for false alarms at scale; Tuesday for FTP/SSH brute force), cutting a time range with `editcap` and using the corrected labels from Engelen et al.
- Detect from server responses: FTP `530 Login incorrect` and HTTP 401 counts. More accurate brute-force detection, but it requires processing the server's outbound traffic (P6).
- Split the system into an unprivileged API and a small privileged capture/blocking process.
- Export detections as Sigma rules or in Suricata `eve.json` format so they plug into existing tools.

## 8. Risks

| Risk | Likelihood | Mitigation |
|---|---|---|
| Docker lab networking problems on Windows | Medium | 8-hour limit, then fall back to the VM lab plus a timed script |
| Scope creep in the detection core refactor | Medium | Phase 1 changes *structure only*; behaviour changes wait until Phase 3, after the baseline |
| Thresholds tuned to fit the lab exactly (overfitting) | High | Choose thresholds *before* looking at the lab numbers, from a stated reason; then run one held-out scenario you didn't tune on, and report it separately |
| Lab results seem "too good" | Medium | Include the scenarios designed to be missed (slow scan), report them, and state the limitations prominently |
| Raw-socket permissions for an ordinary user inside the container don't work first time | Medium | Limited to the Linux sensor setup, which is a should-have. The demo setup needs no special permissions. If it gets stuck, run the sensor as root in the container and document that as a known gap |
| Losing momentum mid-project | Medium | Every milestone is shippable; publish M2's baseline write-up early |

The overfitting risk is worth highlighting: "I fixed thresholds in advance and tested on a scenario I hadn't tuned on" is exactly the kind of sentence that separates a careful engineer from someone tweaking numbers until they look good.

## 9. Decisions needed before starting

| # | Question | My recommendation |
|---|---|---|
| D1 | Which role are you aiming for: SOC/detection engineering, or software engineering with a security focus? | SOC/detection engineering, as written. For a software-engineering focus, Phase 7 and the architecture doc get more weight and Phase 6 gets less |
| D2 | Docker Compose lab or the existing VirtualBox lab? | Docker Compose: reproducible with one command, and runnable in CI |
| D3 | Download part of CIC-IDS2017 (10 GB+)? | Not for the MVP; stretch goal only |
| D4 | How to present the history: 44 of 53 commits are by Cyberkid-30 | Keep the history, add a "Project history" section (v1: team project with Cyberkid-30; v2 detection engine, lab and evaluation: your work), and tag the current state as `v1.0` before starting. Interviewers *will* ask, and a clear answer beats an awkward one |
| D5 | Hours per week? | Adjust the schedule to fit; the cut line covers shortfalls |

## 10. How this plan was revised

- **Draft 1** started with fixing the detectors. *Critique:* without a baseline there's no before/after story. → Moved replay and evaluation (Phases 1–2) **before** any detection changes, and froze the old behaviour for measurement.
- **Draft 1** used CIC-IDS2017 as the main dataset. *Critique:* about 50 GB, and documented labelling errors above 20%. → A small reproducible lab with automatically generated labels; CIC-IDS2017 became a stretch goal.
- **Draft 2** had blocking rules based on severity. *Critique:* a scan is made of SYN packets whose sender can be faked, so blocking on it lets an attacker choose who gets blocked. → Block only on established connections, plus allowlist, expiry and rate cap.
- **Draft 2** allowlisted all private IPs. *Critique:* attackers inside the network are realistic, and the lab itself uses private addresses. → An explicit allowlist instead.
- **Draft 2** included separating privileges and editable threshold parameters in the UI. *Critique:* large refactors with little added signal. → Documented as future work; the UI shows parameters read-only.
- **Draft 3** risked thresholds being tuned to the lab results. → Thresholds chosen in advance, plus a held-out scenario.
- **Draft 3** benign traffic was all obviously harmless. *Critique:* then the false-alarm rate means nothing. → Added benign traffic designed to look suspicious.
- **Draft 4** assumed reviewers would install Python and Node to try the project. *Critique:* most won't, and live capture can't work in a container on Windows or Mac anyway. → Phase 7a: a demo setup that runs anywhere (replay, lab, dashboard), plus a Linux-only sensor setup that runs as an ordinary user with only the permissions it needs, matching how Suricata and Security Onion are deployed. The demo setup is a must-have; the sensor setup can be dropped if time runs short.
- Added CI regression checks after noticing they cost only a few hours and make the measurements an ongoing part of the project instead of a one-off.

## References

- CIC-IDS2017 size and structure: [COMIDDS dataset entry](https://fkie-cad.github.io/COMIDDS/content/datasets/cic_ids2017), [UNB CIC page](https://www.unb.ca/cic/datasets/ids-2017.html)
- CIC-IDS2017 errors: [Engelen, Rimmer, Joosen (2021)](https://lirias.kuleuven.be/retrieve/713070), [Lanvin et al. (2022)](https://hal.archives-ouvertes.fr/hal-03775466), [corrected labelling code](https://www.github.com/GintsEngelen/CNS2022_Code)
- Suricata offline mode: [Suricata manpage](https://docs.suricata.io/en/latest/manpages/suricata.html), [jasonish/docker-suricata](https://www.github.com/jasonish/docker-suricata)
- Portfolio expectations: [TryHackMe portfolio guide](https://tryhackme.com/resources/blog/how-to-build-a-cyber-security-portfolio-that-gets-you-hired-in-2027)
- Scan detection background: Jung, Paxson, Berger, Balakrishnan, "Fast Portscan Detection Using Sequential Hypothesis Testing" (IEEE S&P 2004)
