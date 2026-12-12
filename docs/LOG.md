# Engineering Log

One dated entry per decision or discovery. Newest at the bottom.

## 2026-12-12 — Phase 0: setup and baseline

- **Environment:** Windows 11, Python 3.13.7, Node 24.22, git 2.50. Docker and the GitHub CLI are not installed yet.
- **Dependencies:** checked `httpx2`, `httpcore2`, `pwdlib` and `annotated-doc` on PyPI before installing, because typo-squatted package names are a known supply-chain risk. All four are real; `httpx2` and `httpcore2` come from the Pydantic team. Installed cleanly into `backend/venv`.
- **Test baseline:** `pytest` gives 192 passed, 3 failed. All 3 are in `TestMatchTCPFlags`. Commit `09bc637` changed flag matching to require an exact match, but the tests and the docstring still describe "these flags must be present". Recorded as P10 in the roadmap. Not fixed now: Phases 1–2 measure today's behaviour unchanged, and Phase 3 replaces the flag-based scan rule.
- **Offline replay works on Windows:** Scapy 2.7.0 wrote a test pcap and streamed it back with `PcapReader`, keeping each packet's original timestamp. Phase 1 replay and the packet-time design (roadmap decision 1) need no Linux. This machine also has a packet-capture driver installed (`conf.use_pcap` is True), which isn't required for reading files.
- **Docs found out of date:** the README cloned a different repository (`Cyberkid-30/IDS-project`) and `cd backend` didn't account for the repository folder. Fixed. The README also says `/auth/register` needs no login, but the code requires one (P11; left for a separate change).
- **Deferred:** checking the exact Suricata `docker run` command waits for Docker (needed by Phase 2).
