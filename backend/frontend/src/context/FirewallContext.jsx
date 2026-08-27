import { createContext, useContext, useCallback, useEffect, useRef, useState } from 'react';
import { firewallApi } from '../api/firewall';

const FirewallContext = createContext(null);

/**
 * App-wide source of truth for "which IPs are currently blocked". Polls the
 * firewall list in the background so the Dashboard, Alerts list, and Alert
 * detail pages can all show live block state and offer a one-click block
 * action, without each page fetching independently or the user having to
 * visit the dedicated Firewall page just to find out (or change) whether an
 * address is blocked.
 */
export function FirewallProvider({ children }) {
  const [blockedByIp, setBlockedByIp] = useState({});
  const timerRef = useRef(null);

  const refresh = useCallback(async () => {
    try {
      const data = await firewallApi.list();
      const map = {};
      for (const entry of data.blocked_ips) {
        map[entry.ip_address] = entry;
      }
      setBlockedByIp(map);
    } catch {
      // Silent: this background sync isn't the user's primary signal for
      // backend connectivity (ConnectionBanner / the Firewall page already
      // surface that). A failed poll just means block-state elsewhere may
      // be briefly stale, which the next poll or a manual action corrects.
    }
  }, []);

  useEffect(() => {
    refresh();
    timerRef.current = setInterval(() => {
      if (!document.hidden) refresh();
    }, 8000);
    return () => clearInterval(timerRef.current);
  }, [refresh]);

  const blockIp = useCallback(
    async (ip, reason) => {
      try {
        const entry = await firewallApi.block({ ip_address: ip, reason: reason || null });
        setBlockedByIp((prev) => ({ ...prev, [ip]: entry }));
      } catch (err) {
        if (err.status === 409) {
          // Already blocked - e.g. an automatic critical-alert block landed
          // between polls, or another tab blocked it first. Reconcile
          // instead of surfacing this as a failure.
          await refresh();
          return;
        }
        throw err;
      }
    },
    [refresh]
  );

  const unblockIp = useCallback(async (ip) => {
    await firewallApi.unblock(ip);
    setBlockedByIp((prev) => {
      const next = { ...prev };
      delete next[ip];
      return next;
    });
  }, []);

  const isBlocked = useCallback((ip) => !!blockedByIp[ip], [blockedByIp]);
  const getEntry = useCallback((ip) => blockedByIp[ip] || null, [blockedByIp]);

  return (
    <FirewallContext.Provider value={{ isBlocked, getEntry, blockIp, unblockIp, refresh }}>
      {children}
    </FirewallContext.Provider>
  );
}

export function useFirewall() {
  const ctx = useContext(FirewallContext);
  if (!ctx) {
    throw new Error('useFirewall must be used within a FirewallProvider');
  }
  return ctx;
}
