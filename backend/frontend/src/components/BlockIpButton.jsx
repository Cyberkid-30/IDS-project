import { useState } from 'react';
import { useFirewall } from '../context/FirewallContext';
import ConfirmModal from './ConfirmModal';
import { formatTimestamp } from '../api/format';

/**
 * One-click block/unblock control for a single IP address. Drop this in
 * anywhere an IP is displayed (dashboard row, alerts table, alert detail) -
 * it reads and writes the shared FirewallContext so state stays in sync
 * across every page without a trip to the Firewall screen.
 *
 * Confirms via the shared ConfirmModal (same pattern as deleting an alert
 * or a signature, and the dedicated Firewall page) rather than a native
 * window.confirm, so every destructive/consequential action in the app
 * looks and behaves the same way.
 */
export default function BlockIpButton({ ip, reason, size = 'sm' }) {
  const { isBlocked, getEntry, blockIp, unblockIp } = useFirewall();
  const [confirming, setConfirming] = useState(null); // null | 'block' | 'unblock'
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const sizeClass = size === 'sm' ? 'btn--sm' : '';

  if (!ip) return null;

  const blocked = isBlocked(ip);
  const entry = blocked ? getEntry(ip) : null;

  function openConfirm(e, mode) {
    e.stopPropagation();
    setError(null);
    setConfirming(mode);
  }

  function closeConfirm() {
    if (busy) return;
    setConfirming(null);
    setError(null);
  }

  async function handleConfirmBlock() {
    setBusy(true);
    setError(null);
    try {
      await blockIp(ip, reason);
      setConfirming(null);
    } catch (err) {
      setError(err.message || `Failed to block ${ip}.`);
    } finally {
      setBusy(false);
    }
  }

  async function handleConfirmUnblock() {
    setBusy(true);
    setError(null);
    try {
      await unblockIp(ip);
      setConfirming(null);
    } catch (err) {
      setError(err.message || `Failed to unblock ${ip}.`);
    } finally {
      setBusy(false);
    }
  }

  const blockedTitle = [
    entry?.blocked_at ? `Blocked ${formatTimestamp(entry.blocked_at)}` : 'Blocked',
    entry?.reason,
    'Click to unblock.',
  ]
    .filter(Boolean)
    .join(' — ');

  return (
    <>
      {blocked ? (
        <button
          type="button"
          className={`btn btn--ghost ${sizeClass} block-ip-btn block-ip-btn--blocked`}
          onClick={(e) => openConfirm(e, 'unblock')}
          title={blockedTitle}
        >
          <span className="block-ip-btn__dot" />
          Blocked
        </button>
      ) : (
        <button
          type="button"
          className={`btn btn--danger ${sizeClass}`}
          onClick={(e) => openConfirm(e, 'block')}
          title={`Block ${ip} via ufw`}
        >
          Block IP
        </button>
      )}

      {confirming === 'block' && (
        <ConfirmModal
          title="Block IP address"
          message={
            <>
              Block <strong className="mono" style={{ color: 'var(--text-primary)' }}>{ip}</strong> via{' '}
              <span className="mono">ufw</span>? Traffic from this address will be dropped immediately.
            </>
          }
          confirmLabel="Block IP"
          confirmingLabel="Blocking…"
          busy={busy}
          error={error}
          onConfirm={handleConfirmBlock}
          onClose={closeConfirm}
        />
      )}

      {confirming === 'unblock' && (
        <ConfirmModal
          title="Unblock IP address"
          message={
            <>
              Remove the ufw block for{' '}
              <strong className="mono" style={{ color: 'var(--text-primary)' }}>{ip}</strong>? Traffic from this
              address will be allowed through again.
            </>
          }
          confirmLabel="Unblock IP"
          confirmingLabel="Unblocking…"
          busy={busy}
          error={error}
          onConfirm={handleConfirmUnblock}
          onClose={closeConfirm}
        />
      )}
    </>
  );
}
