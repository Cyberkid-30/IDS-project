import Modal from './Modal';

/**
 * Confirm/cancel dialog built on Modal. This is the one confirmation
 * pattern for the whole app - delete alert, delete signature, block IP,
 * unblock IP all go through this instead of mixing native confirm()
 * popups with hand-rolled modal markup.
 */
export default function ConfirmModal({
  title,
  message,
  confirmLabel = 'Confirm',
  confirmingLabel = 'Working…',
  danger = true,
  busy = false,
  error = null,
  onConfirm,
  onClose,
}) {
  return (
    <Modal title={title} onClose={onClose}>
      <p style={{ color: 'var(--text-secondary)', fontSize: 13, lineHeight: 1.6 }}>
        {message}
      </p>

      {error && <div className="field__error" style={{ marginTop: 12 }}>{error}</div>}

      <div className="form-actions">
        <button type="button" className="btn btn--ghost" onClick={onClose} disabled={busy}>
          Cancel
        </button>
        <button
          type="button"
          className={`btn ${danger ? 'btn--danger' : 'btn--primary'}`}
          onClick={onConfirm}
          disabled={busy}
        >
          {busy ? confirmingLabel : confirmLabel}
        </button>
      </div>
    </Modal>
  );
}
