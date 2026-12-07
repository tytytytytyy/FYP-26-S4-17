import { useEffect, useRef, useState } from 'react'

/**
 * Confirm an admin action with the admin's own password (UC-AD-10 to 12), plus a reason if asked.
 * onConfirm({ reason, password }) must return a promise; if it throws, the message shows here
 * (a wrong password comes back as 400 "Incorrect password", so the admin is not logged out).
 */
export default function AdminConfirmDialog({ title, text, confirmLabel, danger = false, askReason = false, onConfirm, onCancel }) {
  const [reason, setReason] = useState('')
  const [password, setPassword] = useState('')
  const [tried, setTried] = useState(false)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const firstRef = useRef(null)

  useEffect(() => {
    firstRef.current?.focus()
    const onKey = (e) => e.key === 'Escape' && !busy && onCancel()
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onCancel, busy])

  async function submit(e) {
    e.preventDefault()
    setTried(true)
    if ((askReason && !reason.trim()) || !password) return
    setBusy(true)
    setError('')
    try {
      await onConfirm({ reason: reason.trim(), password })
    } catch (err) {
      setError(err.message)
      setPassword('')
      setBusy(false)
    }
  }

  return (
    <div className="overlay" onClick={() => !busy && onCancel()}>
      <form
        className="card dialog dialog-wide confirm-form"
        role="dialog"
        aria-modal="true"
        aria-labelledby="confirm-title"
        onClick={(e) => e.stopPropagation()}
        onSubmit={submit}
        noValidate
      >
        <h2 id="confirm-title">{title}</h2>
        {text && <p>{text}</p>}
        {error && (
          <div className="banner banner-error" role="alert">
            {error}
          </div>
        )}
        {askReason && (
          <div className="field">
            <label htmlFor="confirm-reason">Reason (required)</label>
            <input
              id="confirm-reason"
              ref={firstRef}
              value={reason}
              maxLength={500}
              onChange={(e) => setReason(e.target.value)}
              aria-invalid={tried && !reason.trim()}
            />
            {tried && !reason.trim() && <span className="field-error">Enter a reason.</span>}
          </div>
        )}
        <div className="field">
          <label htmlFor="confirm-password">Your password</label>
          <input
            id="confirm-password"
            ref={askReason ? undefined : firstRef}
            type="password"
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            aria-invalid={tried && !password}
          />
          {tried && !password ? (
            <span className="field-error">Enter your password to confirm.</span>
          ) : (
            <span className="hint">Enter your own admin password to confirm.</span>
          )}
        </div>
        <div className="dialog-actions">
          <button type="button" className="btn" onClick={onCancel} disabled={busy}>
            Cancel
          </button>
          <button type="submit" className={`btn ${danger ? 'btn-danger' : 'btn-primary'}`} disabled={busy}>
            {busy ? 'Saving…' : confirmLabel}
          </button>
        </div>
      </form>
    </div>
  )
}
