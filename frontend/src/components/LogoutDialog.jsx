import { useEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { api } from '../api.js'
import { clearSession } from '../auth.js'

// U-15 Log Out (UC-SU-02): asks to confirm, then ends the session on the server and on this device.
export default function LogoutDialog({ onCancel }) {
  const navigate = useNavigate()
  const [busy, setBusy] = useState(false)
  const cancelRef = useRef(null)

  useEffect(() => {
    cancelRef.current?.focus()
    const onKey = (e) => e.key === 'Escape' && onCancel()
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onCancel])

  async function logOut() {
    setBusy(true)
    try {
      await api('/api/auth/logout', { method: 'POST', auth: true })
    } catch {
      // Even if the server call fails, forget the token on this device.
    }
    clearSession()
    navigate('/login?loggedout=1', { replace: true })
  }

  return (
    <div className="overlay" onClick={onCancel}>
      <div
        className="card dialog"
        role="dialog"
        aria-modal="true"
        aria-labelledby="logout-title"
        onClick={(e) => e.stopPropagation()}
      >
        <h2 id="logout-title">Log out of Vigil?</h2>
        <p>You will stop seeing live alerts until you log in again.</p>
        <div className="dialog-actions">
          <button ref={cancelRef} type="button" className="btn" onClick={onCancel} disabled={busy}>
            Cancel
          </button>
          <button type="button" className="btn btn-primary" onClick={logOut} disabled={busy}>
            {busy ? 'Logging out…' : 'Log Out'}
          </button>
        </div>
      </div>
    </div>
  )
}
