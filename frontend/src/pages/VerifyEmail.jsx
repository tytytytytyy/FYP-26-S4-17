import { useEffect, useRef, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { api } from '../api.js'
import { CenteredCard } from '../components/AuthLayout.jsx'

// Opened from the activation email: /verify?token=...
// A-04 Account Activated (UC-UU-04), or E-04 Link Expired or Not Valid.
export default function VerifyEmail() {
  const [params] = useSearchParams()
  const token = params.get('token')
  const [state, setState] = useState(token ? 'checking' : 'invalid')
  // A token works once. React runs effects twice in development, so only call the backend once.
  const called = useRef(false)

  useEffect(() => {
    if (!token || called.current) return
    called.current = true
    api(`/api/auth/verify?token=${encodeURIComponent(token)}`)
      .then(() => setState('verified'))
      .catch(() => setState('invalid'))
  }, [token])

  if (state === 'checking') {
    return (
      <CenteredCard>
        <h1>Activating your account…</h1>
      </CenteredCard>
    )
  }

  if (state === 'verified') {
    return (
      <CenteredCard>
        <svg className="status-icon" viewBox="0 0 24 24" fill="none" stroke="#15803d" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <circle cx="12" cy="12" r="9" />
          <path d="M8 12.5l2.5 2.5L16 9.5" />
        </svg>
        <h1>Your account has been activated</h1>
        <p>You can now log in. Connect your first sensor to start monitoring.</p>
        <Link className="btn btn-primary btn-wide" to="/login?verified=1">
          Continue to Log In
        </Link>
      </CenteredCard>
    )
  }

  return (
    <CenteredCard>
      <svg className="status-icon" viewBox="0 0 24 24" fill="none" stroke="#b91c1c" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
        <circle cx="12" cy="12" r="9" />
        <path d="M12 7.5v5.5M12 16.5h.01" />
      </svg>
      <h1>This link has expired or is not valid</h1>
      <p>Links work once and expire after a set time. If you already activated your account, just log in.</p>
      <Link className="btn btn-primary btn-wide" to="/login">
        Go to Log In
      </Link>
    </CenteredCard>
  )
}
