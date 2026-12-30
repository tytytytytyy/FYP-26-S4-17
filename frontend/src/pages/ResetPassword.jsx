import { useEffect, useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { api } from '../api.js'
import { clearSession } from '../auth.js'
import AuthLayout from '../components/AuthLayout.jsx'
import { PASSWORD_HINT, PASSWORD_MAX, PASSWORD_MIN } from '../password.js'

const NOT_READY = 'Password reset is not available yet. Please try again later.'

// A-05 Reset Password: Request (UC-SU-03 steps 1-5).
export function ForgotPassword() {
  const [email, setEmail] = useState('')
  const [sent, setSent] = useState(false)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  async function onSubmit(e) {
    e.preventDefault()
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) {
      setError('Enter a valid email address.')
      return
    }
    setError('')
    setBusy(true)
    try {
      await api('/api/auth/forgot-password', { method: 'POST', body: { email: email.trim() } })
      setSent(true)
    } catch (err) {
      setError(err.status === 404 || err.status === 405 ? NOT_READY : err.message)
    }
    setBusy(false)
  }

  return (
    <AuthLayout>
      <form className="auth-form" onSubmit={onSubmit} noValidate>
        <div>
          <h2>Reset your password</h2>
          <p className="sub">Enter your account email and we will send you a reset link.</p>
        </div>
        {error && <div className="banner banner-error" role="alert">{error}</div>}
        {sent && (
          <div className="banner banner-success" role="status">
            If this email is registered, a reset link has been sent. It expires in 15 minutes.
          </div>
        )}
        <div className="field">
          <label htmlFor="email">Email</label>
          <input id="email" type="email" autoComplete="email" value={email} onChange={(e) => setEmail(e.target.value)} autoFocus />
        </div>
        <button className="btn btn-primary btn-wide" type="submit" disabled={busy}>
          {busy ? 'Sending…' : 'Send Reset Link'}
        </button>
        <p className="center" style={{ margin: 0 }}>
          <Link to="/login">Back to log in</Link>
        </p>
      </form>
    </AuthLayout>
  )
}

// A-06 Reset Password: New Password (UC-SU-03 steps 7-13). Opened from the reset email: /reset-password?token=...
export function ResetPassword() {
  const navigate = useNavigate()
  const [params] = useSearchParams()
  const token = params.get('token') || ''
  // Team invites use this page too (formats.md section 11): their link adds &invite=1.
  const invite = params.get('invite') === '1'
  const [password, setPassword] = useState('')
  const [confirm, setConfirm] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [expired, setExpired] = useState(!token)
  const [checking, setChecking] = useState(Boolean(token))

  // Check the link as soon as the page opens, so an old one shows the expired page straight away.
  useEffect(() => {
    if (!token) return
    api('/api/auth/reset-password/check', { method: 'POST', body: { token } })
      .catch((err) => {
        if (err.status === 400) setExpired(true)
      })
      .finally(() => setChecking(false))
  }, [token])
  
  async function onSubmit(e) {
    e.preventDefault()
    if (password.length < PASSWORD_MIN || password.length > PASSWORD_MAX) {
      setError(`Use ${PASSWORD_MIN} to ${PASSWORD_MAX} characters.`)
      return
    }
    if (password !== confirm) {
      setError('Passwords do not match.')
      return
    }
    setError('')
    setBusy(true)
    try {
      await api('/api/auth/reset-password', { method: 'POST', body: { token, new_password: password } })
      // Someone else may be logged in on this browser. Without this, the log in page would open their dashboard.
      clearSession()
      navigate(invite ? '/login?invited=1' : '/login?reset=1', { replace: true })
    } catch (err) {
      setBusy(false)
      // 400 = the link was already used, has expired (15 minutes) or is not valid (E-04).
      if (err.status === 400) {
        setExpired(true)
        return
      }
      setError(err.status === 404 || err.status === 405 ? NOT_READY : err.message)
    }
  }

  if (checking) {
    return (
      <AuthLayout>
        <div className="auth-form">
          <h2>Checking your link…</h2>
        </div>
      </AuthLayout>
    )
  }

  // E-04 Link Expired or Not Valid: no token in the address, or the backend rejected it.
  if (expired && invite) {
    return (
      <AuthLayout>
        <div className="auth-form">
          <div>
            <h2>This invite link has expired or is not valid</h2>
            <p className="sub">
              Invite links work once and expire after 24 hours. Ask your Workspace Owner or SOC Manager to resend it.
            </p>
          </div>
          <Link className="btn btn-primary btn-wide" to="/login">Back to log in</Link>
        </div>
      </AuthLayout>
    )
  }

  if (expired) {
    return (
      <AuthLayout>
        <div className="auth-form">
          <div>
            <h2>This link has expired or is not valid</h2>
            <p className="sub">
              Reset links work once and expire after 15 minutes. Ask for a new link and use the latest email.
            </p>
          </div>
          <Link className="btn btn-primary btn-wide" to="/forgot-password">Send a New Link</Link>
          <p className="center" style={{ margin: 0 }}>
            <Link to="/login">Back to log in</Link>
          </p>
        </div>
      </AuthLayout>
    )
  }

  return (
    <AuthLayout>
      <form className="auth-form" onSubmit={onSubmit} noValidate>
        <div>
          <h2>{invite ? 'Set up your account' : 'Set a new password'}</h2>
          <p className="sub">
            {invite ? `Choose a password to join your team. ${PASSWORD_HINT}` : `${PASSWORD_HINT} You will be logged out everywhere.`}
          </p>
        </div>
        {error && <div className="banner banner-error" role="alert">{error}</div>}
        <div className="field">
          <label htmlFor="password">{invite ? 'Password' : 'New password'}</label>
          <input id="password" type="password" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} autoFocus />
        </div>
        <div className="field">
          <label htmlFor="confirm">{invite ? 'Confirm password' : 'Confirm new password'}</label>
          <input id="confirm" type="password" autoComplete="new-password" value={confirm} onChange={(e) => setConfirm(e.target.value)} />
        </div>
        <button className="btn btn-primary btn-wide" type="submit" disabled={busy}>
          {busy ? 'Saving…' : invite ? 'Set Password' : 'Reset Password'}
        </button>
      </form>
    </AuthLayout>
  )
}
