import { useCallback, useState } from 'react'
import { Link, useLocation, useNavigate, useSearchParams } from 'react-router-dom'
import { api } from '../api.js'
import { saveSession } from '../auth.js'
import AuthLayout from '../components/AuthLayout.jsx'
import { ALL_PAGES, canOpen, homeFor } from '../nav.js'
import { EnterCode, SetUpAtLogin } from './MfaLogin.jsx'

// Turns a failed login into the banner shown above the form (E-01, E-02).
function loginProblem(err) {
  if (err.status === 401) {
    return { tone: 'error', title: 'Invalid email or password.' }
  }
  if (err.status === 423) {
    return {
      tone: 'warning',
      title: 'Too many failed attempts.',
      text: 'Your account is locked for 15 minutes. Try again later or reset your password.',
    }
  }
  if (err.status === 403 && /suspend/i.test(err.message)) {
    return { tone: 'error', title: 'Your account has been suspended.', text: 'Please contact support.' }
  }
  if (err.status === 403) {
    return {
      tone: 'warning',
      title: 'Please verify your email first.',
      text: 'Open the activation link we sent when you signed up, then log in.',
    }
  }
  return { tone: 'error', title: err.message }
}

// A-01 Log In (UC-SU-01, UC-AD-01, UC-ML-01). One login page for customers and Vigil staff.
export default function Login() {
  const navigate = useNavigate()
  const location = useLocation()
  const [params] = useSearchParams()
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [problem, setProblem] = useState(null)
  const [busy, setBusy] = useState(false)
  // Set after a correct password when two-step login is needed: { next_step, mfa_token }.
  const [step, setStep] = useState(null)

  function finishLogin({ access_token, role }) {
    saveSession(access_token, role)
    // Go back to the page they were trying to open, but only if their role can open it.
    const back = location.state && location.state.from
    const page = ALL_PAGES.find((p) => p.path === back)
    navigate(page && canOpen(page, role) ? back : homeFor(role), { replace: true })
  }

  // Back to the password, with the reason if there is one.
  const restart = useCallback((err) => {
    setStep(null)
    setPassword('')
    setBusy(false)
    // A 401 here means the second step took too long, not a wrong password.
    setProblem(err && (err.status === 401 ? { tone: 'warning', title: `${err.message}.` } : loginProblem(err)))
  }, [])

  async function onSubmit(e) {
    e.preventDefault()
    if (!email.trim() || !password) {
      setProblem({ tone: 'error', title: 'Enter your email and password.' })
      return
    }
    setProblem(null)
    setBusy(true)
    try {
      const login = await api('/api/auth/login', {
        method: 'POST',
        body: { email: email.trim(), password },
      })
      if (login.next_step) setStep(login)
      else finishLogin(login)
    } catch (err) {
      setProblem(loginProblem(err))
      setPassword('')
      setBusy(false)
    }
  }

  if (step) {
    const Step = step.next_step === 'mfa_setup' ? SetUpAtLogin : EnterCode
    return (
      <AuthLayout>
        <Step mfaToken={step.mfa_token} onDone={finishLogin} onRestart={restart} />
      </AuthLayout>
    )
  }

  // Messages passed in the address after another page sends the user here.
  let notice = null
  if (params.get('expired')) notice = { tone: 'info', title: 'Your session has expired. Please log in again.' }
  if (params.get('loggedout')) notice = { tone: 'success', title: 'You have been logged out.' }
  if (params.get('verified')) notice = { tone: 'success', title: 'Your account has been activated. You can now log in.' }
  if (params.get('invited')) notice = { tone: 'success', title: 'Your account is ready. Log in with your new password.' }
  if (params.get('reset')) notice = { tone: 'success', title: 'Your password has been reset. Log in with your new password.' }
  const banner = problem || notice

  return (
    <AuthLayout>
      <form className="auth-form" onSubmit={onSubmit} noValidate>
        <div>
          <h2>Log in</h2>
          <p className="sub">Use your work email and password.</p>
        </div>

        {banner && (
          <div className={`banner banner-${banner.tone}`} role={problem ? 'alert' : 'status'}>
            {banner.text ? <strong>{banner.title}</strong> : banner.title}
            {banner.text}
          </div>
        )}

        <div className="field">
          <label htmlFor="email">Email</label>
          <input
            id="email"
            type="email"
            autoComplete="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            autoFocus
          />
        </div>
        <div className="field">
          <label htmlFor="password">Password</label>
          <input
            id="password"
            type="password"
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
        </div>
        <div className="right">
          <Link to="/forgot-password">Forgot password?</Link>
        </div>

        <button className="btn btn-primary btn-wide" type="submit" disabled={busy}>
          {busy ? 'Logging in…' : 'Log In'}
        </button>
        <p className="center" style={{ margin: 0 }}>
          New to Vigil? <Link to="/signup">Start a 14-day free trial</Link>
        </p>
      </form>
    </AuthLayout>
  )
}
