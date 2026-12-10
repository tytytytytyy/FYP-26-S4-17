import { useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { api } from '../api.js'
import AuthLayout from '../components/AuthLayout.jsx'

const EMPTY = { company: '', name: '', email: '', password: '', confirm: '' }
import { PASSWORD_HINT, PASSWORD_MAX, PASSWORD_MIN } from '../password.js'

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/

// Checks the form before sending it, with the messages from E-03 Sign-up Errors.
function validate(form, agreed) {
  const errors = {}
  if (!form.company.trim()) errors.company = 'Enter your company name.'
  if (!form.name.trim()) errors.name = 'Enter your name.'
  if (!EMAIL_RE.test(form.email.trim())) errors.email = 'Enter a valid email address.'
  // Same rule as the backend (schemas.py): 8 to 128 characters, no forced number or symbol.
  if (form.password.length < PASSWORD_MIN) errors.password = `Use at least ${PASSWORD_MIN} characters.`
  else if (form.password.length > PASSWORD_MAX) errors.password = `Use ${PASSWORD_MAX} characters or less.`
  if (form.confirm !== form.password) errors.confirm = 'Passwords do not match.'
  if (!agreed) errors.terms = 'You must accept the terms of use to register.'
  return errors
}

function Field({ id, label, type = 'text', value, onChange, error, hint, autoComplete }) {
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <input
        id={id}
        type={type}
        value={value}
        onChange={onChange}
        autoComplete={autoComplete}
        aria-invalid={error ? 'true' : undefined}
        aria-describedby={error ? `${id}-error` : hint ? `${id}-hint` : undefined}
      />
      {error ? (
        <span className="field-error" id={`${id}-error`}>{error}</span>
      ) : (
        hint && <span className="hint" id={`${id}-hint`}>{hint}</span>
      )}
    </div>
  )
}

// A-02 Start Free Trial (UC-UU-02). Creates the company workspace and its Owner account.
export default function SignUp() {
  const navigate = useNavigate()
  const [form, setForm] = useState(EMPTY)
  const [agreed, setAgreed] = useState(false)
  const [share, setShare] = useState(false) // UC-UU-02 S-1 step 5, unticked by default
  const [errors, setErrors] = useState({})
  const [serverError, setServerError] = useState(null)
  const [busy, setBusy] = useState(false)

  const set = (key) => (e) => setForm({ ...form, [key]: e.target.value })

  async function onSubmit(e) {
    e.preventDefault()
    const found = validate(form, agreed)
    setErrors(found)
    setServerError(null)
    if (Object.keys(found).length > 0) return

    setBusy(true)
    try {
      await api('/api/auth/trial', {
        method: 'POST',
        body: {
          company: form.company.trim(),
          name: form.name.trim(),
          email: form.email.trim(),
          password: form.password,
          share_for_model_improvement: share,
        },
      })
      navigate('/check-email', { state: { email: form.email.trim() } })
    } catch (err) {
      setServerError(err.status === 409 ? 'exists' : err.message)
      setBusy(false)
    }
  }

  return (
    <AuthLayout>
      <form className="auth-form wide" onSubmit={onSubmit} noValidate>
        <div>
          <h2>Start your 14-day free trial</h2>
          <p className="sub">Every feature · 1 sensor · up to 5 members · no card needed</p>
        </div>

        {serverError === 'exists' && (
          <div className="banner banner-error" role="alert">
            An account with this email already exists. <Link to="/login">Log in</Link> or{' '}
            <Link to="/forgot-password">reset your password</Link>.
          </div>
        )}
        {serverError && serverError !== 'exists' && (
          <div className="banner banner-error" role="alert">{serverError}</div>
        )}

        <Field id="company" label="Company name" value={form.company} onChange={set('company')} error={errors.company} autoComplete="organization" />
        <Field id="name" label="Your name" value={form.name} onChange={set('name')} error={errors.name} autoComplete="name" />
        <Field id="email" label="Work email" type="email" value={form.email} onChange={set('email')} error={errors.email} autoComplete="email" />
        <div className="row-2">
          <Field id="password" label="Password" type="password" value={form.password} onChange={set('password')} error={errors.password} autoComplete="new-password" />
          <Field id="confirm" label="Confirm password" type="password" value={form.confirm} onChange={set('confirm')} error={errors.confirm} autoComplete="new-password" />
        </div>
        {!errors.password && <span className="hint" style={{ marginTop: -8 }}>{PASSWORD_HINT}</span>}

        <div>
          <label className="check">
            <input type="checkbox" checked={agreed} onChange={(e) => setAgreed(e.target.checked)} aria-invalid={errors.terms ? 'true' : undefined} />
            <span>I agree to the Terms of Use and Privacy Policy.</span>
          </label>
          {errors.terms && <span className="field-error" style={{ fontSize: 12, color: 'var(--danger)' }}>{errors.terms}</span>}
        </div>
        <label className="check">
          <input type="checkbox" checked={share} onChange={(e) => setShare(e.target.checked)} />
          <span>Optional: share my workspace’s labelled alerts to help improve the detection model. You can change this later in Workspace Settings.</span>
        </label>

        <button className="btn btn-primary btn-wide" type="submit" disabled={busy}>
          {busy ? 'Creating your account…' : 'Create Account'}
        </button>
        <p className="center" style={{ margin: 0 }}>
          Already have an account? <Link to="/login">Log in</Link>
        </p>
      </form>
    </AuthLayout>
  )
}
