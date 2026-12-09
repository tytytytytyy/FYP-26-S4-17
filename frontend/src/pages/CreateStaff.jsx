import { useState } from 'react'
import { Link, useOutletContext } from 'react-router-dom'
import { api } from '../api.js'
import { roleName, STAFF_ROLES } from '../admin.js'
import PageHeader from '../components/PageHeader.jsx'

const EMPTY = { name: '', email: '', role: 'ml_engineer', password: '' }
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/

// S-03 Create Staff Account (UC-AD-07). Vigil staff only: ML Engineer or Admin.
export default function CreateStaff() {
  const { role } = useOutletContext()
  const [form, setForm] = useState(EMPTY)
  const [tried, setTried] = useState(false)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [created, setCreated] = useState(null)

  const set = (k) => (e) => setForm((f) => ({ ...f, [k]: e.target.value }))
  const problems = {
    name: !form.name.trim() && 'Enter their full name.',
    email: !form.email.trim() ? 'Enter their work email.' : !EMAIL_RE.test(form.email.trim()) && 'Enter a valid email address.',
    password: !form.password && 'Enter your own password to confirm.',
  }

  async function submit(e) {
    e.preventDefault()
    setTried(true)
    setCreated(null)
    if (Object.values(problems).some(Boolean)) return
    setBusy(true)
    setError('')
    try {
      const user = await api('/api/admin/staff', {
        method: 'POST',
        auth: true,
        body: { name: form.name.trim(), email: form.email.trim(), role: form.role, admin_password: form.password },
      })
      setCreated(user)
      setForm(EMPTY)
      setTried(false)
    } catch (err) {
      setError(err.message)
      setForm((f) => ({ ...f, password: '' }))
    } finally {
      setBusy(false)
    }
  }

  const show = (k) => tried && problems[k]

  return (
    <>
      <PageHeader title="Create Staff Account" subtitle="Only Vigil staff roles: ML Engineer or Admin." role={role} />
      {created && (
        <div className="banner banner-success page-banner" role="status">
          <strong>Account created for {created.name}.</strong>
          We sent a 24-hour activation link to {created.email}. They set their own password.{' '}
          <Link to={`/admin/users/${created.id}`}>View account</Link>
        </div>
      )}
      {error && <div className="banner banner-error page-banner" role="alert">{error}</div>}

      <form className="card sensors-card" onSubmit={submit} noValidate>
        <div className="staff-grid">
          <div className="field">
            <label htmlFor="s-name">Full name</label>
            <input id="s-name" value={form.name} onChange={set('name')} maxLength={100} aria-invalid={!!show('name')} />
            {show('name') && <span className="field-error">{problems.name}</span>}
          </div>
          <div className="field">
            <label htmlFor="s-email">Work email</label>
            <input id="s-email" type="email" value={form.email} onChange={set('email')} aria-invalid={!!show('email')} />
            {show('email') && <span className="field-error">{problems.email}</span>}
          </div>
          <div className="field">
            <label htmlFor="s-role">Staff role</label>
            <select id="s-role" value={form.role} onChange={set('role')}>
              {STAFF_ROLES.map((r) => (
                <option key={r} value={r}>
                  {roleName(r)}
                </option>
              ))}
            </select>
          </div>
          <div className="field">
            <label htmlFor="s-password">Your password</label>
            <input
              id="s-password"
              type="password"
              autoComplete="current-password"
              value={form.password}
              onChange={set('password')}
              aria-invalid={!!show('password')}
            />
            {show('password') && <span className="field-error">{problems.password}</span>}
          </div>
        </div>
        <span className="hint">We send a 24-hour activation link. They set their own password.</span>
        <div>
          <button type="submit" className="btn btn-primary" disabled={busy}>
            {busy ? 'Creating…' : 'Create and Send Invite'}
          </button>
        </div>
      </form>
    </>
  )
}
