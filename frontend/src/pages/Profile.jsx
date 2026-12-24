import { useEffect, useState } from 'react'
import { useOutletContext } from 'react-router-dom'
import { api } from '../api.js'
import { ROLE_NAMES, saveSession } from '../auth.js'
import PageHeader from '../components/PageHeader.jsx'
import TwoStepCard from '../components/TwoStepCard.jsx'
import { PASSWORD_HINT, PASSWORD_MAX, PASSWORD_MIN } from '../password.js'

function formatDate(iso) {
  if (!iso) return 'Not available'
  return new Date(iso).toLocaleDateString(undefined, { day: '2-digit', month: 'short', year: 'numeric' })
}

function planText(workspace) {
  if (workspace.plan === 'trial') return `Trial, ends ${formatDate(workspace.trial_ends_at)}`
  if (workspace.plan === 'subscribed') return 'Subscribed'
  return 'Read only'
}

// U-13 Profile and Password (UC-SU-04, 05, 06, same for Admin and ML Engineer).
export default function Profile() {
  const { role } = useOutletContext()
  const [me, setMe] = useState(null)
  const [loadError, setLoadError] = useState(false)

  // Your details
  const [name, setName] = useState('')
  const [nameMsg, setNameMsg] = useState(null)
  const [savingName, setSavingName] = useState(false)

  // Change password
  const [current, setCurrent] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [confirm, setConfirm] = useState('')
  const [passwordMsg, setPasswordMsg] = useState(null)
  const [savingPassword, setSavingPassword] = useState(false)

  function load() {
    setLoadError(false)
    api('/api/me', { auth: true })
      .then((data) => {
        setMe(data)
        setName(data.name)
      })
      .catch(() => setLoadError(true))
  }

  useEffect(load, [])

  async function saveName(e) {
    e.preventDefault()
    if (!name.trim()) {
      setNameMsg({ ok: false, text: 'Enter your name.' })
      return
    }
    setSavingName(true)
    try {
      const data = await api('/api/me', { method: 'PATCH', body: { name: name.trim() }, auth: true })
      setMe(data)
      setName(data.name)
      setNameMsg({ ok: true, text: 'Profile updated.' })
    } catch (err) {
      setNameMsg({ ok: false, text: err.message })
    }
    setSavingName(false)
  }

  async function changePassword(e) {
    e.preventDefault()
    if (newPassword.length < PASSWORD_MIN || newPassword.length > PASSWORD_MAX) {
      setPasswordMsg({ ok: false, text: `Use ${PASSWORD_MIN} to ${PASSWORD_MAX} characters.` })
      return
    }
    if (newPassword !== confirm) {
      setPasswordMsg({ ok: false, text: 'Passwords do not match.' })
      return
    }
    setSavingPassword(true)
    try {
      const data = await api('/api/me/password', {
        method: 'POST',
        body: { current_password: current, new_password: newPassword },
        auth: true,
      })
      // Other devices are signed out; this one keeps going with the new token.
      saveSession(data.access_token, data.role)
      setCurrent('')
      setNewPassword('')
      setConfirm('')
      setPasswordMsg({ ok: true, text: 'Password changed successfully.' })
    } catch (err) {
      setPasswordMsg({ ok: false, text: err.message })
    }
    setSavingPassword(false)
  }

  return (
    <>
      <PageHeader title="Profile" subtitle="Your details, password and two-step login." role={role} />

      {loadError && (
        <div className="banner banner-error" role="alert">
          Your profile could not be loaded. <button type="button" className="link-button" onClick={load}>Try again</button>
        </div>
      )}
      {!me && !loadError && <p className="muted">Loading profile…</p>}

      {me && (
        <div className="profile-grid">
          <form className="card panel profile-card" onSubmit={saveName} noValidate>
            <div className="panel-head"><h2>Your details</h2></div>
            <div className="field">
              <label htmlFor="name">Name</label>
              <input id="name" value={name} onChange={(e) => setName(e.target.value)} maxLength={100} autoComplete="name" />
            </div>
            <div className="field">
              <label htmlFor="email">Email</label>
              <input id="email" type="email" value={me.email} disabled />
            </div>
            <dl className="profile-facts">
              <div><dt>{me.workspace ? 'Workspace role' : 'Role'}</dt><dd>{ROLE_NAMES[me.role] || me.role}</dd></div>
              {me.workspace && <div><dt>Workspace plan</dt><dd>{planText(me.workspace)}</dd></div>}
              <div><dt>Account created</dt><dd>{formatDate(me.created_at)}</dd></div>
            </dl>
            {nameMsg && (
              <div className={`banner ${nameMsg.ok ? 'banner-success' : 'banner-error'}`} role="status">{nameMsg.text}</div>
            )}
            <div>
              <button type="submit" className="btn btn-primary" disabled={savingName || name.trim() === me.name}>
                {savingName ? 'Saving…' : 'Save Changes'}
              </button>
            </div>
          </form>

          <form className="card panel profile-card" onSubmit={changePassword} noValidate>
            <div className="panel-head"><h2>Change password</h2></div>
            <div className="field">
              <label htmlFor="current-password">Current password</label>
              <input id="current-password" type="password" autoComplete="current-password" value={current} onChange={(e) => setCurrent(e.target.value)} />
            </div>
            <div className="field">
              <label htmlFor="new-password">New password</label>
              <input id="new-password" type="password" autoComplete="new-password" value={newPassword} onChange={(e) => setNewPassword(e.target.value)} />
            </div>
            <div className="field">
              <label htmlFor="confirm-password">Confirm new password</label>
              <input id="confirm-password" type="password" autoComplete="new-password" value={confirm} onChange={(e) => setConfirm(e.target.value)} />
              <span className="hint">{PASSWORD_HINT} Your other devices will be logged out.</span>
            </div>
            {passwordMsg && (
              <div className={`banner ${passwordMsg.ok ? 'banner-success' : 'banner-error'}`} role="status">{passwordMsg.text}</div>
            )}
            <div>
              <button type="submit" className="btn btn-primary" disabled={savingPassword || !current || !newPassword || !confirm}>
                {savingPassword ? 'Updating…' : 'Update Password'}
              </button>
            </div>
          </form>

          <TwoStepCard />
        </div>
      )}
    </>
  )
}