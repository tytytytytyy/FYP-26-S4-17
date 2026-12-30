import { useCallback, useEffect, useState } from 'react'
import { useOutletContext } from 'react-router-dom'
import { api } from '../api.js'
import { roleName, shortDate } from '../admin.js'
import PageHeader from '../components/PageHeader.jsx'

// Roles that can be invited (formats.md section 11). Only the Owner can invite a SOC Manager,
// so a SOC Manager does not see that option (the backend also refuses it with 403).
const INVITE_ROLES = ['soc_manager', 'senior_analyst', 'analyst', 'it_admin']
const STATUS = {
  active: 'Active',
  invited: 'Invited',
  invite_expired: 'Invite expired',
  suspended: 'Suspended',
}
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/

// Team (UC-PU-06): the Owner or a SOC Manager sees who is in the workspace and invites new members.
export default function TeamPage() {
  const { role } = useOutletContext()
  const roles = INVITE_ROLES.filter((r) => role === 'owner' || r !== 'soc_manager')
  const empty = { name: '', email: '', role: 'analyst' }

  const [members, setMembers] = useState(null)
  const [loadError, setLoadError] = useState('')
  const [form, setForm] = useState(empty)
  const [tried, setTried] = useState(false)
  const [busy, setBusy] = useState(false)
  const [notice, setNotice] = useState(null) // { tone, text }
  const [cancelling, setCancelling] = useState(null) // the member whose invite is being cancelled

  const load = useCallback(() => {
    setLoadError('')
    api('/api/team/members', { auth: true })
      .then((d) => setMembers(d.items))
      .catch((err) => setLoadError(err.message))
  }, [])

  useEffect(load, [load])

  const set = (k) => (e) => setForm((f) => ({ ...f, [k]: e.target.value }))
  const problems = {
    name: !form.name.trim() && 'Enter their full name.',
    email: !form.email.trim() ? 'Enter their work email.' : !EMAIL_RE.test(form.email.trim()) && 'Enter a valid email address.',
  }
  const show = (k) => tried && problems[k]

  async function invite(e) {
    e.preventDefault()
    setTried(true)
    setNotice(null)
    if (Object.values(problems).some(Boolean)) return
    setBusy(true)
    try {
      const m = await api('/api/team/invites', {
        method: 'POST',
        auth: true,
        body: { name: form.name.trim(), email: form.email.trim(), role: form.role },
      })
      setNotice({ tone: 'success', text: `Invite sent to ${m.email}. The link works for 24 hours.` })
      setForm(empty)
      setTried(false)
      load()
    } catch (err) {
      setNotice({ tone: 'error', text: err.message })
    } finally {
      setBusy(false)
    }
  }

  async function resend(m) {
    setNotice(null)
    try {
      await api(`/api/team/invites/${m.id}/resend`, { method: 'POST', auth: true })
      setNotice({ tone: 'success', text: `A new invite was sent to ${m.email}. The old link no longer works.` })
      load()
    } catch (err) {
      setNotice({ tone: 'error', text: err.message })
    }
  }

  async function cancel(m) {
    setNotice(null)
    try {
      await api(`/api/team/invites/${m.id}`, { method: 'DELETE', auth: true })
      setNotice({ tone: 'success', text: `The invite for ${m.email} was cancelled.` })
      load()
    } catch (err) {
      setNotice({ tone: 'error', text: err.message })
    } finally {
      setCancelling(null)
    }
  }

  // A SOC Manager cannot resend or cancel a SOC Manager invite, so those buttons are hidden for them.
  const canManage = (m) =>
    (m.status === 'invited' || m.status === 'invite_expired') && (role === 'owner' || m.role !== 'soc_manager')

  return (
    <>
      <PageHeader title="Team" subtitle="People in your workspace and their roles." role={role} />
      {notice && (
        <div className={`banner banner-${notice.tone} page-banner`} role={notice.tone === 'error' ? 'alert' : 'status'}>
          {notice.text}
        </div>
      )}

      <form className="card sensors-card" onSubmit={invite} noValidate>
        <h3>Invite a member</h3>
        <div className="staff-grid">
          <div className="field">
            <label htmlFor="t-name">Full name</label>
            <input id="t-name" value={form.name} onChange={set('name')} maxLength={100} aria-invalid={!!show('name')} />
            {show('name') && <span className="field-error">{problems.name}</span>}
          </div>
          <div className="field">
            <label htmlFor="t-email">Work email</label>
            <input id="t-email" type="email" value={form.email} onChange={set('email')} aria-invalid={!!show('email')} />
            {show('email') && <span className="field-error">{problems.email}</span>}
          </div>
          <div className="field">
            <label htmlFor="t-role">Role</label>
            <select id="t-role" value={form.role} onChange={set('role')}>
              {roles.map((r) => (
                <option key={r} value={r}>
                  {roleName(r)}
                </option>
              ))}
            </select>
          </div>
        </div>
        <span className="hint">
          We send a 24-hour link. They set their own password. Trial workspaces allow 5 people, including you and
          waiting invites.
        </span>
        <div>
          <button type="submit" className="btn btn-primary" disabled={busy}>
            {busy ? 'Sending…' : 'Send Invite'}
          </button>
        </div>
      </form>

      <section className="card sensors-card">
        <h3>Members</h3>
        {loadError && (
          <div className="banner banner-error">
            {loadError}{' '}
            <button type="button" className="link-button" onClick={load}>
              Try again
            </button>
          </div>
        )}
        {!members ? (
          !loadError && <p className="muted">Loading members…</p>
        ) : (
          <table className="sensors-table team-table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Email</th>
                <th>Role</th>
                <th>Status</th>
                <th>Added</th>
                <th>
                  <span className="sr-only">Actions</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {members.map((m) => (
                <tr key={m.id}>
                  <td>{m.name}</td>
                  <td>{m.email}</td>
                  <td>{roleName(m.role)}</td>
                  <td>
                    <span className={`status-pill member-${m.status}`}>{STATUS[m.status] || m.status}</span>
                    {m.invite_expires_at && (
                      <div className="small muted">Link works until {shortDate(m.invite_expires_at)}</div>
                    )}
                  </td>
                  <td className="mono nowrap">{shortDate(m.joined_at)}</td>
                  <td className="nowrap">
                    {canManage(m) && (
                      <>
                        <button type="button" className="btn btn-sm" onClick={() => resend(m)}>
                          Resend
                        </button>{' '}
                        <button type="button" className="btn btn-sm btn-danger-outline" onClick={() => setCancelling(m)}>
                          Cancel Invite
                        </button>
                      </>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      {cancelling && (
        <div className="overlay" onClick={() => setCancelling(null)}>
          <div className="card dialog dialog-wide" role="dialog" aria-modal="true" aria-labelledby="cancel-title" onClick={(e) => e.stopPropagation()}>
            <h2 id="cancel-title">Cancel the invite for {cancelling.name}?</h2>
            <p>Their link stops working and the email can be invited again.</p>
            <div className="dialog-actions">
              <button type="button" className="btn" onClick={() => setCancelling(null)}>
                Keep Invite
              </button>
              <button type="button" className="btn btn-danger" onClick={() => cancel(cancelling)}>
                Cancel Invite
              </button>
            </div>
          </div>
        </div>
      )}
    </>
  )
}
