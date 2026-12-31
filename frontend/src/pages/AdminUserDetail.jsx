import { useCallback, useEffect, useState } from 'react'
import { Link, useOutletContext, useParams } from 'react-router-dom'
import { api } from '../api.js'
import { isStaff, planName, roleName, shortDate, STAFF_ROLES } from '../admin.js'
import AdminConfirmDialog from '../components/AdminConfirmDialog.jsx'
import PageHeader from '../components/PageHeader.jsx'
import StatusPill from '../components/StatusPill.jsx'

// S-02 View User, Change Role, Suspend (UC-AD-09 to 12). Delete is Sprint 5.
export default function AdminUserDetail() {
  const { id } = useParams()
  const { role, me } = useOutletContext()
  const [user, setUser] = useState(null)
  const [error, setError] = useState('')
  const [notFound, setNotFound] = useState(false)
  const [newRole, setNewRole] = useState('')
  const [dialog, setDialog] = useState(null) // 'role' | 'suspend' | 'unsuspend' | 'mfa'
  const [done, setDone] = useState('')

  const load = useCallback(() => {
    setError('')
    api(`/api/admin/users/${id}`, { auth: true })
      .then((u) => {
        setUser(u)
        setNewRole(u.role)
      })
      .catch((err) => (err.status === 404 ? setNotFound(true) : setError(err.message)))
  }, [id])

  useEffect(load, [load])

  const self = me && user && me.id === user.id
  const staff = user && isStaff(user.role)
  const suspended = user && user.status === 'suspended'

  async function changeRole({ password }) {
    const updated = await api(`/api/admin/users/${id}/role`, {
      method: 'PATCH',
      auth: true,
      body: { role: newRole, admin_password: password },
    })
    setUser(updated)
    setDialog(null)
    setDone(`Role changed to ${roleName(updated.role)}.`)
  }

  async function setSuspended(action, { reason, password }) {
    const updated = await api(`/api/admin/users/${id}/${action}`, {
      method: 'POST',
      auth: true,
      body: { reason, admin_password: password },
    })
    setUser(updated)
    setDialog(null)
    setDone(action === 'suspend' ? 'Account suspended. They can no longer log in.' : 'Account unsuspended. They can log in again.')
  }

  async function resetMfa({ reason, password }) {
    const updated = await api(`/api/admin/users/${id}/mfa/reset`, {
      method: 'POST',
      auth: true,
      body: { reason, admin_password: password },
    })
    setUser(updated)
    setDialog(null)
    setDone('Two-step login reset. They have been logged out.')
  }

  if (notFound) {
    return (
      <>
        <div className="crumbs">
          <Link to="/admin/users">User Accounts</Link>
        </div>
        <PageHeader title="Account not found" role={role} />
        <section className="card sensors-card">
          <p>This account does not exist. It may have been deleted.</p>
        </section>
      </>
    )
  }

  return (
    <>
      <div className="crumbs">
        <Link to="/admin/users">User Accounts</Link> / {user ? user.name : '…'}
      </div>
      <PageHeader title={user ? user.name : 'Account'} subtitle="User account details" role={role} />
      {error && (
        <div className="banner banner-error page-banner" role="alert">
          {error}{' '}
          <button type="button" className="link-button" onClick={load}>
            Try again
          </button>
        </div>
      )}
      {done && <div className="banner banner-success page-banner" role="status">{done}</div>}

      {user && (
        <div className="admin-detail">
          <section className="card sensors-card">
            <h3>Account</h3>
            <dl className="sensors-details">
              <div>
                <dt>Name</dt>
                <dd>{user.name}</dd>
              </div>
              <div>
                <dt>Email</dt>
                <dd>{user.email}</dd>
              </div>
              <div>
                <dt>Type</dt>
                <dd>{staff ? 'Vigil staff' : 'Customer'}</dd>
              </div>
              <div>
                <dt>{staff ? 'Staff role' : 'Workspace role'}</dt>
                <dd>{roleName(user.role)}</dd>
              </div>
              {!staff && (
                <>
                  <div>
                    <dt>Workspace</dt>
                    <dd>{user.company || '-'}</dd>
                  </div>
                  <div>
                    <dt>Plan</dt>
                    <dd>{planName(user.plan) || '-'}</dd>
                  </div>
                </>
              )}
              <div>
                <dt>Status</dt>
                <dd>
                  <StatusPill status={user.status} />
                </dd>
              </div>
              <div>
                <dt>Email verified</dt>
                <dd>{user.email_verified ? 'Yes' : 'Not yet'}</dd>
              </div>
              <div>
                <dt>Two-step login</dt>
                <dd>{user.mfa_enabled ? 'On' : 'Off'}</dd>
              </div>
              <div>
                <dt>Created</dt>
                <dd className="mono">{shortDate(user.created_at)}</dd>
              </div>
            </dl>
          </section>

          <section className="card sensors-card">
            <h3>Actions</h3>
            {self && <p className="small muted">This is your own account. Another admin has to change or suspend it.</p>}
            {staff && (
              <div className="field">
                <label htmlFor="staff-role">Staff role (staff only)</label>
                <select id="staff-role" value={newRole} onChange={(e) => setNewRole(e.target.value)} disabled={self || suspended}>
                  {STAFF_ROLES.map((r) => (
                    <option key={r} value={r}>
                      {roleName(r)}
                    </option>
                  ))}
                </select>
              </div>
            )}
            {staff && (
              <button
                type="button"
                className="btn"
                disabled={self || suspended || newRole === user.role}
                onClick={() => {
                  setDone('')
                  setDialog('role')
                }}
              >
                Change Role
              </button>
            )}
            {staff && suspended && <p className="small muted">Unsuspend the account before changing its role.</p>}
            {!staff && <p className="small muted">Customer roles are changed by the Workspace Owner on their Team page.</p>}
            <button
              type="button"
              className={suspended ? 'btn' : 'btn btn-danger-outline'}
              disabled={self}
              onClick={() => {
                setDone('')
                setDialog(suspended ? 'unsuspend' : 'suspend')
              }}
            >
              {suspended ? 'Unsuspend User' : 'Suspend User'}
            </button>
            {user.mfa_enabled && !self && (
              <button
                type="button"
                className="btn"
                onClick={() => {
                  setDone('')
                  setDialog('mfa')
                }}
              >
                Reset Two-Step Login
              </button>
            )}
          </section>
        </div>
      )}

      {dialog === 'role' && (
        <AdminConfirmDialog
          title={`Change role to ${roleName(newRole)}?`}
          text={`${user.name} is logged out now and sees the ${newRole === 'admin' ? 'Admin portal' : 'ML Engineer portal'} when they log in again.`}
          confirmLabel="Change Role"
          onConfirm={changeRole}
          onCancel={() => setDialog(null)}
        />
      )}
      {dialog === 'suspend' && (
        <AdminConfirmDialog
          title="Suspend this user?"
          text="They are logged out now and cannot log in. Any open alerts assigned to them go back to the unassigned queue."
          confirmLabel="Suspend"
          danger
          askReason
          onConfirm={(v) => setSuspended('suspend', v)}
          onCancel={() => setDialog(null)}
        />
      )}
      {dialog === 'mfa' && (
        <AdminConfirmDialog
          title="Reset two-step login?"
          text="Only do this if they lost their phone and backup codes, and you have checked it is really them. They are logged out now."
          confirmLabel="Reset"
          danger
          askReason
          onConfirm={resetMfa}
          onCancel={() => setDialog(null)}
        />
      )}
      {dialog === 'unsuspend' && (
        <AdminConfirmDialog
          title="Unsuspend this user?"
          text="They will be able to log in again."
          confirmLabel="Unsuspend"
          askReason
          onConfirm={(v) => setSuspended('unsuspend', v)}
          onCancel={() => setDialog(null)}
        />
      )}
    </>
  )
}
