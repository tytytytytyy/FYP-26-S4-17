import { useEffect, useState } from 'react'
import { NavLink, Outlet } from 'react-router-dom'
import { api } from '../api.js'
import { getRole } from '../auth.js'
import { canOpen, navFor } from '../nav.js'
import FeedbackDialog from './FeedbackDialog.jsx'
import LogoutDialog from './LogoutDialog.jsx'
import Logo from './Logo.jsx'

function LockIcon() {
  return (
    <svg className="lock" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true">
      <rect x="3" y="7" width="10" height="7" rx="1.5" />
      <path d="M5.5 7V5a2.5 2.5 0 0 1 5 0v2" />
    </svg>
  )
}

function daysLeft(isoDate) {
  const ms = new Date(isoDate).getTime() - Date.now()
  return Math.max(0, Math.ceil(ms / 86400000))
}

// Shared frame for every page after login: sidebar on the left (U-01), page on the right.
export default function AppLayout() {
  const role = getRole()
  const groups = navFor(role)
  const [me, setMe] = useState(null)
  const [confirmLogout, setConfirmLogout] = useState(false)
  const [feedbackOpen, setFeedbackOpen] = useState(false)

  // GET /api/me gives the trial end date. It may not be merged yet, so failure is fine.
  useEffect(() => {
    api('/api/me', { auth: true })
      .then(setMe)
      .catch(() => setMe(null))
  }, [])

  const workspace = me && me.workspace

  return (
    <div className="shell">
      <aside className="sidebar" aria-label="Main menu">
        <Logo small to="/" />
        {workspace && workspace.plan === 'trial' && workspace.trial_ends_at && (
          <div className="trial-note">
            Trial · <strong>{daysLeft(workspace.trial_ends_at)} days left</strong>
          </div>
        )}

        <nav>
          {groups.map((group) => (
            <div className="nav-group" key={group.heading}>
              <div className="nav-heading">{group.heading}</div>
              {group.items.map((item) => {
                const locked = !canOpen(item, role)
                return (
                  <NavLink
                    key={item.path}
                    to={item.path}
                    end
                    className={({ isActive }) =>
                      `nav-link${isActive ? ' active' : ''}${locked ? ' locked' : ''}`
                    }
                    title={locked ? 'Your role cannot open this page' : undefined}
                  >
                    <span>{item.label}</span>
                    {locked && <LockIcon />}
                  </NavLink>
                )
              })}
            </div>
          ))}
        </nav>

        <div className="sidebar-bottom">
          {role !== 'admin' && role !== 'ml_engineer' && (
            <button type="button" className="nav-link" onClick={() => setFeedbackOpen(true)}>
              Send Feedback
            </button>
          )}
          <NavLink to="/profile" className={({ isActive }) => `nav-link${isActive ? ' active' : ''}`}>
            Profile
          </NavLink>
          <button type="button" className="nav-link" onClick={() => setConfirmLogout(true)}>
            Log Out
          </button>
        </div>
      </aside>

      <div className="main">
        <Outlet context={{ me, role }} />
      </div>

      {confirmLogout && <LogoutDialog onCancel={() => setConfirmLogout(false)} />}
      {feedbackOpen && <FeedbackDialog onClose={() => setFeedbackOpen(false)} />}
    </div>
  )
}
