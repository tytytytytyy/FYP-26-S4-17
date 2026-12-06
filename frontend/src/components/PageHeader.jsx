import { ROLE_NAMES } from '../auth.js'

// Title row at the top of every page: title and subtitle on the left, Live chip and role on the right (U-01).
export default function PageHeader({ title, subtitle, role, live = false, children }) {
  return (
    <header className="page-head">
      <div>
        <h1>{title}</h1>
        {subtitle && <p>{subtitle}</p>}
      </div>
      <div className="head-right">
        {children}
        {live && <span className="chip chip-live">Live</span>}
        <span className="user-chip">
          <span className="avatar" aria-hidden="true" />
          {ROLE_NAMES[role] || role}
        </span>
      </div>
    </header>
  )
}
