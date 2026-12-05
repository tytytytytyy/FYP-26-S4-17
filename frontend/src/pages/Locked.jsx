import { Link, useOutletContext } from 'react-router-dom'
import PageHeader from '../components/PageHeader.jsx'
import { ROLE_NAMES } from '../auth.js'
import { homeFor } from '../nav.js'

function joinRoles(roles) {
  const names = roles.map((r) => `${ROLE_NAMES[r] || r}s`)
  if (names.length <= 1) return names.join('')
  return `${names.slice(0, -1).join(', ')} and ${names[names.length - 1]}`
}

// E-05 Locked Page (no permission). Shown when someone opens a page their role cannot use.
export default function Locked({ item }) {
  const { role } = useOutletContext()
  let who = 'other roles'
  if (item.path.startsWith('/admin')) who = 'Vigil Admin staff'
  else if (item.path.startsWith('/ml/')) who = 'Vigil ML Engineers'
  else if (role === 'admin' || role === 'ml_engineer') who = 'customer workspace members'
  else if (item.roles) who = joinRoles(item.roles)

  return (
    <>
      <PageHeader title={item.label} role={role} />
      <section className="card placeholder">
        <h2>Only {who} can open {item.label}</h2>
        <p>Ask your Workspace Owner if you need access.</p>
        <Link className="btn" to={homeFor(role)}>
          {homeFor(role) === '/dashboard' ? 'Back to Dashboard' : 'Back to Home'}
        </Link>
      </section>
    </>
  )
}
