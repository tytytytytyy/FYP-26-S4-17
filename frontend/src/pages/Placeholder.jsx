import { Link, useLocation, useOutletContext } from 'react-router-dom'
import PageHeader from '../components/PageHeader.jsx'
import { ALL_PAGES } from '../nav.js'

const EXTRA = {
  '/feedback': { label: 'Send Feedback', owner: 'Jerome' },
  '/profile': { label: 'Profile', owner: 'Tai' },
}

// Stand-in for pages that are not built yet. Replace it in App.jsx with the real page.
export default function Placeholder() {
  const { pathname } = useLocation()
  const { role } = useOutletContext()
  const page = ALL_PAGES.find((p) => p.path === pathname) || EXTRA[pathname] || { label: 'Page', owner: '' }

  return (
    <>
      <PageHeader title={page.label} role={role} />
      <section className="card placeholder">
        <h2>This page is being built</h2>
        <p>
          {page.owner && page.owner !== 'Later sprint' ? `Owner: ${page.owner}. ` : ''}
          {page.owner === 'Later sprint' ? 'Planned for a later sprint. ' : ''}
          <Link to="/">Back to start</Link>
        </p>
      </section>
    </>
  )
}
