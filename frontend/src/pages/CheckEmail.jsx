import { Link, useLocation } from 'react-router-dom'
import { CenteredCard } from '../components/AuthLayout.jsx'

// A-03 Check Your Email (UC-UU-02 step 12). Shown right after sign-up.
export default function CheckEmail() {
  const email = useLocation().state?.email

  return (
    <CenteredCard>
      <svg className="status-icon" viewBox="0 0 24 24" fill="none" stroke="#2563eb" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
        <rect x="3" y="5" width="18" height="14" rx="2" />
        <path d="M3 7l9 6 9-6" />
      </svg>
      <h1>Check your email</h1>
      <p>
        We sent an activation link to <strong>{email || 'your email address'}</strong>. The link works
        once and expires in 24 hours.
      </p>
      <Link className="btn btn-primary btn-wide" to="/login">
        Go to Log In
      </Link>
      <p className="muted">
        Wrong address? <Link to="/signup">Go back</Link>
      </p>
    </CenteredCard>
  )
}
