import { Navigate, useLocation } from 'react-router-dom'
import { getRole, isLoggedIn } from '../auth.js'
import { homeFor } from '../nav.js'

// Sends anyone without a valid login token to the log in page, then back here after logging in.
export default function RequireAuth({ children }) {
  const location = useLocation()
  if (!isLoggedIn()) {
    return <Navigate to="/login" replace state={{ from: location.pathname }} />
  }
  return children
}

// The opposite: someone already logged in skips the log in and sign up pages
// and goes to their own home page (customers to the dashboard, staff to their portal).
export function GuestOnly({ children }) {
  if (isLoggedIn()) return <Navigate to={homeFor(getRole())} replace />
  return children
}
