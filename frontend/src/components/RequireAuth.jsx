import { Navigate, useLocation } from 'react-router-dom'
import { isLoggedIn } from '../auth.js'

// Sends anyone without a valid login token to the log in page, then back here after logging in.
export default function RequireAuth({ children }) {
  const location = useLocation()
  if (!isLoggedIn()) {
    return <Navigate to="/login" replace state={{ from: location.pathname }} />
  }
  return children
}

// The opposite: someone already logged in skips the log in and sign up pages.
export function GuestOnly({ children }) {
  if (isLoggedIn()) return <Navigate to="/dashboard" replace />
  return children
}
