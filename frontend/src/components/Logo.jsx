import { Link } from 'react-router-dom'

// Vigil wordmark: an eye with a spiral iris, followed by the name.
export default function Logo({ tone = 'dark', small = false, to = '/' }) {
  const className = `logo logo-${tone === 'light' ? 'light' : 'dark'}${small ? ' logo-small' : ''}`
  return (
    <Link className={className} to={to} aria-label="Vigil home">
      <svg viewBox="0 0 40 40" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden="true">
        <path d="M3 20c4-7 10-11 17-11s13 4 17 11c-4 7-10 11-17 11S7 27 3 20z" />
        <path d="M20 14a6 6 0 1 1-6 6 4 4 0 0 1 4-4 2.5 2.5 0 0 1 2.5 2.5" />
      </svg>
      <span>Vigil</span>
    </Link>
  )
}
