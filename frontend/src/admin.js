// Shared by the admin portal pages (S-01 to S-04). API shape agreed with Tai, formats.md section 6 (UC-AD-07 to 15).
import { ROLE_NAMES } from './auth.js'

export const STAFF_ROLES = ['ml_engineer', 'admin']

export const STATUS_LABEL = { active: 'Active', unverified: 'Unverified', suspended: 'Suspended' }

export function isStaff(role) {
  return STAFF_ROLES.includes(role)
}

export function roleName(role) {
  return ROLE_NAMES[role] || role
}

export function planName(plan) {
  return { trial: 'Trial', subscribed: 'Subscribed', read_only: 'Read only' }[plan] || plan || ''
}

export function shortDate(iso) {
  if (!iso) return ''
  return new Date(iso).toLocaleDateString(undefined, { day: '2-digit', month: 'short', year: 'numeric' })
}

// "07 Dec 2026, 15:02:11" in UTC, so every admin sees the same time for an audit line.
export function utcTime(iso) {
  const d = new Date(iso)
  const p = (n) => String(n).padStart(2, '0')
  const month = d.toLocaleString('en-GB', { month: 'short', timeZone: 'UTC' })
  return `${p(d.getUTCDate())} ${month} ${d.getUTCFullYear()}, ${p(d.getUTCHours())}:${p(d.getUTCMinutes())}:${p(d.getUTCSeconds())}`
}

export function query(params) {
  const q = new URLSearchParams()
  Object.entries(params).forEach(([k, v]) => v !== '' && v !== null && v !== undefined && q.set(k, v))
  return q.toString()
}
