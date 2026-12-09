import { clearSession, getToken, saveSession, tokenIssuedAt } from './auth.js'
// Backend address. Set VITE_API_URL in frontend/.env to change it (for example when deployed).
export const API_URL = import.meta.env.VITE_API_URL || 'http://localhost:8000'

// Turns the backend's error body into one readable sentence.
// FastAPI sends {"detail": "message"}, or a list of field errors for a 422.
function errorMessage(body, status) {
  const detail = body && body.detail
  if (typeof detail === 'string') return detail
  if (Array.isArray(detail) && detail.length > 0) {
    return detail.map((d) => d.msg.replace(/^Value error, /, '')).join('. ')
  }
  if (status >= 500) return 'Something went wrong on our side. Please try again.'
  return 'Request failed. Please try again.'
}

export class ApiError extends Error {
  constructor(message, status) {
    super(message)
    this.status = status
  }
}

/**
 * Calls the backend and returns the JSON reply (or null for 204).
 * auth: true adds the login token. If the server says the session is over (401),
 * the token is cleared and the user is sent back to log in.
 */
export async function api(path, { method = 'GET', body, auth = false } = {}) {
  const headers = {}
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  if (auth) {
    const token = getToken()
    if (!token) {
      clearSession()
      window.location.assign('/login?expired=1')
      throw new ApiError('Your session has expired. Please log in again.', 401)
    }
    headers.Authorization = `Bearer ${token}`
  }

  let res
  try {
    res = await fetch(`${API_URL}${path}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    })
  } catch {
    throw new ApiError('Cannot reach the server. Check that the backend is running.', 0)
  }

  if (res.status === 204) return null
  const data = await res.json().catch(() => null)

  if (!res.ok) {
    if (auth && res.status === 401) {
      clearSession()
      window.location.assign('/login?expired=1')
    }
    throw new ApiError(errorMessage(data, res.status), res.status)
  }
  return data
}

/**
 * Downloads the alerts as a CSV file (U-09, UC-SU-19). Takes the same filters as GET /api/alerts:
 *   downloadAlertsCsv({ status: 'New', severity: 'High', q: '10.0.0.5' })
 */
export async function downloadAlertsCsv(filters = {}) {
  const token = getToken()
  if (!token) {
    clearSession()
    window.location.assign('/login?expired=1')
    return
  }
  const params = new URLSearchParams()
  Object.entries(filters).forEach(([key, value]) => {
    if (value !== undefined && value !== null && value !== '') params.set(key, value)
  })
  const query = params.toString() ? `?${params}` : ''
  let res
  try {
    res = await fetch(`${API_URL}/api/alerts/export.csv${query}`, {
      headers: { Authorization: `Bearer ${token}` },
    })
  } catch {
    throw new ApiError('Cannot reach the server. Check that the backend is running.', 0)
  }
  if (res.status === 401) {
    clearSession()
    window.location.assign('/login?expired=1')
    return
  }
  if (!res.ok) {
    const body = await res.json().catch(() => null)
    throw new ApiError(errorMessage(body, res.status), res.status)
  }
  // Same name the backend gives it: vigil-alerts-20261205-2130.csv (the browser cannot read that header cross-site).
  const d = new Date()
  const pad = (n) => String(n).padStart(2, '0')
  const stamp = `${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}-${pad(d.getHours())}${pad(d.getMinutes())}`
  const link = document.createElement('a')
  link.href = URL.createObjectURL(await res.blob())
  link.download = `vigil-alerts-${stamp}.csv`
  document.body.appendChild(link)
  link.click()
  link.remove()
  setTimeout(() => URL.revokeObjectURL(link.href), 1000)
}


// ---------- Session renewal (NFR-S3: log out after 30 minutes without activity) ----------
// Each login token lasts 30 minutes. While the user clicks, types, moves the mouse or scrolls,
// the token is swapped for a fresh one in the background, so the 30 minutes count from the
// last activity instead of from login. Live alerts and dashboard polling do not count as
// activity, so a dashboard left open with nobody there still logs out.
const RENEW_AFTER_MS = 2 * 60 * 1000 // renew once the token is over 2 minutes old
const CHECK_EVERY_MS = 10 * 1000 // look at most once every 10 seconds
const ACTIVITY_EVENTS = ['click', 'keydown', 'mousemove', 'scroll']

export function keepSessionAlive() {
  let lastCheck = 0
  let renewing = false

  async function renew(token) {
    renewing = true
    try {
      // Plain fetch, not api(): a failed renewal must not redirect. If the session really
      // ended, the next normal request sends the user to log in.
      const res = await fetch(`${API_URL}/api/me/refresh`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}` },
      })
      // Only keep the new token if nobody logged out or in again while we waited.
      if (res.ok && getToken() === token) {
        const data = await res.json()
        saveSession(data.access_token, data.role)
      }
    } catch {
      // Server unreachable: try again on the next activity.
    } finally {
      renewing = false
    }
  }

  function onActivity() {
    const now = Date.now()
    if (renewing || now - lastCheck < CHECK_EVERY_MS) return
    lastCheck = now
    const token = getToken() // null when logged out or already expired: nothing to renew
    if (!token) return
    const issuedAt = tokenIssuedAt(token)
    if (issuedAt !== null && now - issuedAt >= RENEW_AFTER_MS) renew(token)
  }

  // capture: true also catches scrolling inside panels, since scroll events do not bubble.
  ACTIVITY_EVENTS.forEach((event) =>
    window.addEventListener(event, onActivity, { capture: true, passive: true }),
  )
}