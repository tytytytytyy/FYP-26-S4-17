import { clearSession, getToken } from './auth.js'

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
