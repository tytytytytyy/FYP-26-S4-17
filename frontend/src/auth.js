// Keeps the login token in the browser. Each token lasts 30 minutes; api.js swaps it for a fresh
// one while the user is active, so the session only ends after 30 minutes without activity.
const TOKEN_KEY = 'vigil_token'
const ROLE_KEY = 'vigil_role'

export const ROLE_NAMES = {
  owner: 'Workspace Owner',
  soc_manager: 'SOC Manager',
  analyst: 'Analyst',
  senior_analyst: 'Senior Analyst',
  it_admin: 'IT Administrator',
  ml_engineer: 'ML Engineer',
  admin: 'Admin',
}

export function saveSession(token, role) {
  localStorage.setItem(TOKEN_KEY, token)
  localStorage.setItem(ROLE_KEY, role)
}

export function clearSession() {
  localStorage.removeItem(TOKEN_KEY)
  localStorage.removeItem(ROLE_KEY)
}

export function getRole() {
  return localStorage.getItem(ROLE_KEY)
}

// Reads the claims inside the token (not checked here; the backend checks the signature).
function readClaims(token) {
  try {
    const part = token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/')
    return JSON.parse(atob(part))
  } catch {
    return null
  }
}

// Reads the expiry time inside the token so we can skip a request we know will fail.
function isExpired(token) {
  const payload = readClaims(token)
  return !payload || (typeof payload.exp === 'number' && payload.exp * 1000 <= Date.now())
}

// When the token was issued, in milliseconds, or null if it cannot be read.
export function tokenIssuedAt(token) {
  const payload = readClaims(token)
  return payload && typeof payload.iat === 'number' ? payload.iat * 1000 : null
}

export function getToken() {
  const token = localStorage.getItem(TOKEN_KEY)
  if (!token) return null
  if (isExpired(token)) {
    clearSession()
    return null
  }
  return token
}

export function isLoggedIn() {
  return getToken() !== null
}
