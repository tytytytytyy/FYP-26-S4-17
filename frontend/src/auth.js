// Keeps the login token in the browser. The backend token lasts 30 minutes.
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

// Reads the expiry time inside the token so we can skip a request we know will fail.
function isExpired(token) {
  try {
    const part = token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/')
    const payload = JSON.parse(atob(part))
    return typeof payload.exp === 'number' && payload.exp * 1000 <= Date.now()
  } catch {
    return true
  }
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
