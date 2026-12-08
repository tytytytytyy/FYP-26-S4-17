// Every page in the app, which sidebar group it sits in and which roles can open it.
// To add your page: set `element` for its path in App.jsx. Leave `roles` out if every role can open it.
// Roles come from the backend: owner, soc_manager, senior_analyst, analyst, it_admin, ml_engineer, admin.
// Whitelist has no roles list because every member can view it; only owner + soc_manager can change it (on the page itself).

export const CUSTOMER_NAV = [
  {
    heading: 'Monitor',
    items: [
      { path: '/dashboard', label: 'Dashboard', owner: 'Jerome' },
      { path: '/alerts', label: 'Alert Queue', owner: 'Jerome / Mahalakshmi' },
      { path: '/alerts/history', label: 'Alert History', owner: 'Mahalakshmi' },
      { path: '/alerts/mine', label: 'My Triage History', owner: 'Mahalakshmi', roles: ['owner', 'soc_manager', 'senior_analyst', 'analyst'] },
      { path: '/escalated', label: 'Escalated to Me', owner: 'Mahalakshmi', roles: ['owner', 'soc_manager', 'senior_analyst'] },
    ],
  },
  {
    heading: 'Configure',
    items: [
      { path: '/sensors', label: 'Sensors', owner: 'Leika', roles: ['owner', 'it_admin'] },
      { path: '/whitelist', label: 'Whitelist', owner: 'Mahalakshmi' },
      { path: '/rules', label: 'Detection Rules', owner: 'Leika' },
      { path: '/model', label: 'Model Performance', owner: 'Leika' },
    ],
  },
  {
    heading: 'Workspace',
    items: [
      { path: '/team', label: 'Team', owner: 'Later sprint', roles: ['owner', 'soc_manager'] },
      { path: '/plan', label: 'Plan and Devices', owner: 'Later sprint', roles: ['owner'] },
      { path: '/settings', label: 'Workspace Settings', owner: 'Later sprint', roles: ['owner'] },
    ],
  },
]

export const ADMIN_NAV = [
  {
    heading: 'Admin',
    items: [
      { path: '/admin/users', label: 'User Accounts', owner: 'Tai / Jerome' },
      { path: '/admin/staff/new', label: 'Create Staff Account', owner: 'Tai / Jerome' },
      { path: '/admin/audit-log', label: 'Audit Log', owner: 'Jerome' },
      { path: '/admin/feedback', label: 'Customer Feedback', owner: 'Jerome' },
      { path: '/admin/retention', label: 'Data Retention', owner: 'Later sprint' },
    ],
  },
]

export const ML_NAV = [
  {
    heading: 'ML Engineer',
    items: [
      { path: '/ml/models', label: 'Models and Retraining', owner: 'Leika' },
      { path: '/ml/versions', label: 'Model Versions', owner: 'Khalis' },
      { path: '/ml/dispositions', label: 'Shared Dispositions', owner: 'Khalis' },
      { path: '/ml/categories', label: 'Attack Categories', owner: 'Later sprint' },
      { path: '/ml/ingestion', label: 'Ingestion Settings', owner: 'Later sprint' },
    ],
  },
]

export function navFor(role) {
  if (role === 'admin') return ADMIN_NAV
  if (role === 'ml_engineer') return ML_NAV
  return CUSTOMER_NAV
}

// The page someone lands on after logging in, decided by their role.
export function homeFor(role) {
  if (role === 'admin') return '/admin/users'
  if (role === 'ml_engineer') return '/ml/models'
  return '/dashboard'
}

export const ALL_PAGES = [...CUSTOMER_NAV, ...ADMIN_NAV, ...ML_NAV].flatMap((g) => g.items)

const STAFF = ['admin', 'ml_engineer']

export function canOpen(item, role) {
  // Staff portals are only for Vigil staff, and staff do not use the customer workspace.
  if (item.path.startsWith('/admin')) return role === 'admin'
  if (item.path.startsWith('/ml/')) return role === 'ml_engineer'
  if (STAFF.includes(role)) return false
  return !item.roles || item.roles.includes(role)
}
