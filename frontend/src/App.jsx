import { Navigate, Route, Routes } from 'react-router-dom'
import { getRole, isLoggedIn } from './auth.js'
import AppLayout from './components/AppLayout.jsx'
import RequireAuth, { GuestOnly } from './components/RequireAuth.jsx'
import { ALL_PAGES, canOpen, homeFor } from './nav.js'
import AdminFeedback from './pages/AdminFeedback.jsx'
import AdminUserDetail from './pages/AdminUserDetail.jsx'
import AdminUsers from './pages/AdminUsers.jsx'
import AuditLog from './pages/AuditLog.jsx'
import CheckEmail from './pages/CheckEmail.jsx'
import CreateStaff from './pages/CreateStaff.jsx'
import ConnectSensorPage from './pages/ConnectSensorPage.jsx'
import Dashboard from './pages/Dashboard.jsx'
import Locked from './pages/Locked.jsx'
import Login from './pages/Login.jsx'
import ModelsRetrainingPage from './pages/ModelsRetrainingPage.jsx'
import Placeholder from './pages/Placeholder.jsx'
import { ForgotPassword, ResetPassword } from './pages/ResetPassword.jsx'
import RulesPage from './pages/RulesPage.jsx'
import SensorDetailsPage from './pages/SensorDetailsPage.jsx'
import SensorsPage from './pages/SensorsPage.jsx'
import SignUp from './pages/SignUp.jsx'
import VerifyEmail from './pages/VerifyEmail.jsx'

// Built pages. Add yours here with its path from nav.js; anything not listed shows a placeholder.
const PAGES = {
  '/dashboard': <Dashboard />,
  '/sensors': <SensorsPage />,
  '/ml/models': <ModelsRetrainingPage />,
  '/rules': <RulesPage />,
  '/admin/feedback': <AdminFeedback />,
  '/admin/users': <AdminUsers />,
  '/admin/staff/new': <CreateStaff />,
  '/admin/audit-log': <AuditLog />,
}

// Connect Sensor and Sensor Details are not in the sidebar, so they use the Sensors entry for its role check.
const SENSORS = ALL_PAGES.find((p) => p.path === '/sensors')
// Same for one user's details page in the admin portal.
const USERS = ALL_PAGES.find((p) => p.path === '/admin/users')

// Shows the page if the user's role may open it, otherwise the locked message (E-05).
function Gate({ item, page }) {
  if (!canOpen(item, getRole())) return <Locked item={item} />
  return page || PAGES[item.path] || <Placeholder />
}

function Home() {
  return <Navigate to={isLoggedIn() ? homeFor(getRole()) : '/login'} replace />
}

export default function App() {
  return (
    <Routes>
      {/* Before login */}
      <Route path="/login" element={<GuestOnly><Login /></GuestOnly>} />
      <Route path="/signup" element={<GuestOnly><SignUp /></GuestOnly>} />
      <Route path="/check-email" element={<CheckEmail />} />
      <Route path="/verify" element={<VerifyEmail />} />
      <Route path="/forgot-password" element={<ForgotPassword />} />
      <Route path="/reset-password" element={<ResetPassword />} />

      {/* After login: every page sits inside the sidebar layout */}
      <Route element={<RequireAuth><AppLayout /></RequireAuth>}>
        {ALL_PAGES.map((item) => (
          <Route key={item.path} path={item.path} element={<Gate item={item} />} />
        ))}
        <Route path="/sensors/connect" element={<Gate item={SENSORS} page={<ConnectSensorPage />} />} />
        <Route path="/sensors/:id" element={<Gate item={SENSORS} page={<SensorDetailsPage />} />} />
        <Route path="/admin/users/:id" element={<Gate item={USERS} page={<AdminUserDetail />} />} />
        <Route path="/profile" element={<Placeholder />} />
      </Route>

      <Route path="*" element={<Home />} />
    </Routes>
  )
}
