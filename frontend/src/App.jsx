import { Navigate, Route, Routes } from 'react-router-dom'
import { getRole, isLoggedIn } from './auth.js'
import AppLayout from './components/AppLayout.jsx'
import RequireAuth, { GuestOnly } from './components/RequireAuth.jsx'
import { ALL_PAGES, canOpen, homeFor } from './nav.js'
import AlertDetails from './pages/AlertDetails.jsx'
import AlertHistory from './pages/AlertHistory.jsx'
import AlertQueue from './pages/AlertQueue.jsx'
import AdminFeedback from './pages/AdminFeedback.jsx'
import AdminUserDetail from './pages/AdminUserDetail.jsx'
import AdminUsers from './pages/AdminUsers.jsx'
import AuditLog from './pages/AuditLog.jsx'
import CheckEmail from './pages/CheckEmail.jsx'
import CreateStaff from './pages/CreateStaff.jsx'
import ConnectSensorPage from './pages/ConnectSensorPage.jsx'
import Dashboard from './pages/Dashboard.jsx'
import EscalatedAlerts from './pages/EscalatedAlerts.jsx'
import Locked from './pages/Locked.jsx'
import Login from './pages/Login.jsx'
import ModelPerformancePage from './pages/ModelPerformancePage.jsx'
import ModelsRetrainingPage from './pages/ModelsRetrainingPage.jsx'
import Placeholder from './pages/Placeholder.jsx'
import Profile from './pages/Profile.jsx'
import { ForgotPassword, ResetPassword } from './pages/ResetPassword.jsx'
import RulesPage from './pages/RulesPage.jsx'
import SensorDetailsPage from './pages/SensorDetailsPage.jsx'
import SensorsPage from './pages/SensorsPage.jsx'
import SignUp from './pages/SignUp.jsx'
import TeamPage from './pages/TeamPage.jsx'
import TriageHistory from './pages/TriageHistory.jsx'
import VerifyEmail from './pages/VerifyEmail.jsx'
import WorkspaceSettings from './pages/WorkspaceSettings.jsx'

// Built pages. Add yours here with its path from nav.js; anything not listed shows a placeholder.
const PAGES = {
  '/dashboard': <Dashboard />,
  '/alerts': <AlertQueue />,
  '/alerts/history': <AlertHistory />,
  '/alerts/mine': <TriageHistory />,
  '/escalated': <EscalatedAlerts />,
  '/sensors': <SensorsPage />,
  '/model': <ModelPerformancePage />,
  '/ml/models': <ModelsRetrainingPage />,
  '/rules': <RulesPage />,
  '/settings': <WorkspaceSettings />,
  '/team': <TeamPage />,
  '/admin/feedback': <AdminFeedback />,
  '/admin/users': <AdminUsers />,
  '/admin/staff/new': <CreateStaff />,
  '/admin/audit-log': <AuditLog />,
}

// Connect Sensor and Sensor Details are not in the sidebar, so they use the Sensors entry for its role check.
const SENSORS = ALL_PAGES.find((p) => p.path === '/sensors')
// Same for one user's details page in the admin portal.
const USERS = ALL_PAGES.find((p) => p.path === '/admin/users')
// Alert Details is not in the sidebar, so it uses the Alert Queue entry for its role check.
const ALERTS = ALL_PAGES.find((p) => p.path === '/alerts')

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
        <Route path="/alerts/:id" element={<Gate item={ALERTS} page={<AlertDetails />} />} />
        <Route path="/sensors/connect" element={<Gate item={SENSORS} page={<ConnectSensorPage />} />} />
        <Route path="/sensors/:id" element={<Gate item={SENSORS} page={<SensorDetailsPage />} />} />
        <Route path="/admin/users/:id" element={<Gate item={USERS} page={<AdminUserDetail />} />} />
        <Route path="/profile" element={<Profile />} />
      </Route>

      <Route path="*" element={<Home />} />
    </Routes>
  )
}
