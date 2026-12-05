import { useEffect, useState } from 'react'
import { useOutletContext } from 'react-router-dom'
import { api } from '../api.js'
import PageHeader from '../components/PageHeader.jsx'

// U-01 Dashboard Overview (UC-SU-14). The cards and charts arrive with GET /api/dashboard/summary (due 7 Dec).
export default function Dashboard() {
  const { role } = useOutletContext()
  const [health, setHealth] = useState('checking…')

  useEffect(() => {
    api('/health')
      .then((data) => setHealth(data.status))
      .catch(() => setHealth('backend not reachable'))
  }, [])

  return (
    <>
      <PageHeader title="Dashboard" subtitle="Open alerts across your network. Updates live." role={role} live />
      <section className="card placeholder">
        <h2>You are logged in</h2>
        <p>Alert counts, charts and live traffic come next. Backend status: {health}</p>
      </section>
    </>
  )
}
