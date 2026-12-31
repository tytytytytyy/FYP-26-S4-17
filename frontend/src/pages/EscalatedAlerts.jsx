import { useCallback, useEffect, useState } from 'react'
import { useNavigate, useOutletContext, useSearchParams } from 'react-router-dom'
import PageHeader from '../components/PageHeader.jsx'
import { useAlertSocket } from '../live.js'
import { AlertTable, Pager, fetchAlerts, useDebouncedReload } from './alertsShared.jsx'

const COLUMNS = ['id', 'severity', 'category', 'source', 'confidence', 'time', 'escalatedBy', 'takenBy']

// U-10 Review Escalated Alerts (UC-SU-35): alerts an analyst escalated, most severe first.
export default function EscalatedAlerts() {
  const { role } = useOutletContext()
  const navigate = useNavigate()
  const [params, setParams] = useSearchParams()
  const page = Math.max(1, Number(params.get('page')) || 1)
  const [data, setData] = useState(null)
  const [error, setError] = useState('')

  const load = useCallback(() => {
    fetchAlerts({ status: 'Escalated', sort: '-severity', page })
      .then((result) => {
        setData(result)
        setError('')
      })
      .catch((err) => setError(err.message))
  }, [page])

  useEffect(() => {
    load()
  }, [load])

  const reloadSoon = useDebouncedReload(load)
  const live = useAlertSocket((msg) => {
    if (msg.type === 'alert.created' || msg.type === 'alert.updated') reloadSoon()
  })

  return (
    <>
      <PageHeader title="Escalated to Me" subtitle="Alerts waiting for a Senior Analyst or above. The first to click Assign to me takes it, and the others can only view it." role={role} live={live} />

      <section className="card list-card">
        {error && (
          <div className="banner banner-error" role="alert">
            {error} <button type="button" className="link-button" onClick={load}>Try again</button>
          </div>
        )}
        {!error && data === null && <p className="muted">Loading escalated alerts…</p>}

        {data && data.items.length === 0 && !error && (
          <div className="placeholder">
            <h2>No escalated alerts</h2>
            <p>Alerts that analysts escalate for review will appear here.</p>
          </div>
        )}

        {data && data.items.length > 0 && (
          <>
            <AlertTable alerts={data.items} columns={COLUMNS} onOpen={(id) => navigate(`/alerts/${id}`)} />
            <Pager page={page} total={data.total} onPage={(p) => setParams(p > 1 ? { page: p } : {})} />
          </>
        )}
      </section>
    </>
  )
}
