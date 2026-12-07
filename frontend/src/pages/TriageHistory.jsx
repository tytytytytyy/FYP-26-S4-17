import { useCallback, useEffect, useState } from 'react'
import { useNavigate, useOutletContext, useSearchParams } from 'react-router-dom'
import { api } from '../api.js'
import PageHeader from '../components/PageHeader.jsx'
import { useAlertSocket } from '../live.js'
import { AlertTable, PAGE_SIZE, Pager, useDebouncedReload } from './alertsShared.jsx'

const COLUMNS = ['id', 'severity', 'category', 'disposition', 'reason', 'closedAt']

// U-08 My Triage History (UC-SU-18): the alerts I closed, newest first.
export default function TriageHistory() {
  const { role } = useOutletContext()
  const navigate = useNavigate()
  const [params, setParams] = useSearchParams()
  const page = Math.max(1, Number(params.get('page')) || 1)
  const [data, setData] = useState(null)
  const [error, setError] = useState('')

  const load = useCallback(() => {
    api(`/api/me/triage-history?page=${page}&page_size=${PAGE_SIZE}`, { auth: true })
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
    if (msg.type === 'alert.updated') reloadSoon()
  })

  return (
    <>
      <PageHeader title="My Triage History" subtitle="Alerts you have closed, with your disposition and reason." role={role} live={live} />

      <section className="card list-card">
        {data && data.total > 0 && (
          <p className="muted small history-total">You have closed {data.total} alert{data.total === 1 ? '' : 's'}.</p>
        )}

        {error && (
          <div className="banner banner-error" role="alert">
            {error} <button type="button" className="link-button" onClick={load}>Try again</button>
          </div>
        )}
        {!error && data === null && <p className="muted">Loading your history…</p>}

        {data && data.items.length === 0 && !error && (
          <div className="placeholder">
            <h2>You have not closed any alerts yet</h2>
            <p>Close an alert with a disposition and it will appear here.</p>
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
