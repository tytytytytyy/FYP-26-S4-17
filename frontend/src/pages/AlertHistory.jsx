import { useCallback, useEffect, useState } from 'react'
import { useNavigate, useOutletContext, useSearchParams } from 'react-router-dom'
import PageHeader from '../components/PageHeader.jsx'
import { useAlertSocket } from '../live.js'
import {
  AlertTable, DETECTION_TYPES, Pager, SEVERITIES, SearchBox, fetchAlerts, useDebouncedReload,
} from './alertsShared.jsx'

const COLUMNS = ['id', 'severity', 'category', 'disposition', 'closedBy', 'closedAt']
const SORTS = [
  { value: '-created_at', label: 'Newest first' },
  { value: 'created_at', label: 'Oldest first' },
  { value: '-severity', label: 'Severity: high to low' },
  { value: 'severity', label: 'Severity: low to high' },
]

// U-07 Alert History (UC-SU-13): closed alerts and their dispositions.
export default function AlertHistory() {
  const { role } = useOutletContext()
  const navigate = useNavigate()
  const [params, setParams] = useSearchParams()
  const [data, setData] = useState(null)
  const [error, setError] = useState('')

  const filters = {
    severity: params.get('severity') || '',
    detection_type: params.get('type') || '',
    q: params.get('q') || '',
    sort: params.get('sort') || '-created_at',
    page: Math.max(1, Number(params.get('page')) || 1),
  }
  const filtersKey = JSON.stringify(filters)
  const filtered = Boolean(filters.severity || filters.detection_type || filters.q)

  function change(updates) {
    const next = new URLSearchParams(params)
    Object.entries(updates).forEach(([k, v]) => {
      if (v === '' || v === null || v === undefined) next.delete(k)
      else next.set(k, v)
    })
    if (!('page' in updates)) next.delete('page')
    setParams(next)
  }

  const load = useCallback(() => {
    fetchAlerts({ ...JSON.parse(filtersKey), status: 'Closed' })
      .then((result) => {
        setData(result)
        setError('')
      })
      .catch((err) => setError(err.message))
  }, [filtersKey])

  useEffect(() => {
    load()
  }, [load])

  const reloadSoon = useDebouncedReload(load)
  const live = useAlertSocket((msg) => {
    if (msg.type === 'alert.updated') reloadSoon()
  })

  return (
    <>
      <PageHeader title="Alert History" subtitle="Closed alerts and the decisions made on them." role={role} live={live} />

      <section className="card list-card">
        <div className="toolbar">
          <SearchBox value={filters.q} onSearch={(q) => change({ q })} />
          <div className="field">
            <label htmlFor="h-severity">Severity</label>
            <select id="h-severity" value={filters.severity} onChange={(e) => change({ severity: e.target.value })}>
              <option value="">All</option>
              {SEVERITIES.map((s) => <option key={s}>{s}</option>)}
            </select>
          </div>
          <div className="field">
            <label htmlFor="h-type">Detection type</label>
            <select id="h-type" value={filters.detection_type} onChange={(e) => change({ type: e.target.value })}>
              <option value="">All</option>
              {DETECTION_TYPES.map((s) => <option key={s}>{s}</option>)}
            </select>
          </div>
          <div className="field">
            <label htmlFor="h-sort">Sort by</label>
            <select id="h-sort" value={filters.sort} onChange={(e) => change({ sort: e.target.value })}>
              {SORTS.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
            </select>
          </div>
          {filtered && (
            <button type="button" className="link-button clear-link" onClick={() => setParams(new URLSearchParams())}>
              Clear filters
            </button>
          )}
        </div>

        {error && (
          <div className="banner banner-error" role="alert">
            {error} <button type="button" className="link-button" onClick={load}>Try again</button>
          </div>
        )}
        {!error && data === null && <p className="muted">Loading history…</p>}

        {data && data.items.length === 0 && !error && (
          <div className="placeholder">
            <h2>{filtered ? 'No closed alerts match your filters' : 'No closed alerts in this period'}</h2>
            <p>{filtered ? 'Try a different search or clear the filters.' : 'Alerts appear here after they are closed with a disposition.'}</p>
          </div>
        )}

        {data && data.items.length > 0 && (
          <>
            <AlertTable alerts={data.items} columns={COLUMNS} onOpen={(id) => navigate(`/alerts/${id}`)} />
            <Pager page={filters.page} total={data.total} onPage={(p) => change({ page: p })} />
          </>
        )}
      </section>
    </>
  )
}
