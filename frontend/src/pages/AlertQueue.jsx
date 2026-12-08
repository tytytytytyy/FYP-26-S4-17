import { useCallback, useEffect, useState } from 'react'
import { Link, useNavigate, useOutletContext, useSearchParams } from 'react-router-dom'
import { api, downloadAlertsCsv } from '../api.js'
import PageHeader from '../components/PageHeader.jsx'
import { useAlertSocket } from '../live.js'
import {
  AlertTable, DETECTION_TYPES, OPEN_STATUSES, Pager, SEVERITIES, SORT_OPTIONS, SearchBox,
  fetchQueue, useDebouncedReload,
} from './alertsShared.jsx'

const COLUMNS = ['id', 'severity', 'category', 'source', 'time', 'status', 'assigned']

// U-02 Alert Queue (UC-SU-08 to 11): open alerts with filter, search and sort. New alerts appear live.
export default function AlertQueue() {
  const { role } = useOutletContext()
  const navigate = useNavigate()
  const [params, setParams] = useSearchParams()
  const [data, setData] = useState(null)
  const [counts, setCounts] = useState(null)
  const [error, setError] = useState('')
  const [exportError, setExportError] = useState('')

  const filters = {
    status: params.get('status') || '',
    severity: params.get('severity') || '',
    detection_type: params.get('type') || '',
    q: params.get('q') || '',
    sort: params.get('sort') || '-severity',
    page: Math.max(1, Number(params.get('page')) || 1),
  }
  const filtersKey = JSON.stringify(filters)
  const filtered = Boolean(filters.status || filters.severity || filters.detection_type || filters.q)

  // Changing a filter goes back to page 1. The filters live in the address, so the Dashboard can link here.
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
    fetchQueue(JSON.parse(filtersKey))
      .then((result) => {
        setData(result)
        setError('')
      })
      .catch((err) => setError(err.message))
    api('/api/dashboard/summary', { auth: true })
      .then((s) => setCounts(s.open_by_severity))
      .catch(() => setCounts(null)) // the counts are a bonus, the list still works
  }, [filtersKey])

  useEffect(() => {
    load()
  }, [load])

  const reloadSoon = useDebouncedReload(load)
  const live = useAlertSocket((msg) => {
    if (msg.type === 'alert.created' || msg.type === 'alert.updated') reloadSoon()
  })

  async function exportCsv() {
    setExportError('')
    try {
      await downloadAlertsCsv({
        status: filters.status, severity: filters.severity, detection_type: filters.detection_type, q: filters.q,
      })
    } catch (err) {
      setExportError(err.message)
    }
  }

  const openTotal = counts ? SEVERITIES.reduce((n, s) => n + (counts[s] || 0), 0) : null
  const canConnect = role === 'owner' || role === 'it_admin'

  return (
    <>
      <PageHeader title="Alert Queue" subtitle="Open alerts across your network. New alerts appear without refreshing." role={role} live={live}>
        <button type="button" className="btn btn-sm" onClick={exportCsv}>Export CSV</button>
      </PageHeader>

      {counts && (
        <div className="summary-chips" aria-label="Open alerts by severity">
          <span className="summary-total"><strong>{openTotal}</strong> open</span>
          {SEVERITIES.map((s) => (
            <button
              type="button"
              key={s}
              className={`summary-chip sev-card-${s.toLowerCase()}${filters.severity === s ? ' on' : ''}`}
              onClick={() => change({ severity: filters.severity === s ? '' : s })}
            >
              {s} <strong>{counts[s] || 0}</strong>
            </button>
          ))}
        </div>
      )}

      <section className="card list-card">
        <div className="toolbar">
          <SearchBox value={filters.q} onSearch={(q) => change({ q })} />
          <div className="field">
            <label htmlFor="f-severity">Severity</label>
            <select id="f-severity" value={filters.severity} onChange={(e) => change({ severity: e.target.value })}>
              <option value="">All</option>
              {SEVERITIES.map((s) => <option key={s}>{s}</option>)}
            </select>
          </div>
          <div className="field">
            <label htmlFor="f-status">Status</label>
            <select id="f-status" value={filters.status} onChange={(e) => change({ status: e.target.value })}>
              <option value="">All open</option>
              {OPEN_STATUSES.map((s) => <option key={s}>{s}</option>)}
            </select>
          </div>
          <div className="field">
            <label htmlFor="f-type">Detection type</label>
            <select id="f-type" value={filters.detection_type} onChange={(e) => change({ type: e.target.value })}>
              <option value="">All</option>
              {DETECTION_TYPES.map((s) => <option key={s}>{s}</option>)}
            </select>
          </div>
          <div className="field">
            <label htmlFor="f-sort">Sort by</label>
            <select id="f-sort" value={filters.sort} onChange={(e) => change({ sort: e.target.value })}>
              {SORT_OPTIONS.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
            </select>
          </div>
          {filtered && (
            <button type="button" className="link-button clear-link" onClick={() => setParams(new URLSearchParams())}>
              Clear filters
            </button>
          )}
        </div>

        {exportError && <div className="banner banner-error" role="alert">{exportError}</div>}

        {error && (
          <div className="banner banner-error" role="alert">
            {error} <button type="button" className="link-button" onClick={load}>Try again</button>
          </div>
        )}
        {!error && data === null && <p className="muted">Loading alerts…</p>}

        {data && data.items.length === 0 && !error && (
          <div className="placeholder">
            {filtered ? (
              <>
                <h2>No alerts match your filters</h2>
                <p>Try a different search or <button type="button" className="link-button" onClick={() => setParams(new URLSearchParams())}>clear the filters</button>.</p>
              </>
            ) : (
              <>
                <h2>No open alerts</h2>
                <p>
                  {canConnect
                    ? <>Alerts appear here once a sensor is sending traffic. <Link to="/sensors/connect">Connect a sensor</Link>.</>
                    : 'Alerts appear here once a sensor is sending traffic.'}
                </p>
              </>
            )}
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
