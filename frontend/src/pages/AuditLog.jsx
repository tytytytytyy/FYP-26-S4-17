import { useEffect, useState } from 'react'
import { useOutletContext } from 'react-router-dom'
import { api } from '../api.js'
import { query, roleName, utcTime } from '../admin.js'
import PageHeader from '../components/PageHeader.jsx'
import Pager from '../components/Pager.jsx'

const PAGE_SIZE = 50
const EXPORT_LIMIT = 10000
const EMPTY = { user: '', action: '', from: '', to: '' }

// One CSV cell. Cells starting with = + - @ get a ' so Excel does not run them as a formula.
function cell(value) {
  let s = value == null ? '' : String(value)
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s
}

// S-04 Audit Log (UC-AD-14 view, 15 filter, 16 export). Read-only, newest first, times in UTC.
export default function AuditLog() {
  const { role } = useOutletContext()
  const [draft, setDraft] = useState(EMPTY)
  const [filters, setFilters] = useState(EMPTY)
  const [page, setPage] = useState(1)
  const [data, setData] = useState(null)
  const [error, setError] = useState('')
  const [exporting, setExporting] = useState(false)

  useEffect(() => {
    let stale = false
    setError('')
    api(`/api/admin/audit-log?${query({ ...filters, page, page_size: PAGE_SIZE })}`, { auth: true })
      .then((d) => !stale && setData(d))
      .catch((err) => !stale && setError(err.message))
    return () => {
      stale = true
    }
  }, [filters, page])

  function apply(e) {
    e.preventDefault()
    if (draft.from && draft.to && draft.from > draft.to) {
      setError('The From date must be on or before the To date.')
      return
    }
    setFilters(draft)
    setPage(1)
  }

  function clear() {
    setDraft(EMPTY)
    setFilters(EMPTY)
    setPage(1)
  }

  // UC-AD-16: every line that matches the filters, not just this page, 200 at a time.
  async function exportCsv() {
    setExporting(true)
    setError('')
    try {
      const rows = []
      for (let p = 1; rows.length < EXPORT_LIMIT; p++) {
        const d = await api(`/api/admin/audit-log?${query({ ...filters, page: p, page_size: 200 })}`, { auth: true })
        rows.push(...d.items)
        if (rows.length >= d.total || d.items.length === 0) break
      }
      const lines = [['Time (UTC)', 'User', 'Email', 'Role', 'Action', 'Target', 'Detail']]
      rows.forEach((r) =>
        lines.push([
          r.at,
          r.user ? r.user.name : 'System',
          r.user ? r.user.email : '',
          r.role ? roleName(r.role) : '',
          r.action,
          r.target,
          r.detail,
        ]),
      )
      const csv = '﻿' + lines.map((l) => l.map(cell).join(',')).join('\r\n')
      const url = URL.createObjectURL(new Blob([csv], { type: 'text/csv;charset=utf-8' }))
      const a = document.createElement('a')
      a.href = url
      a.download = `vigil-audit-log-${new Date().toISOString().slice(0, 10)}.csv`
      a.click()
      URL.revokeObjectURL(url)
    } catch (err) {
      setError(`Export failed: ${err.message}`)
    } finally {
      setExporting(false)
    }
  }

  const filtered = Object.values(filters).some(Boolean)

  return (
    <>
      <PageHeader title="Audit Log" subtitle="Every sign-in and change across all workspaces and staff. Read-only." role={role} />
      {error && <div className="banner banner-error page-banner" role="alert">{error}</div>}

      <section className="card sensors-card">
        <form className="sensors-row" onSubmit={apply}>
          <div className="field filter-wide">
            <label htmlFor="a-user">User</label>
            <input id="a-user" type="search" placeholder="Name or email" value={draft.user} onChange={(e) => setDraft({ ...draft, user: e.target.value })} />
          </div>
          <div className="field filter-wide">
            <label htmlFor="a-action">Action</label>
            <input id="a-action" type="search" placeholder="e.g. Login, Detection rule" value={draft.action} onChange={(e) => setDraft({ ...draft, action: e.target.value })} />
          </div>
          <div className="field filter-date">
            <label htmlFor="a-from">From</label>
            <input id="a-from" type="date" value={draft.from} max={draft.to || undefined} onChange={(e) => setDraft({ ...draft, from: e.target.value })} />
          </div>
          <div className="field filter-date">
            <label htmlFor="a-to">To</label>
            <input id="a-to" type="date" value={draft.to} min={draft.from || undefined} onChange={(e) => setDraft({ ...draft, to: e.target.value })} />
          </div>
          <button type="submit" className="btn btn-primary">Apply</button>
          {filtered && (
            <button type="button" className="btn" onClick={clear}>
              Clear
            </button>
          )}
          <button type="button" className="btn" onClick={exportCsv} disabled={exporting || !data || data.total === 0}>
            {exporting ? 'Exporting…' : 'Export'}
          </button>
        </form>

        {!data ? (
          !error && <p className="muted">Loading the audit log…</p>
        ) : data.items.length === 0 ? (
          <p className="empty">{filtered ? 'No audit entries match these filters.' : 'No audit entries yet.'}</p>
        ) : (
          <table className="sensors-table admin-table audit-table">
            <thead>
              <tr>
                <th>Time (UTC)</th>
                <th>User</th>
                <th>Role</th>
                <th>Action</th>
                <th>Target</th>
                <th>Detail</th>
              </tr>
            </thead>
            <tbody>
              {data.items.map((r) => (
                <tr key={r.id}>
                  <td className="mono nowrap">{utcTime(r.at)}</td>
                  <td>
                    {r.user ? (
                      <>
                        {r.user.name}
                        <div className="small muted">{r.user.email}</div>
                      </>
                    ) : (
                      <span className="muted">System</span>
                    )}
                  </td>
                  <td className="nowrap">{r.role ? roleName(r.role) : ''}</td>
                  <td>{r.action}</td>
                  <td>{r.target}</td>
                  <td className="audit-detail">{r.detail}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {data && <Pager total={data.total} page={page} pageSize={PAGE_SIZE} onPage={setPage} />}
        <span className="small muted">Read-only. Nobody can edit or delete audit entries.</span>
      </section>
    </>
  )
}
