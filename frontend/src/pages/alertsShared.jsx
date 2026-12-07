import { useEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { api } from '../api.js'
import SeverityChip from '../components/SeverityChip.jsx'
import './alerts.css'

// Small pieces shared by the alert pages: Alert Queue, Alert Details, Alert History,
// My Triage History and Escalated to Me (UC-SU-08 to 13, 15 to 18, 34, 35).

export const PAGE_SIZE = 50
export const SEVERITIES = ['Critical', 'High', 'Medium', 'Low']
export const OPEN_STATUSES = ['New', 'In Progress', 'On Hold', 'Escalated']
export const DETECTION_TYPES = ['Known attack', 'Anomaly']
export const DISPOSITIONS = [
  { value: 'True Positive', hint: 'A real attack or threat.' },
  { value: 'Benign Positive', hint: 'Unusual, but authorised or expected (for example a scheduled scan).' },
  { value: 'False Positive', hint: 'Normal traffic that the model flagged by mistake.' },
]
export const SORT_OPTIONS = [
  { value: '-severity', label: 'Severity: high to low' },
  { value: 'severity', label: 'Severity: low to high' },
  { value: '-created_at', label: 'Newest first' },
  { value: 'created_at', label: 'Oldest first' },
  { value: '-confidence', label: 'Confidence: high to low' },
  { value: 'confidence', label: 'Confidence: low to high' },
]

// Roles that may assign, update, close and escalate (the backend checks this too).
export const TRIAGE_ROLES = ['owner', 'soc_manager', 'senior_analyst', 'analyst']
// Roles that review escalated alerts (UC-SU-35).
export const REVIEW_ROLES = ['owner', 'soc_manager', 'senior_analyst']

const SEVERITY_RANK = { Low: 1, Medium: 2, High: 3, Critical: 4 }

export function formatTime(iso) {
  if (!iso) return '-'
  return new Date(iso).toLocaleString([], {
    day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit',
  })
}

export function formatFullTime(iso) {
  if (!iso) return '-'
  return new Date(iso).toLocaleString([], {
    day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit',
  })
}

export function categoryOf(alert) {
  return alert.attack_category || 'Unknown'
}

export function StatusChip({ status }) {
  const key = (status || '').toLowerCase().replace(/\s+/g, '-')
  return <span className={`chip status-chip status-${key}`}>{status}</span>
}

export function DispositionChip({ disposition }) {
  if (!disposition) return <span className="muted">-</span>
  const key = disposition.toLowerCase().replace(/\s+/g, '-')
  return <span className={`chip disp-chip disp-${key}`}>{disposition}</span>
}

// ---------- Fetching ----------

function toQuery(params) {
  const usp = new URLSearchParams()
  Object.entries(params).forEach(([k, v]) => {
    if (v !== undefined && v !== null && v !== '') usp.set(k, v)
  })
  const s = usp.toString()
  return s ? `?${s}` : ''
}

function compare(sort, a, b) {
  const desc = sort.startsWith('-')
  const field = sort.replace(/^-/, '')
  let x
  let y
  if (field === 'severity') {
    x = SEVERITY_RANK[a.severity] || 0
    y = SEVERITY_RANK[b.severity] || 0
  } else if (field === 'confidence') {
    x = a.confidence
    y = b.confidence
  } else {
    x = new Date(a.created_at).getTime()
    y = new Date(b.created_at).getTime()
  }
  if (x !== y) return desc ? y - x : x - y
  return b.id - a.id // same tie-break as the backend: newest id first
}

/**
 * GET /api/alerts for the queue. The API takes one status at a time, so "all open alerts"
 * asks for each open status and joins the answers (up to 200 per status), then sorts and pages here.
 * Returns { items, total }.
 */
export async function fetchQueue({ status, severity, detection_type, q, sort, page }) {
  const base = { severity, detection_type, q, sort }
  if (status) {
    return api(`/api/alerts${toQuery({ ...base, status, page, page_size: PAGE_SIZE })}`, { auth: true })
  }
  const answers = await Promise.all(
    OPEN_STATUSES.map((s) =>
      api(`/api/alerts${toQuery({ ...base, status: s, page: 1, page_size: 200 })}`, { auth: true }),
    ),
  )
  const all = answers.flatMap((a) => a.items).sort((a, b) => compare(sort, a, b))
  const total = answers.reduce((n, a) => n + a.total, 0)
  const start = (page - 1) * PAGE_SIZE
  return { items: all.slice(start, start + PAGE_SIZE), total }
}

/** GET /api/alerts with any filters, for the closed and escalated lists. */
export function fetchAlerts(params) {
  return api(`/api/alerts${toQuery({ ...params, page_size: PAGE_SIZE })}`, { auth: true })
}

// ---------- Small components ----------

/** Re-runs `load` shortly after a live message, so a burst of alerts is one request. */
export function useDebouncedReload(load, wait = 400) {
  const timer = useRef(null)
  useEffect(() => () => clearTimeout(timer.current), [])
  return () => {
    clearTimeout(timer.current)
    timer.current = setTimeout(load, wait)
  }
}

/** Search box that waits for a pause in typing before it searches. */
export function SearchBox({ value, onSearch, placeholder = 'Search IP, category or alert #' }) {
  const [text, setText] = useState(value)
  useEffect(() => setText(value), [value])
  useEffect(() => {
    if (text === value) return undefined
    const t = setTimeout(() => onSearch(text.trim()), 350)
    return () => clearTimeout(t)
  }, [text]) // eslint-disable-line react-hooks/exhaustive-deps
  return (
    <div className="field search-field">
      <label htmlFor="alert-search" className="sr-only">Search alerts</label>
      <input
        id="alert-search"
        type="search"
        value={text}
        placeholder={placeholder}
        onChange={(e) => setText(e.target.value)}
      />
    </div>
  )
}

export function Pager({ page, total, onPage }) {
  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE))
  if (total <= PAGE_SIZE) return null
  const from = (page - 1) * PAGE_SIZE + 1
  const to = Math.min(page * PAGE_SIZE, total)
  return (
    <div className="pager">
      <span className="muted small">Showing {from} to {to} of {total}</span>
      <div className="pager-buttons">
        <button type="button" className="btn btn-sm" disabled={page <= 1} onClick={() => onPage(page - 1)}>Previous</button>
        <span className="small">Page {page} of {pages}</span>
        <button type="button" className="btn btn-sm" disabled={page >= pages} onClick={() => onPage(page + 1)}>Next</button>
      </div>
    </div>
  )
}

const COLUMNS = {
  id: { label: 'ID', render: (a) => <Link to={`/alerts/${a.id}`} onClick={(e) => e.stopPropagation()}>#{a.id}</Link> },
  severity: { label: 'Severity', render: (a) => <SeverityChip severity={a.severity} /> },
  category: {
    label: 'Attack category',
    render: (a) => (
      <>
        {categoryOf(a)}
        {a.detection_type === 'Anomaly' && <span className="muted small"> (anomaly)</span>}
      </>
    ),
  },
  source: { label: 'Source IP', render: (a) => <span className="mono">{a.flow.src_ip}</span> },
  confidence: { label: 'Confidence', render: (a) => `${Math.round(a.confidence * 100)}%` },
  time: { label: 'Time', render: (a) => <span className="nowrap">{formatTime(a.created_at)}</span> },
  status: { label: 'Status', render: (a) => <StatusChip status={a.status} /> },
  assigned: { label: 'Assigned to', render: (a) => (a.assigned_to ? a.assigned_to.name : <span className="muted">Unassigned</span>) },
  escalatedBy: { label: 'Escalated by', render: (a) => (a.assigned_to ? a.assigned_to.name : <span className="muted">-</span>) },
  disposition: { label: 'Disposition', render: (a) => <DispositionChip disposition={a.disposition} /> },
  closedBy: { label: 'Closed by', render: (a) => (a.assigned_to ? a.assigned_to.name : '-') },
  closedAt: { label: 'Closed', render: (a) => <span className="nowrap">{formatTime(a.closed_at)}</span> },
  reason: { label: 'Reason', render: (a) => <span className="cell-reason" title={a.disposition_reason || ''}>{a.disposition_reason || '-'}</span> },
}

/** The table used by every alert list. `columns` picks and orders the columns above. */
export function AlertTable({ alerts, columns, onOpen }) {
  return (
    <div className="table-wrap">
      <table className="data-table">
        <thead>
          <tr>{columns.map((c) => <th key={c}>{COLUMNS[c].label}</th>)}</tr>
        </thead>
        <tbody>
          {alerts.map((a) => (
            <tr key={a.id} onClick={() => onOpen(a.id)}>
              {columns.map((c) => <td key={c}>{COLUMNS[c].render(a)}</td>)}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
