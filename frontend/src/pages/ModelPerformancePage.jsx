import { useCallback, useEffect, useRef, useState } from 'react'
import { useOutletContext } from 'react-router-dom'
import { api } from '../api.js'
import PageHeader from '../components/PageHeader.jsx'
import { useAlertSocket } from '../live.js'

const RANGES = [
  { value: '7', label: 'Last 7 days' },
  { value: '30', label: 'Last 30 days' },
  { value: '90', label: 'Last 90 days' },
  { value: 'custom', label: 'Custom range' },
]
const LINES = [
  { key: 'precision', label: 'Precision', colour: '#2563eb' },
  { key: 'recall', label: 'Recall', colour: '#0f9488' },
  { key: 'false_positive_rate', label: 'FPR', colour: '#ea580c' },
]
const LOAD_ERROR = 'Unable to load performance data. Please try again.' // UC-SU-45 2b

// A score as 0.944, or a dash when there is nothing to show. FPR is often tiny, so it gets 4 places.
function score(value, places = 3) {
  return value === null || value === undefined ? '–' : value.toFixed(places)
}

function isoDay(date) {
  const pad = (n) => String(n).padStart(2, '0')
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`
}

function shortDay(iso) {
  return new Date(`${iso}T00:00:00`).toLocaleDateString([], { day: 'numeric', month: 'short' })
}

// U-12 Model Performance (UC-SU-45): how well detection matches the team's decisions on closed alerts.
export default function ModelPerformancePage() {
  const { role } = useOutletContext()
  const [range, setRange] = useState('30')
  const [custom, setCustom] = useState(() => {
    const today = new Date()
    return { from: isoDay(new Date(today.getTime() - 29 * 86400000)), to: isoDay(today) }
  })
  const [data, setData] = useState(null)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)
  const pending = useRef(null)

  const query = range === 'custom'
    ? `?date_from=${custom.from}&date_to=${custom.to}`
    : `?date_from=${isoDay(new Date(Date.now() - (Number(range) - 1) * 86400000))}&date_to=${isoDay(new Date())}`

  const load = useCallback(() => {
    setLoading(true)
    api(`/api/model/performance/workspace${query}`, { auth: true })
      .then((body) => {
        setData(body)
        setError('')
      })
      .catch((err) => {
        // A bad custom range is the user's to fix, so show the reason. Anything else is 2b.
        setError(err.status === 422 ? err.message : LOAD_ERROR)
        setData(null)
      })
      .finally(() => setLoading(false))
  }, [query])

  useEffect(() => {
    if (range === 'custom' && (!custom.from || !custom.to)) return
    load()
  }, [load, range, custom])

  // Closing an alert changes the scores, so reload (grouped, so a bulk close is one request).
  const live = useAlertSocket((msg) => {
    if (msg.type !== 'alert.updated') return
    clearTimeout(pending.current)
    pending.current = setTimeout(load, 500)
  })
  useEffect(() => () => clearTimeout(pending.current), [])

  return (
    <>
      <PageHeader
        title="Model Performance"
        subtitle="How well detection matches your team's decisions, from this workspace's closed alerts."
        role={role}
        live={live}
      />

      <div className="perf-range">
        <div className="field">
          <label htmlFor="perf-range">Date range</label>
          <select id="perf-range" value={range} onChange={(e) => setRange(e.target.value)}>
            {RANGES.map((r) => <option key={r.value} value={r.value}>{r.label}</option>)}
          </select>
        </div>
        {range === 'custom' && (
          <>
            <div className="field">
              <label htmlFor="perf-from">From</label>
              <input id="perf-from" type="date" value={custom.from} max={custom.to}
                onChange={(e) => setCustom((c) => ({ ...c, from: e.target.value }))} />
            </div>
            <div className="field">
              <label htmlFor="perf-to">To</label>
              <input id="perf-to" type="date" value={custom.to} min={custom.from}
                onChange={(e) => setCustom((c) => ({ ...c, to: e.target.value }))} />
            </div>
          </>
        )}
        {loading && <span className="waiting small"><span className="spinner" aria-hidden="true" />Loading…</span>}
      </div>

      {error && (
        <div className="banner banner-error perf-error" role="alert">
          <span>{error}</span>
          <button type="button" className="btn btn-sm" onClick={load}>Retry</button>
        </div>
      )}

      {data && !data.enough_data && (
        <div className="card perf-empty">
          <h2>Not enough labelled alerts yet to show performance</h2>
          <p className="muted">
            Close more alerts with a disposition (True Positive, Benign Positive or False Positive). Metrics appear
            here once there are at least {data.min_closed_alerts} in the date range ({data.closed_alerts} so far).
          </p>
        </div>
      )}

      {data && data.enough_data && <PerformanceBody data={data} />}
    </>
  )
}

function PerformanceBody({ data }) {
  const counts = data.labels_by_disposition
  const notThreat = (counts['False Positive'] || 0) + (counts['Benign Positive'] || 0)
  return (
    <div className="dash">
      <section className="perf-cards" aria-label="Scores for the date range">
        <MetricCard
          label="Precision"
          value={data.precision}
          note={`${counts['True Positive'] || 0} of ${data.closed_alerts} closed alerts were True Positive`}
        />
        <MetricCard
          label="Recall"
          value={data.recall}
          note={data.model_version ? `Model ${data.model_version}, on the held-back test set` : 'No model trained yet'}
        />
        <MetricCard
          label="False positive rate"
          value={data.false_positive_rate}
          places={4}
          note={`${notThreat} alerts on ${(notThreat + data.flows_without_alert).toLocaleString()} non-threat flows`}
        />
      </section>

      <section className="dash-row perf-row">
        <div className="card panel">
          <div className="panel-head">
            <h2>Trend by week</h2>
            <span className="muted small">{shortDay(data.date_from)} to {shortDay(data.date_to)}</span>
          </div>
          <TrendChart weeks={data.by_week} />
        </div>

        <div className="card panel">
          <div className="panel-head">
            <h2>By attack category</h2>
          </div>
          <table className="mini-table perf-table">
            <thead>
              <tr>
                <th scope="col">Category</th>
                <th scope="col">Labels</th>
                <th scope="col">Precision</th>
                <th scope="col">Recall</th>
                <th scope="col">FPR</th>
              </tr>
            </thead>
            <tbody>
              {data.by_category.map((c) => (
                <tr key={c.category}>
                  <td title={c.category}>{c.category}</td>
                  <td>{c.labels}</td>
                  <td>{score(c.precision)}</td>
                  <td>{score(c.recall)}</td>
                  <td>{score(c.false_positive_rate, 4)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <p className="muted small">
        Precision and false positive rate come from your closed alerts; Benign Positives count as not a threat. Missed
        attacks never become alerts, so recall is measured on the model&apos;s held-back test set.
      </p>
    </div>
  )
}

function MetricCard({ label, value, note, places = 3 }) {
  const width = value === null || value === undefined ? 0 : Math.max(2, Math.round(value * 100))
  return (
    <div className="card perf-card">
      <span className="muted small">{label}</span>
      <strong className="perf-value">{score(value, places)}</strong>
      <span className="bar-track"><span className="bar-fill tone-blue" style={{ width: `${width}%` }} /></span>
      <span className="muted small">{note}</span>
    </div>
  )
}

// Line chart of the three scores per week, 0 to 1. A week with no value leaves a gap in its line.
function TrendChart({ weeks }) {
  const W = 520
  const H = 180
  const PAD = { left: 34, right: 26, top: 10, bottom: 24 }
  const x = (i) => PAD.left + (weeks.length === 1 ? (W - PAD.left - PAD.right) / 2 : (i * (W - PAD.left - PAD.right)) / (weeks.length - 1))
  const y = (v) => PAD.top + (1 - v) * (H - PAD.top - PAD.bottom)

  function segments(key) {
    const parts = []
    let current = []
    weeks.forEach((w, i) => {
      if (w[key] === null || w[key] === undefined) {
        if (current.length) parts.push(current)
        current = []
      } else {
        current.push([x(i), y(w[key])])
      }
    })
    if (current.length) parts.push(current)
    return parts
  }

  return (
    <>
      <svg className="perf-chart" viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Precision, recall and false positive rate by week">
        {[0, 0.5, 1].map((v) => (
          <g key={v}>
            <line x1={PAD.left} x2={W - PAD.right} y1={y(v)} y2={y(v)} className="perf-grid" />
            <text x={PAD.left - 6} y={y(v) + 4} textAnchor="end" className="perf-axis">{v.toFixed(1)}</text>
          </g>
        ))}
        {weeks.map((w, i) => (
          <text key={w.week_start} x={x(i)} y={H - 6} textAnchor="middle" className="perf-axis">{shortDay(w.week_start)}</text>
        ))}
        {LINES.map((line) => (
          <g key={line.key}>
            {segments(line.key).map((points, n) => (
              <polyline key={n} points={points.map((p) => p.join(',')).join(' ')} fill="none" stroke={line.colour} strokeWidth="2.5" />
            ))}
            {weeks.map((w, i) => (w[line.key] === null || w[line.key] === undefined ? null : (
              <circle key={w.week_start} cx={x(i)} cy={y(w[line.key])} r="3.5" fill={line.colour}>
                <title>{`Week of ${shortDay(w.week_start)}: ${line.label} ${score(w[line.key], line.key === 'false_positive_rate' ? 4 : 3)} (${w.closed_alerts} closed alerts)`}</title>
              </circle>
            )))}
          </g>
        ))}
      </svg>
      <div className="perf-legend small">
        {LINES.map((line) => (
          <span key={line.key}><span className="perf-swatch" style={{ background: line.colour }} />{line.label}</span>
        ))}
      </div>
    </>
  )
}
