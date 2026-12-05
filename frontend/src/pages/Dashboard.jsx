import { useCallback, useEffect, useRef, useState } from 'react'
import { Link, useOutletContext } from 'react-router-dom'
import { api } from '../api.js'
import PageHeader from '../components/PageHeader.jsx'
import SeverityChip from '../components/SeverityChip.jsx'
import { useAlertSocket } from '../live.js'

const SEVERITIES = ['Critical', 'High', 'Medium', 'Low']
const STATUSES = ['New', 'In Progress', 'On Hold', 'Escalated']
const REFRESH_MS = 5000 // live traffic numbers refresh every 5 seconds

function hourLabel(iso) {
  return new Date(iso).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
}

function age(iso) {
  const seconds = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000)
  if (seconds < 60) return 'just now'
  if (seconds < 3600) return `${Math.floor(seconds / 60)} min ago`
  if (seconds < 86400) return `${Math.floor(seconds / 3600)} h ago`
  return `${Math.floor(seconds / 86400)} d ago`
}

function daysLeft(iso) {
  return Math.max(0, Math.ceil((new Date(iso).getTime() - Date.now()) / 86400000))
}

// A horizontal bar with its count, for "MITRE ATT&CK tactics" and "Open alerts by status".
function BarRow({ label, count, max, tone }) {
  const width = max > 0 ? Math.max(4, Math.round((count / max) * 100)) : 0
  return (
    <div className="bar-row">
      <span className="bar-label" title={label}>{label}</span>
      <span className="bar-track">
        <span className={`bar-fill ${tone}`} style={{ width: `${count ? width : 0}%` }} />
      </span>
      <span className="bar-count">{count}</span>
    </div>
  )
}

// U-01 Dashboard Overview (UC-SU-14): open alerts across the network, updated live.
export default function Dashboard() {
  const { role, me } = useOutletContext()
  const [data, setData] = useState(null)
  const [error, setError] = useState('')
  const pending = useRef(null)

  const load = useCallback(() => {
    api('/api/dashboard/summary', { auth: true })
      .then((summary) => {
        setData(summary)
        setError('')
      })
      .catch((err) => setError(err.message))
  }, [])

  // First load, then refresh the live traffic numbers every few seconds.
  useEffect(() => {
    load()
    const timer = setInterval(load, REFRESH_MS)
    return () => clearInterval(timer)
  }, [load])

  // A new or changed alert refreshes the counts at once (grouped, so a burst of alerts is one request).
  const live = useAlertSocket((msg) => {
    if (msg.type !== 'alert.created' && msg.type !== 'alert.updated') return
    clearTimeout(pending.current)
    pending.current = setTimeout(load, 300)
  })
  useEffect(() => () => clearTimeout(pending.current), [])

  const workspace = me && me.workspace
  const onTrial = workspace && workspace.plan === 'trial'

  return (
    <>
      <PageHeader title="Dashboard" subtitle="Open alerts across your network. Updates live." role={role} live={live} />

      {onTrial && (
        <div className="trial-banner">
          <span>
            You are on the free trial
            {workspace.trial_ends_at ? `, ${daysLeft(workspace.trial_ends_at)} days left` : ''}. Subscribe to keep
            monitoring after it ends.
          </span>
          {role === 'owner' && (
            <Link className="btn btn-primary btn-sm" to="/plan">Subscribe</Link>
          )}
        </div>
      )}

      {error && !data && (
        <div className="banner banner-error" role="alert">
          {error} <button type="button" className="link-button" onClick={load}>Try again</button>
        </div>
      )}
      {!data && !error && <p className="muted">Loading dashboard…</p>}

      {data && <DashboardBody data={data} stale={error} />}
    </>
  )
}

function DashboardBody({ data, stale }) {
  const hours = data.alerts_last_24h
  const maxHour = Math.max(1, ...hours.map((h) => h.count))
  const traffic = data.traffic
  const maxFlows = Math.max(1, ...traffic.flows_per_5s)
  const maxTactic = Math.max(0, ...data.open_by_tactic.map((t) => t.count))
  const maxStatus = Math.max(0, ...STATUSES.map((s) => data.open_by_status[s] || 0))
  const sensorsUp = traffic.sensors_online > 0

  return (
    <div className="dash">
      {stale && <div className="banner banner-warning">Could not refresh: {stale}. Showing the last numbers.</div>}

      {/* Open alerts by severity */}
      <section className="dash-cards" aria-label="Open alerts by severity">
        {SEVERITIES.map((s) => (
          <Link key={s} to={`/alerts?severity=${s}`} className={`card sev-card sev-card-${s.toLowerCase()}`}>
            <div className="sev-card-top">
              <span className="muted">Open · {s}</span>
              <SeverityChip severity={s} />
            </div>
            <div className="sev-card-count">{data.open_by_severity[s] || 0}</div>
          </Link>
        ))}
      </section>

      <section className="dash-row dash-row-top">
        {/* Alerts over time */}
        <div className="card panel">
          <div className="panel-head">
            <h2>Alerts over time</h2>
            <span className="muted small">Last 24 hours</span>
          </div>
          <div className="hour-chart" role="img" aria-label={`Alerts per hour, last 24 hours: ${hours.reduce((n, h) => n + h.count, 0)} in total`}>
            {hours.map((h) => (
              <div className="hour-col" key={h.hour} title={`${hourLabel(h.hour)}: ${h.count} alert${h.count === 1 ? '' : 's'}`}>
                <span className="hour-bar" style={{ height: `${(h.count / maxHour) * 100}%` }} />
              </div>
            ))}
          </div>
          <div className="hour-axis muted small">
            <span>{hourLabel(hours[0].hour)}</span>
            <span>{hourLabel(hours[12].hour)}</span>
            <span>Now</span>
          </div>
        </div>

        {/* Live traffic (U-12) */}
        <div className="card panel">
          <div className="panel-head">
            <h2>Live traffic</h2>
            <span className="muted small">Every 5 seconds</span>
          </div>
          <div className="stat-pair">
            <div className="stat">
              <span className="muted small">Flows / sec</span>
              <strong>{traffic.flows_per_sec}</strong>
            </div>
            <div className="stat">
              <span className="muted small">Alerts last min</span>
              <strong>{traffic.alerts_last_min}</strong>
            </div>
          </div>
          <div className="mini-chart" role="img" aria-label="Flows received in the last minute">
            {traffic.flows_per_5s.map((n, i) => (
              <span key={i} className="mini-bar" style={{ height: `${Math.max(6, (n / maxFlows) * 100)}%` }} title={`${n} flows`} />
            ))}
          </div>
          <div className="panel-foot">
            <span className="muted small">
              {traffic.sensors_total === 0
                ? 'No sensor connected'
                : `${traffic.sensors_online} of ${traffic.sensors_total} sensor${traffic.sensors_total === 1 ? '' : 's'} online`}
            </span>
            {traffic.sensors_total > 0 && (
              <span className={`chip ${sensorsUp ? 'chip-online' : 'chip-offline'}`}>{sensorsUp ? 'Online' : 'Offline'}</span>
            )}
          </div>
        </div>
      </section>

      <section className="dash-row dash-row-bottom">
        {/* Recent Critical and High alerts */}
        <div className="card panel">
          <div className="panel-head">
            <h2>Recent Critical and High alerts</h2>
            <Link to="/alerts" className="small">Open queue</Link>
          </div>
          {data.recent_critical_high.length === 0 ? (
            <p className="muted small empty">No open Critical or High alerts.</p>
          ) : (
            <table className="mini-table">
              <thead>
                <tr>
                  <th scope="col"><span className="sr-only">Severity</span></th>
                  <th scope="col">ID</th>
                  <th scope="col">Category</th>
                  <th scope="col">Source</th>
                  <th scope="col">Age</th>
                  <th scope="col">Status</th>
                </tr>
              </thead>
              <tbody>
                {data.recent_critical_high.map((a) => (
                  <tr key={a.id}>
                    <td><SeverityChip severity={a.severity} /></td>
                    <td><Link to={`/alerts/${a.id}`}>#{a.id}</Link></td>
                    <td>{a.attack_category || a.detection_type}</td>
                    <td className="mono">{a.src_ip || '-'}</td>
                    <td className="nowrap">{age(a.created_at)}</td>
                    <td className="nowrap">{a.status}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>

        {/* MITRE ATT&CK tactics */}
        <div className="card panel">
          <div className="panel-head">
            <h2>MITRE ATT&amp;CK tactics</h2>
          </div>
          {data.open_by_tactic.length === 0 ? (
            <p className="muted small empty">No open alerts.</p>
          ) : (
            data.open_by_tactic.map((t) => (
              <BarRow key={t.name} label={t.name} count={t.count} max={maxTactic} tone={t.name === 'Not mapped' ? 'tone-grey' : 'tone-purple'} />
            ))
          )}
        </div>

        {/* Open alerts by status */}
        <div className="card panel">
          <div className="panel-head">
            <h2>Open alerts by status</h2>
          </div>
          {STATUSES.map((s, i) => (
            <BarRow key={s} label={s} count={data.open_by_status[s] || 0} max={maxStatus} tone={['tone-blue', 'tone-teal', 'tone-grey', 'tone-orange'][i]} />
          ))}
        </div>
      </section>
    </div>
  )
}
