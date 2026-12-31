import { useCallback, useEffect, useState } from 'react'
import { Link, useOutletContext, useParams } from 'react-router-dom'
import { api } from '../api.js'
import PageHeader from '../components/PageHeader.jsx'
import SeverityChip from '../components/SeverityChip.jsx'
import { useAlertSocket } from '../live.js'
import {
  DISPOSITIONS, DispositionChip, REVIEW_ROLES, StatusChip, TRIAGE_ROLES, categoryOf, formatFullTime, mayTakeOver,
} from './alertsShared.jsx'

const PROTOCOLS = { 1: 'ICMP', 6: 'TCP', 17: 'UDP' }

function bytes(n) {
  if (n < 1024) return `${n} B`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`
  return `${(n / (1024 * 1024)).toFixed(1)} MB`
}

function duration(ms) {
  if (ms < 1000) return `${Math.round(ms)} ms`
  return `${(ms / 1000).toFixed(1)} s`
}

// A pop-up with a title, a body and a row of buttons. Click outside to close.
function Dialog({ title, onClose, children }) {
  return (
    <div className="overlay" onClick={onClose}>
      <div className="card dialog dialog-wide" role="dialog" aria-modal="true" aria-label={title} onClick={(e) => e.stopPropagation()}>
        <h2>{title}</h2>
        {children}
      </div>
    </div>
  )
}

// U-04 Close Alert with Disposition (UC-SU-17). The disposition is the label the model learns from.
function CloseDialog({ alertId, onDone, onClose }) {
  const [disposition, setDisposition] = useState('')
  const [reason, setReason] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  async function submit(e) {
    e.preventDefault()
    if (!disposition) return setError('Choose a disposition.')
    if (!reason.trim()) return setError('Enter a reason for your decision.')
    setBusy(true)
    setError('')
    try {
      const updated = await api(`/api/alerts/${alertId}/close`, {
        method: 'POST', body: { disposition, reason: reason.trim() }, auth: true,
      })
      onDone(updated, `Alert closed as ${disposition}.`)
    } catch (err) {
      setError(err.message)
      setBusy(false)
    }
  }

  return (
    <Dialog title="Close alert" onClose={busy ? () => {} : onClose}>
      <form onSubmit={submit} className="dialog-form">
        <fieldset className="radio-group">
          <legend>Disposition</legend>
          {DISPOSITIONS.map((d) => (
            <label key={d.value} className={`radio-card${disposition === d.value ? ' on' : ''}`}>
              <input type="radio" name="disposition" value={d.value} checked={disposition === d.value} onChange={() => setDisposition(d.value)} />
              <span><strong>{d.value}</strong><span className="muted small">{d.hint}</span></span>
            </label>
          ))}
        </fieldset>
        <div className="field">
          <label htmlFor="close-reason">Reason</label>
          <textarea id="close-reason" rows="3" maxLength="1000" value={reason} onChange={(e) => setReason(e.target.value)} placeholder="Why did you choose this disposition?" />
        </div>
        {error && <div className="banner banner-error" role="alert">{error}</div>}
        <div className="dialog-actions">
          <button type="button" className="btn" onClick={onClose} disabled={busy}>Cancel</button>
          <button type="submit" className="btn btn-primary" disabled={busy}>{busy ? 'Closing…' : 'Confirm'}</button>
        </div>
      </form>
    </Dialog>
  )
}

// U-05 Escalate to Senior Analyst (UC-SU-34).
function EscalateDialog({ alertId, onDone, onClose }) {
  const [reason, setReason] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  async function submit(e) {
    e.preventDefault()
    if (!reason.trim()) return setError('Enter a reason for escalating.')
    setBusy(true)
    setError('')
    try {
      const updated = await api(`/api/alerts/${alertId}/escalate`, {
        method: 'POST', body: { reason: reason.trim() }, auth: true,
      })
      onDone(updated, 'Alert escalated. It now waits for a Senior Analyst or SOC Manager.')
    } catch (err) {
      setError(err.message)
      setBusy(false)
    }
  }

  return (
    <Dialog title="Escalate to Senior Analyst" onClose={busy ? () => {} : onClose}>
      <form onSubmit={submit} className="dialog-form">
        <p className="muted">This assigns the alert to you if it is not yet, then sends it to the escalated queue. The first Senior Analyst or SOC Manager to take it reviews it. Say what you found and why you need a second opinion.</p>
        <div className="field">
          <label htmlFor="esc-reason">Reason</label>
          <textarea id="esc-reason" rows="3" maxLength="1000" value={reason} onChange={(e) => setReason(e.target.value)} />
        </div>
        {error && <div className="banner banner-error" role="alert">{error}</div>}
        <div className="dialog-actions">
          <button type="button" className="btn" onClick={onClose} disabled={busy}>Cancel</button>
          <button type="submit" className="btn btn-primary" disabled={busy}>{busy ? 'Escalating…' : 'Confirm'}</button>
        </div>
      </form>
    </Dialog>
  )
}

// Take an escalated alert from another reviewer (UC-SU-35). A reason is needed and goes in the Activity and Audit Log.
function TakeOverDialog({ alert, onDone, onClose }) {
  const [reason, setReason] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  async function submit(e) {
    e.preventDefault()
    if (!reason.trim()) return setError('Enter a reason for taking this over.')
    setBusy(true)
    setError('')
    try {
      const updated = await api(`/api/alerts/${alert.id}/assign`, {
        method: 'POST', body: { reason: reason.trim() }, auth: true,
      })
      onDone(updated, `You took this alert over from ${alert.assigned_to?.name}.`)
    } catch (err) {
      setError(err.message)
      setBusy(false)
    }
  }

  return (
    <Dialog title="Take over this alert" onClose={busy ? () => {} : onClose}>
      <form onSubmit={submit} className="dialog-form">
        <p className="muted">{alert.assigned_to?.name} has this alert now. Say why you are taking it over. This is saved in the Activity log and the Audit Log.</p>
        <div className="field">
          <label htmlFor="take-reason">Reason</label>
          <textarea id="take-reason" rows="3" maxLength="1000" value={reason} onChange={(e) => setReason(e.target.value)} />
        </div>
        {error && <div className="banner banner-error" role="alert">{error}</div>}
        <div className="dialog-actions">
          <button type="button" className="btn" onClick={onClose} disabled={busy}>Cancel</button>
          <button type="submit" className="btn btn-primary" disabled={busy}>{busy ? 'Taking over…' : 'Take over'}</button>
        </div>
      </form>
    </Dialog>
  )
}

// A note on an open alert. It joins the Activity log and cannot be edited or deleted.
function NoteForm({ alertId, onAdded }) {
  const [text, setText] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  async function submit(e) {
    e.preventDefault()
    if (!text.trim()) return setError('Write a note first.')
    setBusy(true)
    setError('')
    try {
      await api(`/api/alerts/${alertId}/notes`, { method: 'POST', body: { note: text.trim() }, auth: true })
      setText('')
      onAdded()
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <form onSubmit={submit} className="note-form">
      <label htmlFor="alert-note" className="sr-only">Add note</label>
      <textarea id="alert-note" rows="2" maxLength="1000" value={text} placeholder="Add a note. It cannot be edited or deleted." onChange={(e) => setText(e.target.value)} />
      <div className="note-foot">
        <span className="muted small">{text.length}/1000</span>
        <button type="submit" className="btn btn-sm" disabled={busy || !text.trim()}>{busy ? 'Adding…' : 'Add note'}</button>
      </div>
      {error && <div className="banner banner-error" role="alert">{error}</div>}
    </form>
  )
}

function Row({ label, children }) {
  return (
    <>
      <dt>{label}</dt>
      <dd>{children}</dd>
    </>
  )
}

// U-03 Alert Details (UC-SU-12, 13, 15, 16, 17, 34): everything about one alert and what you can do with it.
export default function AlertDetails() {
  const { role, me } = useOutletContext()
  const { id } = useParams()
  const [alert, setAlert] = useState(null)
  const [history, setHistory] = useState([])
  const [error, setError] = useState(null)
  const [notice, setNotice] = useState('')
  const [actionError, setActionError] = useState('')
  const [dialog, setDialog] = useState(null) // 'close' | 'escalate' | 'takeover'
  const [busy, setBusy] = useState(false)

  const load = useCallback(() => {
    Promise.all([
      api(`/api/alerts/${id}`, { auth: true }),
      api(`/api/alerts/${id}/history`, { auth: true }),
    ])
      .then(([a, h]) => {
        setAlert(a)
        setHistory(h)
        setError(null)
      })
      .catch(setError)
  }, [id])

  useEffect(() => {
    setAlert(null)
    setNotice('')
    load()
  }, [load])

  // Somebody changed this alert: show it straight away.
  const live = useAlertSocket((msg) => {
    if (msg.type === 'alert.updated' && String(msg.data.id) === String(id)) load()
  })

  function done(updated, message) {
    setAlert(updated)
    setNotice(message)
    setActionError('')
    setDialog(null)
    api(`/api/alerts/${id}/history`, { auth: true }).then(setHistory).catch(() => {})
  }

  async function act(path, options, message) {
    setBusy(true)
    setActionError('')
    try {
      const updated = await api(`/api/alerts/${id}/${path}`, { ...options, auth: true })
      done(updated, message)
    } catch (err) {
      setActionError(err.message)
    } finally {
      setBusy(false)
    }
  }

  // E-08 Alert Detail Errors
  if (error) {
    const missing = error.status === 404
    return (
      <>
        <PageHeader title="Alert" role={role} />
        <section className="card placeholder">
          <h2>{missing ? 'This alert is no longer available' : 'The alert could not be loaded'}</h2>
          <p>{missing ? 'It may have been removed, or it belongs to another workspace.' : error.message}</p>
          {!missing && <button type="button" className="btn" onClick={load}>Try again</button>}{' '}
          <Link className="btn" to="/alerts">Back to Alert Queue</Link>
        </section>
      </>
    )
  }
  if (!alert) {
    return (
      <>
        <PageHeader title="Alert" role={role} live={live} />
        <p className="muted">Loading alert…</p>
      </>
    )
  }

  const isClosed = alert.status === 'Closed'
  const isEscalated = alert.status === 'Escalated'
  const holder = alert.assigned_to
  const mine = Boolean(me && holder && holder.id === me.id)
  const canTriage = TRIAGE_ROLES.includes(role)
  const isReviewer = REVIEW_ROLES.includes(role)
  const isAnalyst = role === 'analyst'
  // What this person can do right now. Everyone else only views the alert (UC-SU-35).
  const canAssign = canTriage && !isClosed && !holder && (isEscalated ? isReviewer : true)
  const canTakeOver = canTriage && isEscalated && isReviewer && holder && !mine && mayTakeOver(role, alert.assigned_role)
  const canWork = canTriage && !isClosed && mine // close and release need the alert assigned to me
  const canEscalate = isAnalyst && !isClosed && !isEscalated && (!holder || mine)
  const canNote = canTriage && !isClosed
  const flow = alert.flow
  const maxImpact = Math.max(0, ...(alert.explanation || []).map((f) => Math.abs(f.impact)))

  return (
    <>
      <PageHeader
        title={`Alert #${alert.id}`}
        subtitle={`${categoryOf(alert)} · ${formatFullTime(alert.created_at)}`}
        role={role}
        live={live}
      >
        <SeverityChip severity={alert.severity} />
        <StatusChip status={alert.status} />
      </PageHeader>
      <div className="crumbs"><Link to="/alerts">Alert Queue</Link> / #{alert.id}</div>

      {notice && <div className="banner banner-success" role="status">{notice}</div>}

      <div className="detail-grid">
        <div className="detail-main">
          <section className="card panel">
            <h2>Detection</h2>
            <dl className="kv">
              <Row label="ML confidence">
                <span className="conf">
                  <span className="conf-track"><span className="conf-fill" style={{ width: `${Math.round(alert.confidence * 100)}%` }} /></span>
                  <strong>{Math.round(alert.confidence * 100)}%</strong>
                </span>
              </Row>
              <Row label="Detection type">{alert.detection_type}</Row>
              <Row label="Attack category">{categoryOf(alert)}</Row>
              <Row label="MITRE ATT&CK">
                {alert.mitre ? <>{alert.mitre.tactic}: {alert.mitre.technique}</> : <span className="muted">Not mapped</span>}
              </Row>
              <Row label="Seen by sensor">{alert.sensors.length ? alert.sensors.join(', ') : '-'}</Row>
              {isEscalated && <Row label="Escalated by">{alert.escalated_by || '-'}</Row>}
              <Row label={isEscalated ? 'Taken by' : 'Assigned to'}>
                {holder ? holder.name : <span className="muted">{isEscalated ? 'Waiting for a reviewer' : 'Unassigned'}</span>}
              </Row>
            </dl>
          </section>

          <section className="card panel">
            <h2>Network flow</h2>
            <dl className="kv">
              <Row label="Source"><span className="mono">{flow.src_ip}:{flow.src_port}</span></Row>
              <Row label="Destination"><span className="mono">{flow.dst_ip}:{flow.dst_port}</span></Row>
              <Row label="Protocol">{PROTOCOLS[flow.protocol] || `Protocol ${flow.protocol}`}</Row>
              <Row label="Total bytes">{bytes(flow.total_bytes)}</Row>
              <Row label="Duration">{duration(flow.duration_ms)}</Row>
              <Row label="Flow started">{formatFullTime(flow.start_time)}</Row>
            </dl>
          </section>

          <section className="card panel">
            <h2>Why it was flagged</h2>
            {alert.explanation && alert.explanation.length > 0 ? (
              <div className="impacts">
                {alert.explanation.map((f) => (
                  <div className="bar-row impact-row" key={f.feature}>
                    <span className="bar-label" title={f.feature}>{f.feature}</span>
                    <span className="bar-track">
                      <span className={`bar-fill ${f.impact >= 0 ? 'tone-orange' : 'tone-blue'}`} style={{ width: `${maxImpact ? Math.max(4, Math.round((Math.abs(f.impact) / maxImpact) * 100)) : 0}%` }} />
                    </span>
                    <span className="bar-count">{f.impact.toFixed(2)}</span>
                  </div>
                ))}
              </div>
            ) : (
              <p className="muted">Explanation is not available for this alert.</p>
            )}
          </section>
        </div>

        <aside className="detail-side">
          <section className="card panel">
            <h2>{isClosed ? 'Decision' : 'Actions'}</h2>

            {isClosed && (
              <dl className="kv kv-one">
                <Row label="Disposition"><DispositionChip disposition={alert.disposition} /></Row>
                <Row label="Reason">{alert.disposition_reason || '-'}</Row>
                <Row label="Closed by">{alert.assigned_to ? alert.assigned_to.name : '-'}</Row>
                <Row label="Closed at">{formatFullTime(alert.closed_at)}</Row>
              </dl>
            )}

            {!isClosed && !canTriage && (
              <p className="muted">Your role can view alerts but cannot change them.</p>
            )}

            {!isClosed && canTriage && !canAssign && !canTakeOver && !canWork && !canEscalate && (
              <p className="muted">
                {isEscalated && !holder
                  ? 'This alert is escalated and waits for a Senior Analyst or SOC Manager to review it.'
                  : isEscalated
                    ? `Taken by ${holder.name}. You can view it, but only they can close or release it.`
                    : `This alert is assigned to ${holder?.name}. Only they can change it.`}
              </p>
            )}

            {actionError && <div className="banner banner-error" role="alert">{actionError}</div>}

            {(canAssign || canTakeOver || canWork || canEscalate) && (
              <div className="action-list">
                {canAssign && (
                  <button type="button" className="btn btn-primary" disabled={busy} onClick={() => act('assign', { method: 'POST' }, isEscalated ? 'You took this escalated alert.' : 'Alert assigned to you.')}>
                    Assign to me
                  </button>
                )}
                {canTakeOver && (
                  <button type="button" className="btn btn-primary" disabled={busy} onClick={() => setDialog('takeover')}>
                    Take over from {holder.name}
                  </button>
                )}
                {canWork && (
                  <button type="button" className="btn btn-primary" disabled={busy} onClick={() => setDialog('close')}>
                    Close with disposition
                  </button>
                )}
                {canWork && (
                  <button type="button" className="btn" disabled={busy} onClick={() => act('release', { method: 'POST' }, isEscalated ? 'Alert released back to the escalated queue.' : 'Alert released.')}>
                    Release
                  </button>
                )}
                {canEscalate && (
                  <button type="button" className="btn" disabled={busy} onClick={() => setDialog('escalate')}>
                    Escalate to Senior Analyst
                  </button>
                )}
              </div>
            )}
          </section>

          <section className="card panel">
            <h2>Activity</h2>
            {history.length === 0 && <p className="muted small">No activity yet.</p>}
            {canNote && <NoteForm alertId={alert.id} onAdded={() => api(`/api/alerts/${id}/history`, { auth: true }).then(setHistory).catch(() => {})} />}
            <ol className="timeline">
              {history.map((h, i) => (
                <li key={i}>
                  <div className="tl-action">{h.action}</div>
                  {h.note && <div className="tl-note">{h.note}</div>}
                  <div className="muted small">{h.user ? h.user.name : 'System'} · {formatFullTime(h.at)}</div>
                </li>
              ))}
            </ol>
          </section>
        </aside>
      </div>

      {dialog === 'close' && <CloseDialog alertId={alert.id} onDone={done} onClose={() => setDialog(null)} />}
      {dialog === 'escalate' && <EscalateDialog alertId={alert.id} onDone={done} onClose={() => setDialog(null)} />}
      {dialog === 'takeover' && <TakeOverDialog alert={alert} onDone={done} onClose={() => setDialog(null)} />}
    </>
  )
}
