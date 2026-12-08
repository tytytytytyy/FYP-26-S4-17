import { useCallback, useEffect, useState } from 'react'
import { useOutletContext } from 'react-router-dom'
import { api } from '../api.js'
import PageHeader from '../components/PageHeader.jsx'

const DISPOSITIONS = [
  { name: 'True Positive', tone: 'retrain-tp' },
  { name: 'Benign Positive', tone: 'retrain-bp' },
  { name: 'False Positive', tone: 'retrain-fp' },
]
const SCORES = [
  { key: 'precision', label: 'Precision' },
  { key: 'recall', label: 'Recall' },
  { key: 'f1', label: 'F1' },
  { key: 'false_positive_rate', label: 'FPR' },
]
const POLL_MS = 3000 // a running job is checked every 3 seconds
const IN_PROGRESS = 'A model retraining run is already in progress' // UC-ML-14 5a
const NO_LABELS = 'No new labels available for the selected scope' // UC-ML-14 6a

function score(value) {
  return value === null || value === undefined ? '–' : value.toFixed(4)
}

function when(iso) {
  return iso ? new Date(iso).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' }) : ''
}

function scopeQuery(scope) {
  const params = new URLSearchParams()
  if (scope.from) params.set('date_from', scope.from)
  if (scope.to) params.set('date_to', scope.to)
  return params.toString() ? `?${params}` : ''
}

// M-01 Models and Retraining (UC-ML-14): retrain from accepted analyst labels and see the deploy gate result.
export default function ModelsRetrainingPage() {
  const { role } = useOutletContext()
  const [active, setActive] = useState(null)
  const [noModel, setNoModel] = useState(false)
  const [scope, setScope] = useState({ from: '', to: '' })
  const [preview, setPreview] = useState(null)
  const [confirming, setConfirming] = useState(null) // the preview the ML Engineer is asked to confirm
  const [run, setRun] = useState(null)
  const [message, setMessage] = useState(null) // { tone, text }
  const [busy, setBusy] = useState(false)

  const loadActive = useCallback(() => {
    api('/api/model/performance', { auth: true })
      .then((body) => {
        setActive(body)
        setNoModel(false)
      })
      .catch((err) => {
        if (err.status === 404) setNoModel(true)
        else setMessage({ tone: 'error', text: err.message })
      })
  }, [])

  // The newest run, so a run that is still going (or just finished) shows after a reload.
  useEffect(() => {
    loadActive()
    api('/api/model/retrain/latest', { auth: true })
      .then(setRun)
      .catch((err) => setMessage({ tone: 'error', text: err.message }))
  }, [loadActive])

  // Label counts for the chosen scope. A half-typed range waits until it is valid.
  useEffect(() => {
    if (scope.from && scope.to && scope.from > scope.to) return
    api(`/api/model/retrain/preview${scopeQuery(scope)}`, { auth: true })
      .then(setPreview)
      .catch((err) => setMessage({ tone: 'error', text: err.message }))
  }, [scope])

  // While a run is going, check on it until it ends. An approved model changes the active scores.
  const runId = run && run.status === 'running' ? run.run_id : null
  useEffect(() => {
    if (!runId) return undefined
    const timer = setInterval(() => {
      api(`/api/model/retrain/${runId}`, { auth: true })
        .then((latest) => {
          setRun(latest)
          if (latest.status !== 'running') loadActive()
        })
        .catch((err) => setMessage({ tone: 'error', text: err.message }))
    }, POLL_MS)
    return () => clearInterval(timer)
  }, [runId, loadActive])

  const badRange = scope.from && scope.to && scope.from > scope.to

  // Steps 3 to 6: check the scope, then show how many labels the run will use before it starts.
  async function startRetraining() {
    setMessage(null)
    setBusy(true)
    try {
      const fresh = await api(`/api/model/retrain/preview${scopeQuery(scope)}`, { auth: true })
      setPreview(fresh)
      if (fresh.running) setMessage({ tone: 'error', text: IN_PROGRESS })
      else if (fresh.labels === 0) setMessage({ tone: 'warning', text: NO_LABELS })
      else setConfirming(fresh)
    } catch (err) {
      setMessage({ tone: 'error', text: err.message })
    } finally {
      setBusy(false)
    }
  }

  // Step 7: the ML Engineer confirms and the run starts in the background.
  async function confirm() {
    setBusy(true)
    try {
      const started = await api('/api/model/retrain', {
        method: 'POST',
        body: { date_from: scope.from || null, date_to: scope.to || null },
        auth: true,
      })
      setRun(started)
      setConfirming(null)
      setMessage(null)
    } catch (err) {
      setConfirming(null)
      setMessage({ tone: err.status === 409 && err.message === NO_LABELS ? 'warning' : 'error', text: err.message })
    } finally {
      setBusy(false)
    }
  }

  const running = run && run.status === 'running'

  return (
    <>
      <PageHeader title="Models and Retraining" subtitle="Random Forest and Isolation Forest models used by every workspace." role={role} />

      {noModel && <div className="banner banner-warning retrain-gap">No model has been trained yet, so there is nothing to retrain.</div>}
      {message && <div className={`banner banner-${message.tone} retrain-gap`} role="alert">{message.text}</div>}

      <div className="dash">
        <section className="card panel">
          <div className="panel-head">
            <h2>Retrain from analyst labels</h2>
            {active && <span className="muted small">Active model {active.version}, trained {when(active.trained_at)}</span>}
          </div>

          <div className="retrain-tiles">
            {DISPOSITIONS.map((d) => (
              <div key={d.name} className={`retrain-tile ${d.tone}`}>
                <span className="small">{d.name}</span>
                <strong>{preview ? (preview.labels_by_disposition[d.name] || 0).toLocaleString() : '…'}</strong>
              </div>
            ))}
          </div>
          <p className="muted small">
            {preview ? preview.labels.toLocaleString() : '…'} accepted labels in this scope, from workspaces that opted in.
            Leave the dates empty to use every accepted label.
          </p>

          <div className="sensors-row">
            <div className="field">
              <label htmlFor="retrain-from">Closed from</label>
              <input id="retrain-from" type="date" value={scope.from} max={scope.to || undefined} disabled={!!confirming}
                onChange={(e) => setScope((s) => ({ ...s, from: e.target.value }))} />
            </div>
            <div className="field">
              <label htmlFor="retrain-to">Closed to</label>
              <input id="retrain-to" type="date" value={scope.to} min={scope.from || undefined} disabled={!!confirming}
                aria-invalid={badRange ? 'true' : undefined}
                onChange={(e) => setScope((s) => ({ ...s, to: e.target.value }))} />
            </div>
            {!confirming && (
              <button type="button" className="btn btn-primary" onClick={startRetraining}
                disabled={busy || running || noModel || badRange}>
                Start Retraining
              </button>
            )}
          </div>
          {badRange && <span className="field-error small">The start date must not be after the end date.</span>}

          {confirming && (
            <div className="banner banner-info retrain-confirm">
              <span>
                <strong>Retrain with {confirming.labels.toLocaleString()} new labels?</strong>
                {DISPOSITIONS.map((d) => `${confirming.labels_by_disposition[d.name] || 0} ${d.name}`).join(', ')}.
                Training takes a few minutes. The held-back test set is never trained on.
              </span>
              <span className="retrain-actions">
                <button type="button" className="btn btn-sm" onClick={() => setConfirming(null)} disabled={busy}>Cancel</button>
                <button type="button" className="btn btn-primary btn-sm" onClick={confirm} disabled={busy}>Confirm</button>
              </span>
            </div>
          )}
        </section>

        <LatestRun run={run} onRetry={startRetraining} busy={busy} />
      </div>
    </>
  )
}

const GATE = {
  'Auto-approved': { chip: 'Passed gate', className: 'chip-online', banner: 'success', text: (v) => `New version ${v} passed the deploy gate and is now active.` },
  Held: { chip: 'Held', className: 'retrain-chip-held', banner: 'warning', text: (v) => `New version ${v} did not pass the deploy gate and is Held for review.` },
  'No change': { chip: 'No change', className: 'chip-offline', banner: 'info', text: (v) => `New version ${v} scored the same as the active model, so it was not deployed.` },
}

function LatestRun({ run, onRetry, busy }) {
  if (!run) {
    return (
      <section className="card panel">
        <div className="panel-head"><h2>Latest retraining run</h2></div>
        <p className="muted small empty">No retraining run since the server started.</p>
      </section>
    )
  }

  const outcome = run.outcome
  const gate = outcome ? GATE[outcome.status] : null
  return (
    <section className="card panel">
      <div className="panel-head">
        <h2>Latest retraining run</h2>
        {run.status === 'running' && <span className="waiting small"><span className="spinner" aria-hidden="true" />Running</span>}
        {run.status === 'failed' && <span className="chip status-offline">Failed</span>}
        {gate && <span className={`chip ${gate.className}`}>{gate.chip}</span>}
      </div>
      <p className="muted small">Started {when(run.started_at)}{run.finished_at ? `, finished ${when(run.finished_at)}` : ''}</p>

      {run.status === 'running' && (
        <p className="small">Training a new model with the analysts&apos; labels. This takes a few minutes; you can leave this page and come back.</p>
      )}

      {run.status === 'failed' && (
        <div className="banner banner-error retrain-confirm" role="alert">
          <span>{run.error}</span>
          <button type="button" className="btn btn-sm" onClick={onRetry} disabled={busy}>Retry</button>
        </div>
      )}

      {outcome && (
        <>
          <div className={`banner banner-${gate ? gate.banner : 'info'} retrain-gap`}>{gate ? gate.text(outcome.version) : outcome.status}</div>
          <div className="retrain-scores">
            {SCORES.map((s) => (
              <div key={s.key} className="stat">
                <span className="muted small">{s.label}</span>
                <span><strong>{score(outcome[s.key])}</strong>{run.before && <span className="muted small"> vs {score(run.before[s.key])}</span>}</span>
              </div>
            ))}
          </div>
          <Changes title="Improved" items={outcome.improved} />
          <Changes title="Worse" items={outcome.worsened} />
          <p className="muted small">
            Trained with {Object.entries(outcome.analyst_labels).map(([label, n]) => `${n} ${label}`).join(', ') || 'no'} analyst
            labels{run.before ? `, compared with ${run.before.version}` : ''}.
          </p>
        </>
      )}
      <p className="muted small">Deploy gate: tested on the fixed held-back test set. Released only if no score gets worse and at least one improves; otherwise Held for review.</p>
    </section>
  )
}

function Changes({ title, items }) {
  if (!items.length) return null
  return (
    <p className="small retrain-changes">
      <strong>{title}:</strong>{' '}
      {items.map((c) => `${c.metric.replace('false_positive_rate', 'FPR')} ${score(c.before)} to ${score(c.after)}`).join('; ')}
    </p>
  )
}
