import { useCallback, useEffect, useState } from 'react'
import { useOutletContext } from 'react-router-dom'
import { api } from '../api.js'
import PageHeader from '../components/PageHeader.jsx'
import SeverityChip from '../components/SeverityChip.jsx'
import { useAlertSocket } from '../live.js'
import RuleForm from './RuleForm.jsx'
import { RuleStatus, describeCondition, describeConditions } from './rulesShared.jsx'

// Only these roles can change rules and the threshold (UC-SU-40, 42, 43, 44). Everyone else views.
const MANAGERS = ['owner', 'soc_manager']

const pct = (v) => `${(v * 100).toFixed(0)}%`

// Alert threshold card (UC-SU-44).
function ThresholdCard({ canChange }) {
  const [settings, setSettings] = useState(null)
  const [value, setValue] = useState(0.5)
  const [error, setError] = useState(null)
  const [message, setMessage] = useState(null)
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    api('/api/settings/thresholds', { auth: true })
      .then((s) => {
        setSettings(s)
        setValue(s.min_confidence)
      })
      .catch(setError)
  }, [])

  async function send(path, method, body) {
    setMessage(null)
    setBusy(true)
    try {
      const s = await api(path, { method, body, auth: true })
      setSettings(s)
      setValue(s.min_confidence)
      setMessage({ ok: true, text: `Alert threshold saved: ${s.min_confidence.toFixed(2)}. It applies to new traffic.` })
    } catch (err) {
      setMessage({ ok: false, text: err.message })
    } finally {
      setBusy(false)
    }
  }

  function save() {
    // UC-SU-44 5a: the backend checks too; this saves a round trip.
    if (value < settings.allowed_min || value > settings.allowed_max) {
      setMessage({
        ok: false,
        text: `The threshold must be between ${settings.allowed_min.toFixed(2)} and ${settings.allowed_max.toFixed(2)} (the allowed range).`,
      })
      return
    }
    send('/api/settings/thresholds', 'PUT', { min_confidence: value })
  }

  const changed = settings && value !== settings.min_confidence

  return (
    <section className="card sensors-card">
      <div>
        <h3>Alert threshold</h3>
        <p className="muted small">
          The model must be at least this confident before an alert is raised. Lower means more alerts.
        </p>
      </div>
      {error && <div className="banner banner-error">Unable to load the alert threshold. Please try again.</div>}
      {settings && (
        <>
          <div className="threshold">
            <div className="threshold-marks small" aria-hidden="true">
              <span style={{ left: pct(settings.allowed_min) }}>{settings.allowed_min.toFixed(2)} allowed min</span>
              <span style={{ left: pct(settings.allowed_max) }}>{settings.allowed_max.toFixed(2)} allowed max</span>
            </div>
            <input
              type="range"
              min="0"
              max="1"
              step="0.01"
              value={value}
              onChange={(e) => setValue(Number(e.target.value))}
              disabled={!canChange || busy}
              aria-label="Alert threshold"
              aria-valuetext={value.toFixed(2)}
            />
            <div className="threshold-track" aria-hidden="true">
              <span style={{ left: pct(settings.allowed_min), width: pct(settings.allowed_max - settings.allowed_min) }} />
            </div>
            <div className="threshold-ends small" aria-hidden="true">
              <span>0.00</span>
              <span>1.00</span>
            </div>
          </div>
          <p className="threshold-value">
            <strong>{value.toFixed(2)}</strong>{' '}
            <span className="muted">
              {changed ? `not saved · current ${settings.min_confidence.toFixed(2)}` : 'current'} · default {settings.default.toFixed(2)}
            </span>
          </p>
          <p className="hint">
            The allowed range is set by the Vigil ML team for all workspaces.
            {!canChange && ' Only the workspace owner or a SOC Manager can change the threshold.'}
          </p>
          {message && <div className={`banner ${message.ok ? 'banner-success' : 'banner-error'}`}>{message.text}</div>}
          {canChange && (
            <div className="sensors-row">
              <button type="button" className="btn btn-primary" onClick={save} disabled={busy || !changed}>
                Save Threshold
              </button>
              <button type="button" className="btn" onClick={() => send('/api/settings/thresholds/reset', 'POST')} disabled={busy}>
                Reset to Default
              </button>
              {changed && (
                <button type="button" className="btn" onClick={() => { setValue(settings.min_confidence); setMessage(null) }} disabled={busy}>
                  Cancel
                </button>
              )}
            </div>
          )}
        </>
      )}
    </section>
  )
}

function RuleDetails({ rule, canChange, onEdit, onDelete, onClose }) {
  return (
    <div className="overlay" onClick={onClose}>
      <div className="card dialog rule-dialog" role="dialog" aria-modal="true" aria-labelledby="rule-details-title" onClick={(e) => e.stopPropagation()}>
        <h2 id="rule-details-title">{rule.name}</h2>
        {rule.description && <p>{rule.description}</p>}
        <dl className="sensors-details rule-details">
          <dt>Status</dt><dd><RuleStatus active={rule.is_active} /></dd>
          <dt>Severity</dt><dd><SeverityChip severity={rule.severity} /></dd>
          <dt>Attack category</dt><dd>{rule.attack_category}</dd>
          <dt>Alerts triggered</dt><dd>{rule.alerts_triggered.toLocaleString()}</dd>
          <dt>Created by</dt><dd>{rule.created_by ? rule.created_by.name : '-'}</dd>
          <dt>Last changed</dt><dd>{new Date(rule.updated_at).toLocaleString()}</dd>
        </dl>
        <h3 className="rule-sub">Conditions ({rule.match === 'all' ? 'all must match' : 'any can match'})</h3>
        <ul className="rule-condition-list">
          {rule.conditions.map((c, i) => <li key={i} className="mono">{describeCondition(c)}</li>)}
        </ul>
        <div className="dialog-actions">
          {canChange && <button type="button" className="btn btn-danger-outline" onClick={onDelete}>Delete</button>}
          {canChange && <button type="button" className="btn" onClick={onEdit}>Edit</button>}
          <button type="button" className="btn btn-primary" onClick={onClose}>Close</button>
        </div>
      </div>
    </div>
  )
}

function DeleteDialog({ rule, onConfirm, onCancel, busy }) {
  return (
    <div className="overlay" onClick={onCancel}>
      <div className="card dialog" role="dialog" aria-modal="true" aria-labelledby="rule-delete-title" onClick={(e) => e.stopPropagation()}>
        <h2 id="rule-delete-title">Delete “{rule.name}”?</h2>
        <p>This rule will stop raising alerts. Alerts it already raised stay in the alert queue.</p>
        <div className="dialog-actions">
          <button type="button" className="btn" onClick={onCancel} disabled={busy}>Cancel</button>
          <button type="button" className="btn btn-danger" onClick={onConfirm} disabled={busy}>Confirm</button>
        </div>
      </div>
    </div>
  )
}

// O-05 Detection Rules and Alert Threshold (UC-SU-40 to 44).
export default function RulesPage() {
  const { role } = useOutletContext()
  const canChange = MANAGERS.includes(role)
  const [rules, setRules] = useState(null)
  const [error, setError] = useState(null)
  const [message, setMessage] = useState(null)
  const [form, setForm] = useState(null) // { rule } while the create/edit dialog is open
  const [viewing, setViewing] = useState(null)
  const [deleting, setDeleting] = useState(null)
  const [busy, setBusy] = useState(false)

  const load = useCallback(() => {
    api('/api/rules', { auth: true })
      .then((page) => {
        setRules(page.items)
        setError(null)
      })
      .catch(() => setError('Unable to load rules. Please try again.')) // UC-SU-41 2a
  }, [])

  useEffect(() => {
    load()
  }, [load])

  // A new rule alert changes that rule's Alerts count, so reload the list when one arrives.
  const live = useAlertSocket((msg) => {
    if (msg.type === 'alert.created' && msg.data.detection_type === 'Custom rule') load()
  })

  function saved(rule, verb) {
    setForm(null)
    setMessage({ ok: true, text: `Rule “${rule.name}” ${verb}.` })
    load()
  }

  async function confirmDelete() {
    setBusy(true)
    try {
      await api(`/api/rules/${deleting.id}`, { method: 'DELETE', auth: true })
      setMessage({ ok: true, text: `Rule “${deleting.name}” deleted.` })
    } catch (err) {
      // UC-SU-43 5a: someone else already deleted it.
      setMessage({ ok: false, text: err.status === 404 ? 'This rule no longer exists.' : err.message })
    } finally {
      setBusy(false)
      setDeleting(null)
      load()
    }
  }

  return (
    <>
      <PageHeader title="Detection Rules" subtitle="Control how sensitive detection is for this workspace." role={role} live={live} />

      <ThresholdCard canChange={canChange} />

      <section className="card sensors-card">
        <div className="sensors-bar">
          <h3>Custom detection rules</h3>
          {canChange && (
            <button type="button" className="btn btn-primary" onClick={() => { setMessage(null); setForm({ rule: null }) }}>
              Create Rule
            </button>
          )}
        </div>
        <p className="muted small">A flow that matches an active rule raises an alert with the rule’s severity and category.</p>

        {message && <div className={`banner ${message.ok ? 'banner-success' : 'banner-error'}`}>{message.text}</div>}
        {error && <div className="banner banner-error">{error}</div>}
        {!error && rules === null && <p className="muted">Loading rules...</p>}

        {rules && rules.length === 0 && (
          <div className="placeholder">
            <h2>No custom rules yet</h2>
            {canChange && <p>Create a rule to raise alerts for traffic specific to your network.</p>}
          </div>
        )}

        {rules && rules.length > 0 && (
          <table className="sensors-table rules-table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Conditions</th>
                <th>Severity</th>
                <th>Category</th>
                <th>Status</th>
                <th>Alerts</th>
                {canChange && <th><span className="sr-only">Actions</span></th>}
              </tr>
            </thead>
            <tbody>
              {rules.map((r) => (
                <tr key={r.id} onClick={() => setViewing(r)}>
                  <td><button type="button" className="link-button rule-name">{r.name}</button></td>
                  <td className="rule-conds">{describeConditions(r)}</td>
                  <td><SeverityChip severity={r.severity} /></td>
                  <td>{r.attack_category}</td>
                  <td><RuleStatus active={r.is_active} /></td>
                  <td>{r.alerts_triggered.toLocaleString()}</td>
                  {canChange && (
                    <td className="nowrap" onClick={(e) => e.stopPropagation()}>
                      <button type="button" className="link-button" onClick={() => { setMessage(null); setForm({ rule: r }) }}>Edit</button>{' '}
                      <button type="button" className="link-button rule-delete" onClick={() => { setMessage(null); setDeleting(r) }}>Delete</button>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      {form && <RuleForm rule={form.rule} onSaved={saved} onCancel={() => setForm(null)} />}
      {viewing && (
        <RuleDetails
          rule={viewing}
          canChange={canChange}
          onClose={() => setViewing(null)}
          onEdit={() => { setForm({ rule: viewing }); setViewing(null) }}
          onDelete={() => { setDeleting(viewing); setViewing(null) }}
        />
      )}
      {deleting && <DeleteDialog rule={deleting} busy={busy} onConfirm={confirmDelete} onCancel={() => setDeleting(null)} />}
    </>
  )
}
