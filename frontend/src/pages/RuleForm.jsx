import { useEffect, useRef, useState } from 'react'
import { api } from '../api.js'
import {
  CATEGORIES, FIELDS, OPERATORS, SEVERITIES, blankCondition, conditionError, operatorsFor,
} from './rulesShared.jsx'

const MAX_CONDITIONS = 10

function fromRule(rule) {
  if (!rule) {
    return { name: '', description: '', conditions: [blankCondition()], match: 'all', severity: 'Medium', attack_category: '', is_active: true }
  }
  return {
    name: rule.name,
    description: rule.description || '',
    conditions: rule.conditions.map((c) => ({ ...c, value_to: c.value_to || '' })),
    match: rule.match,
    severity: rule.severity,
    attack_category: rule.attack_category,
    is_active: rule.is_active,
  }
}

// Create Rule (UC-SU-40) and Edit Rule (UC-SU-42) form, shown in a dialog. `rule` is null when creating.
export default function RuleForm({ rule, onSaved, onCancel }) {
  const [form, setForm] = useState(() => fromRule(rule))
  const [showErrors, setShowErrors] = useState(false)
  const [serverError, setServerError] = useState(null)
  const [busy, setBusy] = useState(false)
  const nameRef = useRef(null)

  useEffect(() => {
    nameRef.current?.focus()
    const onKey = (e) => e.key === 'Escape' && onCancel()
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onCancel])

  const set = (key, value) => setForm((f) => ({ ...f, [key]: value }))

  function setCondition(index, changes) {
    setForm((f) => ({
      ...f,
      conditions: f.conditions.map((c, i) => {
        if (i !== index) return c
        const next = { ...c, ...changes }
        // A new field may not allow the old operator (for example "in range" on an IP).
        if (!operatorsFor(next.field).includes(next.operator)) next.operator = 'equals'
        return next
      }),
    }))
  }

  const errors = {
    name: form.name.trim() ? null : 'Enter a rule name',
    attack_category: form.attack_category.trim() ? null : 'Enter an attack category',
    conditions: form.conditions.map(conditionError),
  }
  const hasErrors = errors.name || errors.attack_category || errors.conditions.some(Boolean)

  async function save(e) {
    e.preventDefault()
    setServerError(null)
    if (hasErrors) {
      setShowErrors(true)
      return
    }
    const body = {
      ...form,
      description: form.description.trim() || null,
      conditions: form.conditions.map((c) => ({
        field: c.field,
        operator: c.operator,
        value: c.value.trim(),
        value_to: c.operator === 'in_range' ? c.value_to.trim() : null,
      })),
    }
    setBusy(true)
    try {
      const saved = rule
        ? await api(`/api/rules/${rule.id}`, { method: 'PUT', body, auth: true })
        : await api('/api/rules', { method: 'POST', body, auth: true })
      onSaved(saved, rule ? 'updated' : 'created')
    } catch (err) {
      setServerError(err.message) // e.g. "A rule with this name already exists" (8b)
      setBusy(false)
    }
  }

  return (
    <div className="overlay" onClick={onCancel}>
      <form
        className="card dialog dialog-wide rule-form"
        role="dialog"
        aria-modal="true"
        aria-labelledby="rule-form-title"
        onClick={(e) => e.stopPropagation()}
        onSubmit={save}
        noValidate
      >
        <h2 id="rule-form-title">{rule ? 'Edit Rule' : 'Create Rule'}</h2>
        {serverError && <div className="banner banner-error">{serverError}</div>}

        <div className="field">
          <label htmlFor="rule-name">Rule name</label>
          <input
            id="rule-name"
            ref={nameRef}
            maxLength={100}
            value={form.name}
            onChange={(e) => set('name', e.target.value)}
            aria-invalid={showErrors && !!errors.name}
          />
          {showErrors && errors.name && <span className="field-error">{errors.name}</span>}
        </div>

        <div className="field">
          <label htmlFor="rule-description">Description (optional)</label>
          <input
            id="rule-description"
            maxLength={500}
            value={form.description}
            onChange={(e) => set('description', e.target.value)}
          />
        </div>

        <fieldset className="rule-conditions">
          <legend>Conditions</legend>
          {form.conditions.map((c, i) => {
            const error = showErrors && errors.conditions[i]
            const field = FIELDS[c.field]
            return (
              <div key={i} className="rule-condition">
                {i > 0 && <span className="rule-join">{form.match === 'all' ? 'AND' : 'OR'}</span>}
                <div className="rule-condition-row">
                  <select aria-label={`Condition ${i + 1} field`} value={c.field} onChange={(e) => setCondition(i, { field: e.target.value })}>
                    {Object.entries(FIELDS).map(([key, f]) => <option key={key} value={key}>{f.label}</option>)}
                  </select>
                  <select aria-label={`Condition ${i + 1} operator`} value={c.operator} onChange={(e) => setCondition(i, { operator: e.target.value })}>
                    {operatorsFor(c.field).map((op) => <option key={op} value={op}>{OPERATORS[op]}</option>)}
                  </select>
                  <input
                    aria-label={`Condition ${i + 1} value`}
                    value={c.value}
                    placeholder={field.kind === 'ip' ? (c.operator === 'in_subnet' ? '10.0.0.0/24' : '10.0.0.5') : field.hint || ''}
                    onChange={(e) => setCondition(i, { value: e.target.value })}
                    aria-invalid={!!error}
                  />
                  {c.operator === 'in_range' && (
                    <>
                      <span className="muted">to</span>
                      <input
                        aria-label={`Condition ${i + 1} upper value`}
                        value={c.value_to}
                        onChange={(e) => setCondition(i, { value_to: e.target.value })}
                        aria-invalid={!!error}
                      />
                    </>
                  )}
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => set('conditions', form.conditions.filter((_, j) => j !== i))}
                    disabled={form.conditions.length === 1}
                    aria-label={`Remove condition ${i + 1}`}
                  >
                    Remove
                  </button>
                </div>
                {error && <span className="field-error">{error}</span>}
              </div>
            )
          })}
          <div className="rule-condition-tools">
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => set('conditions', [...form.conditions, blankCondition()])}
              disabled={form.conditions.length >= MAX_CONDITIONS}
            >
              Add Condition
            </button>
            {form.conditions.length > 1 && (
              <label className="rule-match">
                Join with
                <select value={form.match} onChange={(e) => set('match', e.target.value)}>
                  <option value="all">AND (all must match)</option>
                  <option value="any">OR (any can match)</option>
                </select>
              </label>
            )}
          </div>
        </fieldset>

        <div className="row-2">
          <div className="field">
            <label htmlFor="rule-severity">Severity</label>
            <select id="rule-severity" value={form.severity} onChange={(e) => set('severity', e.target.value)}>
              {SEVERITIES.map((s) => <option key={s}>{s}</option>)}
            </select>
          </div>
          <div className="field">
            <label htmlFor="rule-category">Attack category</label>
            <input
              id="rule-category"
              list="rule-categories"
              maxLength={100}
              value={form.attack_category}
              onChange={(e) => set('attack_category', e.target.value)}
              aria-invalid={showErrors && !!errors.attack_category}
            />
            <datalist id="rule-categories">
              {CATEGORIES.map((c) => <option key={c} value={c} />)}
            </datalist>
            {showErrors && errors.attack_category && <span className="field-error">{errors.attack_category}</span>}
          </div>
        </div>

        {rule && (
          <label className="check">
            <input type="checkbox" checked={form.is_active} onChange={(e) => set('is_active', e.target.checked)} />
            Active (an inactive rule raises no alerts)
          </label>
        )}

        <div className="dialog-actions">
          <button type="button" className="btn" onClick={onCancel} disabled={busy}>Cancel</button>
          <button type="submit" className="btn btn-primary" disabled={busy}>{busy ? 'Saving…' : 'Save'}</button>
        </div>
      </form>
    </div>
  )
}
