import { useEffect, useState } from 'react'
import { useOutletContext } from 'react-router-dom'
import { api } from '../api.js'
import PageHeader from '../components/PageHeader.jsx'

const URL = '/api/settings/model-improvement'

function formatDate(iso) {
  return new Date(iso).toLocaleDateString(undefined, { day: '2-digit', month: 'short', year: 'numeric' })
}

// Workspace Settings, Owner only. Model Improvement: Share Feedback for Model Improvement (UC-SU-51).
export default function WorkspaceSettings() {
  const { role } = useOutletContext()
  const [saved, setSaved] = useState(null) // { share, consented_at } from the server
  const [share, setShare] = useState(false)
  const [loadError, setLoadError] = useState(false)
  const [consenting, setConsenting] = useState(false)
  const [busy, setBusy] = useState(false)
  const [msg, setMsg] = useState(null)

  function load() {
    setLoadError(false)
    api(URL, { auth: true })
      .then((data) => {
        setSaved(data)
        setShare(data.share)
      })
      .catch(() => setLoadError(true))
  }

  useEffect(load, [])

  async function save(agreed) {
    setBusy(true)
    setMsg(null)
    try {
      const data = await api(URL, { method: 'PUT', body: { share, agreed }, auth: true })
      setSaved(data)
      setShare(data.share)
      setMsg({
        ok: true,
        text: data.share
          ? 'Your workspace’s labelled alerts will be included in future model retraining.'
          : 'Your workspace’s labelled alerts will no longer be used in future retraining.',
      })
    } catch (err) {
      setMsg({ ok: false, text: err.message })
    }
    setConsenting(false)
    setBusy(false)
  }

  function onSave(e) {
    e.preventDefault()
    // Turning sharing on needs consent first (step 6); turning it off saves straight away (4a).
    if (share && !saved.share) setConsenting(true)
    else save(false)
  }

  function cancel() {
    setShare(saved.share)
    setMsg(null)
  }

  return (
    <>
      <PageHeader title="Workspace Settings" subtitle="Settings for your whole workspace." role={role} />

      {loadError && (
        <div className="banner banner-error" role="alert">
          Settings could not be loaded. <button type="button" className="link-button" onClick={load}>Try again</button>
        </div>
      )}
      {!saved && !loadError && <p className="muted">Loading settings…</p>}

      {saved && (
        <form className="card panel profile-card settings-card" onSubmit={onSave}>
          <div className="panel-head">
            <h2>Model Improvement</h2>
            <span className={`status-pill ${saved.share ? 'status-online' : 'status-inactive'}`}>
              {saved.share ? 'On' : 'Off'}
            </span>
          </div>
          <p className="muted settings-lead">
            Share your team’s labelled alerts to help improve the detection model every workspace uses.
            {saved.share && saved.consented_at && ` Sharing since ${formatDate(saved.consented_at)}.`}
          </p>
          <ul className="settings-points">
            <li>Only closed alerts with a disposition (True Positive, Benign Positive or False Positive) are shared.</li>
            <li>IP addresses are never used. The model learns only from the traffic features of each flow.</li>
            <li>An ML Engineer chooses which shared labels go into each retraining run.</li>
            <li>Turning sharing off stops future use. Models already trained on earlier labels do not change.</li>
          </ul>
          <label className="check">
            <input type="checkbox" checked={share} onChange={(e) => setShare(e.target.checked)} />
            <span>Share labelled alerts for model improvement</span>
          </label>
          {msg && (
            <div className={`banner ${msg.ok ? 'banner-success' : 'banner-error'}`} role="status">{msg.text}</div>
          )}
          <div className="dialog-actions settings-actions">
            <button type="button" className="btn" onClick={cancel} disabled={busy || share === saved.share}>Cancel</button>
            <button type="submit" className="btn btn-primary" disabled={busy || share === saved.share}>
              {busy ? 'Saving…' : 'Save'}
            </button>
          </div>
        </form>
      )}

      {consenting && (
        <div className="overlay" onClick={() => setConsenting(false)}>
          <div className="card dialog dialog-wide" role="dialog" aria-modal="true" aria-labelledby="consent-title" onClick={(e) => e.stopPropagation()}>
            <h2 id="consent-title">Share labelled alerts?</h2>
            <p>
              You agree that your workspace’s closed alerts and their dispositions can be used to retrain the shared
              detection model. You can turn this off at any time.
            </p>
            <div className="dialog-actions">
              <button type="button" className="btn" onClick={() => setConsenting(false)}>Cancel</button>
              <button type="button" className="btn btn-primary" onClick={() => save(true)} disabled={busy}>I Agree</button>
            </div>
          </div>
        </div>
      )}
    </>
  )
}
