import { useCallback, useEffect, useState } from 'react'
import { Link, useNavigate, useOutletContext, useParams } from 'react-router-dom'
import { api } from '../api.js'
import { StatusBadge, connectedOn, timeAgo } from './sensorsShared.jsx'
import { ROLE_NAMES } from '../auth.js'

// O-03 Sensor Details, Rename, Delete (UC-SU-28, UC-SU-29).
export default function SensorDetailsPage() {
  const { role } = useOutletContext()
  const { id } = useParams()
  const navigate = useNavigate()
  const [sensor, setSensor] = useState(null)
  const [error, setError] = useState(null)
  const [name, setName] = useState('')
  const [nameMsg, setNameMsg] = useState(null)
  const [confirming, setConfirming] = useState(false)
  const [deleteError, setDeleteError] = useState(null)

  const load = useCallback(() => {
    api(`/api/sensors/${id}`, { auth: true })
      .then((s) => {
        setSensor(s)
        setError(null)
      })
      .catch(setError)
  }, [id])

  useEffect(() => {
    load()
  }, [load])

  useEffect(() => {
    if (sensor) setName(sensor.name)
  }, [sensor?.name]) // eslint-disable-line react-hooks/exhaustive-deps

  async function save(e) {
    e.preventDefault()
    try {
      setSensor(await api(`/api/sensors/${id}`, { method: 'PATCH', body: { name }, auth: true }))
      setNameMsg({ ok: true, text: 'Name saved.' })
    } catch (err) {
      setNameMsg({ ok: false, text: err.message })
    }
  }

  async function remove() {
    try {
      await api(`/api/sensors/${id}`, { method: 'DELETE', auth: true })
      navigate('/sensors', { replace: true })
    } catch (err) {
      setDeleteError(err.message)
    }
  }

  return (
    <>
      <header className="page-head">
        <div>
          <div className="crumbs"><Link to="/sensors">Sensors</Link> / {sensor ? sensor.name : '...'}</div>
          <h1>{sensor ? sensor.name : 'Sensor'}</h1>
          <p>Sensors / sensor details</p>
        </div>
        <div className="head-right">
          <span className="user-chip"><span className="avatar" aria-hidden="true" />{ROLE_NAMES[role] || role}</span>
        </div>
      </header>

      {error && <div className="banner banner-error">{error.message}</div>}

      {sensor && (
        <>
          <section className="card sensors-card">
            <h3>Details</h3>
            <dl className="sensors-details">
              <div><dt>Status</dt><dd><StatusBadge status={sensor.status} /></dd></div>
              <div><dt>Last heartbeat</dt><dd>{timeAgo(sensor.last_seen)}</dd></div>
              <div><dt>Network interface</dt><dd>{sensor.interface || 'not reported yet'}</dd></div>
              <div><dt>Connected</dt><dd>{connectedOn(sensor.created_at)}</dd></div>
              <div><dt>Agent version</dt><dd>{sensor.version || 'not reported yet'}</dd></div>
              <div><dt>Flows, last hour</dt><dd>{sensor.flows_last_hour.toLocaleString()}</dd></div>
            </dl>
          </section>

          <section className="card sensors-card">
            <h3>Manage</h3>
            <form onSubmit={save} className="sensors-row">
              <div className="field sensors-grow">
                <label htmlFor="sensor-name">Sensor name</label>
                <input id="sensor-name" value={name} onChange={(e) => setName(e.target.value)} maxLength={100} required />
              </div>
              <button type="submit" className="btn" disabled={name.trim() === sensor.name}>Save Name</button>
              <button type="button" className="btn btn-danger-outline" onClick={() => setConfirming(true)}>Delete Sensor</button>
            </form>
            {nameMsg && <div className={`banner ${nameMsg.ok ? 'banner-success' : 'banner-error'}`}>{nameMsg.text}</div>}
          </section>
        </>
      )}

      {confirming && sensor && (
        <div className="overlay" onClick={() => setConfirming(false)}>
          <div className="card dialog" role="dialog" aria-modal="true" aria-labelledby="delete-title" onClick={(e) => e.stopPropagation()}>
            <h2 id="delete-title">Delete sensor “{sensor.name}”?</h2>
            <p>Its key stops working at once. Alerts it already raised stay in the queue.</p>
            {deleteError && <div className="banner banner-error">{deleteError}</div>}
            <div className="dialog-actions">
              <button type="button" className="btn" onClick={() => setConfirming(false)}>Cancel</button>
              <button type="button" className="btn btn-danger" onClick={remove}>Delete Sensor</button>
            </div>
          </div>
        </div>
      )}
    </>
  )
}
