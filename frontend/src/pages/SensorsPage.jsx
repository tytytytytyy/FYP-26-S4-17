import { useCallback, useEffect, useState } from 'react'
import { Link, useNavigate, useOutletContext } from 'react-router-dom'
import { api } from '../api.js'
import PageHeader from '../components/PageHeader.jsx'
import { StatusBadge, TRIAL_SENSOR_LIMIT, connectedOn, timeAgo } from './sensorsShared.jsx'

const REFRESH_MS = 15000 // until sensor.status arrives over the WebSocket

// O-02 View Sensors (UC-SU-27). Clicking a row opens O-03.
export default function SensorsPage() {
  const { role, me } = useOutletContext()
  const navigate = useNavigate()
  const [sensors, setSensors] = useState(null)
  const [error, setError] = useState(null)
  const [limitDialog, setLimitDialog] = useState(false)

  const load = useCallback(() => {
    api('/api/sensors', { auth: true })
      .then((page) => {
        setSensors(page.items)
        setError(null)
      })
      .catch(setError)
  }, [])

  useEffect(() => {
    load()
    const timer = setInterval(load, REFRESH_MS)
    return () => clearInterval(timer)
  }, [load])

  const onTrial = me?.workspace?.plan === 'trial'
  const atLimit = onTrial && sensors !== null && sensors.length >= TRIAL_SENSOR_LIMIT
  const anyOffline = sensors?.some((s) => s.status === 'Offline')

  function connect() {
    if (atLimit) setLimitDialog(true) // E-10
    else navigate('/sensors/connect')
  }

  return (
    <>
      <PageHeader title="Sensors" subtitle="A sensor shows Offline after 3 minutes without a heartbeat." role={role} />

      <section className="card sensors-card">
        <div className={onTrial ? 'banner banner-info sensors-bar' : 'sensors-bar'}>
          <span>
            {onTrial && sensors !== null && (
              <>
                {sensors.length} of {TRIAL_SENSOR_LIMIT} sensor used on the free trial.{' '}
                <Link to="/plan">Subscribe</Link> to add more.
              </>
            )}
          </span>
          <button type="button" className={`btn ${atLimit ? '' : 'btn-primary'}`} onClick={connect}>
            Connect Sensor
          </button>
        </div>

        {error && <div className="banner banner-error">{error.message}</div>}
        {!error && sensors === null && <p className="muted">Loading sensors...</p>}

        {sensors && sensors.length === 0 && (
          <div className="placeholder">
            <h2>No sensors yet</h2>
            <p>Connect a sensor to start monitoring your network.</p>
          </div>
        )}

        {sensors && sensors.length > 0 && (
          <table className="sensors-table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Status</th>
                <th>Last heartbeat</th>
                <th>Flows, last hour</th>
                <th>Agent</th>
                <th>Connected</th>
              </tr>
            </thead>
            <tbody>
              {sensors.map((s) => (
                <tr key={s.id} onClick={() => navigate(`/sensors/${s.id}`)}>
                  <td><Link to={`/sensors/${s.id}`}>{s.name}</Link></td>
                  <td><StatusBadge status={s.status} /></td>
                  <td>{timeAgo(s.last_seen)}</td>
                  <td>{s.flows_last_hour.toLocaleString()}</td>
                  <td>{s.version || '-'}</td>
                  <td>{connectedOn(s.created_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {anyOffline && (
          <p className="hint">Offline sensor: it sends its buffered flows when it reconnects.</p>
        )}
      </section>

      {limitDialog && (
        <div className="overlay" onClick={() => setLimitDialog(false)}>
          <div className="card dialog" role="dialog" aria-modal="true" aria-labelledby="limit-title" onClick={(e) => e.stopPropagation()}>
            <h2 id="limit-title">Trials are limited to 1 sensor</h2>
            <p>Subscribe to a plan to connect more sensors. Your trial alerts and settings carry over.</p>
            <div className="dialog-actions">
              <button type="button" className="btn" onClick={() => setLimitDialog(false)}>Not Now</button>
              <Link className="btn btn-primary" to="/plan">Subscribe</Link>
            </div>
          </div>
        </div>
      )}
    </>
  )
}
