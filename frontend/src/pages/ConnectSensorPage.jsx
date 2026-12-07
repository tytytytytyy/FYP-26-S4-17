import { useEffect, useState } from 'react'
import { Link, useOutletContext } from 'react-router-dom'
import { api, API_URL } from '../api.js'
import PageHeader from '../components/PageHeader.jsx'

const POLL_MS = 5000

// O-01 Connect Network Sensor (UC-SU-07): name it, copy the key once, then wait for the first heartbeat.
export default function ConnectSensorPage() {
  const { role } = useOutletContext()
  const [name, setName] = useState('')
  const [error, setError] = useState(null)
  const [created, setCreated] = useState(null)
  const [busy, setBusy] = useState(false)
  const [copied, setCopied] = useState(false)
  const [online, setOnline] = useState(false)

  async function connect(e) {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      setCreated(await api('/api/sensors', { method: 'POST', body: { name }, auth: true }))
    } catch (err) {
      setError(err)
    } finally {
      setBusy(false)
    }
  }

  // Step 4: check every few seconds until the sensor's first heartbeat arrives.
  useEffect(() => {
    if (!created || online) return undefined
    const timer = setInterval(() => {
      api(`/api/sensors/${created.id}`, { auth: true })
        .then((s) => s.status === 'Online' && setOnline(true))
        .catch(() => {})
    }, POLL_MS)
    return () => clearInterval(timer)
  }, [created, online])

  const envLines = created
    ? `BACKEND_URL=${API_URL}\nSENSOR_KEY=${created.sensor_key}\nSENSOR_INTERFACE=enp0s3`
    : ''
  const trialLimit = error?.status === 403 && /Trials/.test(error.message)

  return (
    <>
      <PageHeader
        title="Connect a sensor"
        subtitle="A sensor turns your traffic into flow records and streams them to Vigil. Only flow records leave your network."
        role={role}
      />
      <section className="card sensors-card">
        <ol className="sensor-steps">
          <li>
            <span className="step-num">1</span>
            <form onSubmit={connect} className="sensors-row">
              <div className="field">
                <label htmlFor="new-sensor-name">Sensor name</label>
                <input
                  id="new-sensor-name"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="e.g. Office Switch"
                  maxLength={100}
                  required
                  disabled={!!created}
                />
              </div>
              {!created && (
                <>
                  <button type="submit" className="btn btn-primary" disabled={busy}>Get Sensor Key</button>
                  <Link to="/sensors" className="btn">Cancel</Link>
                </>
              )}
            </form>
          </li>
          {trialLimit && (
            <div className="banner banner-error">
              Trials are limited to 1 sensor. Subscribe to a plan to add more, or delete your current sensor first.
            </div>
          )}
          {error && !trialLimit && <div className="banner banner-error">{error.message}</div>}

          <li className={created ? '' : 'step-off'}>
            <span className="step-num">2</span>
            <div>
              <div className="step-title">
                On the Linux machine that sees your traffic, put these lines in <code>sensor/.env</code>
              </div>
              {created && (
                <>
                  <div className="sensors-row">
                    <pre className="code-dark">{envLines}</pre>
                    <button
                      type="button"
                      className="btn"
                      onClick={() => {
                        navigator.clipboard.writeText(envLines)
                        setCopied(true)
                      }}
                    >
                      {copied ? 'Copied' : 'Copy'}
                    </button>
                  </div>
                  <p className="hint">
                    The sensor key is shown once only. Copy it now. Change the interface to the network card
                    from <code>ip -br addr</code>.
                  </p>
                </>
              )}
            </div>
          </li>

          <li className={created ? '' : 'step-off'}>
            <span className="step-num">3</span>
            <div>
              <div className="step-title">Start the sensor</div>
              {created && <pre className="code-dark">sudo .venv/bin/python sensor.py</pre>}
            </div>
          </li>

          <li className={created ? '' : 'step-off'}>
            <span className="step-num">4</span>
            <div className="sensors-row">
              {created && !online && (
                <span className="waiting"><span className="spinner" aria-hidden="true" /> Waiting for the first heartbeat...</span>
              )}
              {online && (
                <>
                  <span className="status-pill status-online">Online</span>
                  <Link className="btn btn-primary" to={`/sensors/${created.id}`}>View Sensor</Link>
                </>
              )}
              {!created && <span className="muted">Waiting for the first heartbeat</span>}
            </div>
          </li>
        </ol>
      </section>
    </>
  )
}
