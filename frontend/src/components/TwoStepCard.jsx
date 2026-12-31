import { useCallback, useEffect, useRef, useState } from 'react'
import { api } from '../api.js'
import { BackupCodes, CodeField, codeIsComplete, ScanCode } from './MfaSteps.jsx'

const ACTIONS = {
  on: {
    title: 'Turn on two-step login?',
    text: 'Next you scan a QR code with an authenticator app on your phone.',
    button: 'Continue',
    path: '/api/me/mfa/setup',
  },
  phone: {
    title: 'Move to a new phone?',
    text: 'Your current phone keeps working until you confirm the new one. You also get new backup codes.',
    button: 'Continue',
    path: '/api/me/mfa/setup',
  },
  codes: {
    title: 'Get new backup codes?',
    text: 'You get 8 new codes. The old ones stop working.',
    button: 'Get New Codes',
    path: '/api/me/mfa/backup-codes',
  },
  off: {
    title: 'Turn off two-step login?',
    text: 'Anyone who knows your password will be able to log in as you.',
    button: 'Turn Off',
    path: '/api/me/mfa/disable',
    danger: true,
  },
}

/** Asks for the password, and a code too once MFA is on, before changing anything. */
function ConfirmDialog({ action, needsCode, onDone, onCancel }) {
  const [password, setPassword] = useState('')
  const [code, setCode] = useState('')
  const [backup, setBackup] = useState(false)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const first = useRef(null)
  const { title, text, button, path, danger } = ACTIONS[action]

  useEffect(() => {
    first.current?.focus()
  }, [])

  useEffect(() => {
    const onKey = (e) => e.key === 'Escape' && !busy && onCancel()
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onCancel, busy])

  async function submit(e) {
    e.preventDefault()
    if (!password) return setError('Enter your password.')
    if (needsCode && !codeIsComplete(code, backup)) {
      return setError(backup ? 'Enter all 10 characters of a backup code.' : 'Enter the 6 digits from your app.')
    }
    setBusy(true)
    setError('')
    try {
      const body = needsCode ? { password, code: code.trim() } : { password }
      onDone(action, await api(path, { method: 'POST', body, auth: true }))
    } catch (err) {
      setError(err.message)
      setCode('')
      setBusy(false)
    }
  }

  return (
    <div className="overlay" onClick={() => !busy && onCancel()}>
      <form
        className="card dialog dialog-wide confirm-form"
        role="dialog"
        aria-modal="true"
        aria-labelledby="mfa-title"
        onClick={(e) => e.stopPropagation()}
        onSubmit={submit}
        noValidate
      >
        <h2 id="mfa-title">{title}</h2>
        <p>{text}</p>
        {error && (
          <div className="banner banner-error" role="alert">
            {error}
          </div>
        )}
        <div className="field">
          <label htmlFor="mfa-password">Your password</label>
          <input
            id="mfa-password"
            ref={first}
            type="password"
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
        </div>
        {needsCode && (
          <>
            <CodeField id="mfa-confirm-code" value={code} onChange={setCode} backup={backup} />
            <button
              type="button"
              className="link-button mfa-switch"
              onClick={() => {
                setBackup(!backup)
                setCode('')
              }}
            >
              {backup ? 'Use my authenticator app' : 'Use a backup code'}
            </button>
          </>
        )}
        <div className="dialog-actions">
          <button type="button" className="btn" onClick={onCancel} disabled={busy}>
            Cancel
          </button>
          <button type="submit" className={`btn ${danger ? 'btn-danger' : 'btn-primary'}`} disabled={busy}>
            {busy ? 'Checking…' : button}
          </button>
        </div>
      </form>
    </div>
  )
}

// The Two-step login card on the Profile page: turn it on or off, new phone, new backup codes.
export default function TwoStepCard() {
  const [status, setStatus] = useState(null)
  const [loadError, setLoadError] = useState(false)
  const [dialog, setDialog] = useState(null) // a key of ACTIONS
  const [setup, setSetup] = useState(null) // the QR code, while turning it on or changing phone
  const [codes, setCodes] = useState(null) // backup codes, shown once
  const [code, setCode] = useState('')
  const [message, setMessage] = useState(null)
  const [busy, setBusy] = useState(false)

  const load = useCallback(() => {
    setLoadError(false)
    api('/api/me/mfa', { auth: true })
      .then(setStatus)
      .catch(() => setLoadError(true))
  }, [])

  useEffect(load, [load])

  const closeDialog = useCallback(() => setDialog(null), [])

  function open(action) {
    setMessage(null)
    setDialog(action)
  }

  function confirmed(action, data) {
    setDialog(null)
    if (action === 'codes') {
      setCodes(data.backup_codes)
    } else if (action === 'off') {
      setStatus(data)
      setMessage({ ok: true, text: 'Two-step login is off.' })
    } else {
      setCode('')
      setSetup(data)
    }
  }

  async function finishSetup(e) {
    e.preventDefault()
    if (!codeIsComplete(code)) {
      setMessage({ ok: false, text: 'Enter the 6 digits from your app.' })
      return
    }
    setBusy(true)
    setMessage(null)
    try {
      const data = await api('/api/me/mfa/enable', { method: 'POST', body: { code: code.trim() }, auth: true })
      setSetup(null)
      setCodes(data.backup_codes)
    } catch (err) {
      setMessage({ ok: false, text: err.message })
      setCode('')
    }
    setBusy(false)
  }

  function savedCodes() {
    setCodes(null)
    setMessage({ ok: true, text: 'Two-step login is on.' })
    load()
  }

  return (
    <section className="card panel profile-card" aria-labelledby="two-step-title">
      <div className="panel-head">
        <h2 id="two-step-title">Two-step login</h2>
        {status && <span className={`status-pill ${status.enabled ? 'acct-active' : 'acct-unverified'}`}>{status.enabled ? 'On' : 'Off'}</span>}
      </div>

      {loadError && (
        <div className="banner banner-error" role="alert">
          This could not be loaded.{' '}
          <button type="button" className="link-button" onClick={load}>
            Try again
          </button>
        </div>
      )}
      {message && (
        <div className={`banner ${message.ok ? 'banner-success' : 'banner-error'}`} role="status">
          {message.text}
        </div>
      )}

      {codes && <BackupCodes codes={codes} onDone={savedCodes} />}

      {setup && (
        <form className="mfa-setup" onSubmit={finishSetup} noValidate>
          <ScanCode setup={setup} />
          <CodeField id="mfa-setup-code" value={code} onChange={setCode} />
          <div className="mfa-row">
            <button type="submit" className="btn btn-primary" disabled={busy}>
              {busy ? 'Checking…' : 'Confirm'}
            </button>
            <button
              type="button"
              className="btn"
              onClick={() => {
                setSetup(null)
                setMessage(null)
              }}
              disabled={busy}
            >
              Cancel
            </button>
          </div>
        </form>
      )}

      {status && !setup && !codes && (
        <>
          <p className="mfa-text">
            {status.enabled
              ? `You log in with your password and a code from your phone. Backup codes left: ${status.backup_codes_left} of 8.`
              : 'Add a code from your phone when you log in, so a stolen password is not enough.'}
            {status.required && status.enabled && ' Your role must keep this on.'}
          </p>
          <div className="mfa-row">
            {!status.enabled && (
              <button type="button" className="btn btn-primary" onClick={() => open('on')}>
                Turn On
              </button>
            )}
            {status.enabled && (
              <>
                <button type="button" className="btn" onClick={() => open('phone')}>
                  Change Phone
                </button>
                <button type="button" className="btn" onClick={() => open('codes')}>
                  New Backup Codes
                </button>
                {!status.required && (
                  <button type="button" className="btn btn-danger-outline" onClick={() => open('off')}>
                    Turn Off
                  </button>
                )}
              </>
            )}
          </div>
        </>
      )}

      {dialog && (
        <ConfirmDialog action={dialog} needsCode={status.enabled} onDone={confirmed} onCancel={closeDialog} />
      )}
    </section>
  )
}
