import { useEffect, useRef, useState } from 'react'
import { api } from '../api.js'
import { BackupCodes, CodeField, codeIsComplete, ScanCode } from '../components/MfaSteps.jsx'

// The second step of logging in. Login.jsx shows one of these after a correct password.
// onDone(login) gets the login token. onRestart(err) goes back to the password.

// 400 is a wrong code, so stay here. 0 is no connection. Anything else (this login has expired,
// or the account is now locked) means starting again.
function staysHere(err) {
  return err.status === 400 || err.status === 0
}

/** For someone with MFA on: the 6-digit code, or a backup code. */
export function EnterCode({ mfaToken, onDone, onRestart }) {
  const [code, setCode] = useState('')
  const [backup, setBackup] = useState(false)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const input = useRef(null)

  async function submit(e) {
    e.preventDefault()
    if (!codeIsComplete(code, backup)) {
      setError(backup ? 'Enter all 10 characters of a backup code.' : 'Enter the 6 digits from your app.')
      return
    }
    setBusy(true)
    setError('')
    try {
      onDone(await api('/api/auth/mfa/verify', { method: 'POST', body: { mfa_token: mfaToken, code: code.trim() } }))
    } catch (err) {
      if (!staysHere(err)) return onRestart(err)
      setError(err.message)
      setCode('')
      setBusy(false)
      input.current?.focus()
    }
  }

  function switchKind() {
    setBackup(!backup)
    setCode('')
    setError('')
    input.current?.focus()
  }

  return (
    <form className="auth-form" onSubmit={submit} noValidate>
      <div>
        <h2>Enter your code</h2>
        <p className="sub">
          {backup
            ? 'Use one of the backup codes you saved when you set up two-step login.'
            : 'Open your authenticator app and type the code it shows for Vigil.'}
        </p>
      </div>
      {error && (
        <div className="banner banner-error" role="alert">
          {error}
        </div>
      )}
      <CodeField id="mfa-code" value={code} onChange={setCode} backup={backup} inputRef={input} autoFocus />
      <button className="btn btn-primary btn-wide" type="submit" disabled={busy}>
        {busy ? 'Checking…' : 'Continue'}
      </button>
      <div className="mfa-links">
        <button type="button" className="link-button" onClick={switchKind}>
          {backup ? 'Use my authenticator app' : 'Use a backup code'}
        </button>
        <button type="button" className="link-button" onClick={() => onRestart(null)}>
          Back to log in
        </button>
      </div>
    </form>
  )
}

/** For someone whose role needs MFA and who has not set it up: QR code, first code, backup codes. */
export function SetUpAtLogin({ mfaToken, onDone, onRestart }) {
  const [setup, setSetup] = useState(null)
  const [code, setCode] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  // Holds the login until the backup codes are saved. Saving the session straight away would
  // send the user to their home page before they have seen the codes.
  const [login, setLogin] = useState(null)
  // React runs effects twice in development, so only ask for one QR code.
  const asked = useRef(false)

  useEffect(() => {
    if (asked.current) return
    asked.current = true
    api('/api/auth/mfa/setup', { method: 'POST', body: { mfa_token: mfaToken } })
      .then(setSetup)
      .catch(onRestart)
  }, [mfaToken, onRestart])

  async function submit(e) {
    e.preventDefault()
    if (!codeIsComplete(code)) {
      setError('Enter the 6 digits from your app.')
      return
    }
    setBusy(true)
    setError('')
    try {
      setLogin(await api('/api/auth/mfa/enable', { method: 'POST', body: { mfa_token: mfaToken, code: code.trim() } }))
    } catch (err) {
      if (!staysHere(err)) return onRestart(err)
      setError(err.message)
      setCode('')
      setBusy(false)
    }
  }

  if (login) {
    return (
      <div className="auth-form">
        <h2>Save your backup codes</h2>
        <BackupCodes codes={login.backup_codes} onDone={() => onDone(login)} />
      </div>
    )
  }

  return (
    <form className="auth-form" onSubmit={submit} noValidate>
      <div>
        <h2>Set up two-step login</h2>
        <p className="sub">Your role needs a code from your phone as well as a password.</p>
      </div>
      {!setup && <p className="muted">Loading…</p>}
      {setup && (
        <>
          <ScanCode setup={setup} />
          {error && (
            <div className="banner banner-error" role="alert">
              {error}
            </div>
          )}
          <CodeField id="mfa-code" value={code} onChange={setCode} />
          <button className="btn btn-primary btn-wide" type="submit" disabled={busy}>
            {busy ? 'Checking…' : 'Turn On and Log In'}
          </button>
        </>
      )}
      <div className="mfa-links">
        <button type="button" className="link-button" onClick={() => onRestart(null)}>
          Back to log in
        </button>
      </div>
    </form>
  )
}
