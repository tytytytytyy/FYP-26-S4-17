import { useState } from 'react'
import { QRCodeSVG } from 'qrcode.react'

// Pieces of two-step login (MFA) shared by the login page and the Profile page.

/** One box for a 6-digit code, or for a backup code when backup is true. */
export function CodeField({ id, value, onChange, backup = false, inputRef, autoFocus = false }) {
  return (
    <div className="field">
      <label htmlFor={id}>{backup ? 'Backup code' : '6-digit code'}</label>
      <input
        id={id}
        ref={inputRef}
        className="mfa-code"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        inputMode={backup ? 'text' : 'numeric'}
        autoComplete="one-time-code"
        maxLength={backup ? 11 : 7}
        placeholder={backup ? 'XXXXX-XXXXX' : '123456'}
        autoFocus={autoFocus}
      />
    </div>
  )
}

/** True once enough has been typed to be worth sending. */
export function codeIsComplete(code, backup = false) {
  const typed = code.replace(/[\s-]/g, '')
  return backup ? typed.length === 10 : /^\d{6}$/.test(typed)
}

/** The QR code, with the key to type in for people who can't scan it. */
export function ScanCode({ setup }) {
  return (
    <>
      <p className="mfa-text">
        Open an authenticator app on your phone, such as Google Authenticator or Microsoft
        Authenticator, and scan this code.
      </p>
      <div className="mfa-qr">
        <QRCodeSVG value={setup.otpauth_url} size={168} marginSize={2} title="QR code for your authenticator app" />
      </div>
      <details className="mfa-key">
        <summary>Can&apos;t scan it?</summary>
        Choose &quot;Enter a setup key&quot; in the app and type:
        <code>{setup.secret.match(/.{1,4}/g).join(' ')}</code>
      </details>
    </>
  )
}

/** The backup codes. The server only shows them once, so this asks the user to save them. */
export function BackupCodes({ codes, onDone }) {
  const [copied, setCopied] = useState('')

  async function copy() {
    try {
      await navigator.clipboard.writeText(codes.join('\n'))
      setCopied('Copied.')
    } catch {
      setCopied('Could not copy. Use Download, or write them down.')
    }
  }

  function download() {
    const text = `Vigil backup codes\nEach code works once.\n\n${codes.join('\n')}\n`
    const link = document.createElement('a')
    link.href = URL.createObjectURL(new Blob([text], { type: 'text/plain' }))
    link.download = 'vigil-backup-codes.txt'
    document.body.appendChild(link)
    link.click()
    link.remove()
    setTimeout(() => URL.revokeObjectURL(link.href), 1000)
  }

  return (
    <>
      <p className="mfa-text">
        If you lose your phone, use one of these instead of the 6-digit code. Each works once. They
        are only shown now, so keep them somewhere safe.
      </p>
      <ul className="mfa-codes">
        {codes.map((code) => (
          <li key={code}>{code}</li>
        ))}
      </ul>
      <div className="mfa-row">
        <button type="button" className="btn" onClick={copy}>
          Copy
        </button>
        <button type="button" className="btn" onClick={download}>
          Download
        </button>
        <span className="hint" role="status">
          {copied}
        </span>
      </div>
      <button type="button" className="btn btn-primary btn-wide" onClick={onDone}>
        I&apos;ve Saved My Codes
      </button>
    </>
  )
}
