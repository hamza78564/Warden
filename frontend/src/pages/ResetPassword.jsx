import { useEffect, useState } from 'react'
import { api } from '../api.js'
import { Icon } from '../ui.jsx'

// Opened from a one-time link the owner made: /reset-password#<token>
// The token sits after "#", so the browser never sends it in the address or to other websites.
export default function ResetPassword({ onDone }) {
  const [token] = useState(() => decodeURIComponent(window.location.hash.replace(/^#/, '')))
  const [who, setWho] = useState(null)
  const [error, setError] = useState('')
  const [pw, setPw] = useState('')
  const [pw2, setPw2] = useState('')
  const [show, setShow] = useState(false)
  const [busy, setBusy] = useState(false)
  const [done, setDone] = useState(null)

  useEffect(() => {
    window.history.replaceState({}, '', '/reset-password')   // keep the token out of the browser history
    if (!token) { setError('This link is not complete. Ask the owner of Warden for a new one.'); return }
    api.checkResetLink(token).then(setWho).catch((e) => setError(e.message))
  }, [])

  const submit = async (e) => {
    e.preventDefault(); setError('')
    if (pw !== pw2) { setError('The two passwords are different.'); return }
    setBusy(true)
    try { setDone(await api.useResetLink(token, pw)) } catch (err) { setError(err.message) }
    setBusy(false)
  }
  const back = () => { window.history.replaceState({}, '', '/'); onDone() }

  return (
    <main className="login-wrap">
      <form className="login-card" onSubmit={submit}>
        <div className="login-brand"><span className="brand-mark"><Icon.shield /></span><span>Warden</span></div>
        {done ? <>
          <h1>Password changed</h1>
          <p className="muted">Sign in with your new password.{done.two_step ? ' You will still need the code from your phone.' : ''} This link no longer works.</p>
          <button type="button" className="btn primary wide" onClick={back}>Go to sign in</button>
        </> : !who ? <>
          <h1>Choose a new password</h1>
          {error ? <p className="status-line bad" role="alert"><Icon.warn /> <span>{error}</span></p> : <p className="muted">Checking the link…</p>}
          {error && <button type="button" className="btn outline wide top-gap" onClick={back}>Go to sign in</button>}
        </> : <>
          <h1>Choose a new password</h1>
          <p className="muted">For <strong>{who.name}</strong> ({who.email}). This link works once.</p>
          <label className="field"><span>New password</span>
            <div className="pw-row">
              <input type={show ? 'text' : 'password'} value={pw} onChange={(e) => setPw(e.target.value)} autoComplete="new-password" required minLength={10} autoFocus />
              <button type="button" className="link-btn" onClick={() => setShow(!show)} aria-pressed={show}>{show ? 'Hide' : 'Show'}</button>
            </div>
            <small className="muted">At least 10 characters, not repetitive or common. Example: three random words and a number.</small>
          </label>
          <label className="field"><span>Type it again</span>
            <input type={show ? 'text' : 'password'} value={pw2} onChange={(e) => setPw2(e.target.value)} autoComplete="new-password" required />
          </label>
          {error && <p className="status-line bad" role="alert"><Icon.warn /> <span>{error}</span></p>}
          <button className="btn primary wide" disabled={busy}>{busy ? 'Saving…' : 'Save new password'}</button>
        </>}
      </form>
    </main>
  )
}
