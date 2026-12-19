import { useState } from 'react'
import { api } from '../api.js'
import { Icon } from '../ui.jsx'

export default function Login({ setup, remote, computer, onDone }) {
  const [name, setName] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [show, setShow] = useState(false)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [ticket, setTicket] = useState('')
  const [code, setCode] = useState('')
  const [useBackup, setUseBackup] = useState(false)
  const [help, setHelp] = useState('')   // '', 'forgot' or 'account'

  const submit = async (e) => {
    e.preventDefault()
    setError(''); setBusy(true)
    try {
      if (ticket) {
        const r = await api.loginCode(ticket, code)
        return onDone(r.user)
      }
      const r = setup ? await api.setup(name, email, password) : await api.login(email, password)
      if (r.needs_code) { setTicket(r.ticket); setPassword(''); setBusy(false); return }
      onDone(r.user)
    } catch (err) {
      setError(err.message); setBusy(false)
      if (ticket && /start again/i.test(err.message)) { setTicket(''); setCode('') }
    }
  }

  if (help) {
    return (
      <main className="login-wrap">
        <div className="login-card">
          <div className="login-brand"><span className="brand-mark"><Icon.shield /></span><span>Warden</span></div>
          {help === 'forgot' ? <>
            <h1>Forgot your password?</h1>
            <p className="muted">Warden keeps everything on this computer and never sends email, so the reset happens here, not in your inbox.</p>
            {!remote && (
            <div className="help-box">
              <h3>If you are the owner</h3>
              <ol>
                <li>On the computer where Warden is installed, open the <strong>Start</strong> menu and type <strong>Reset a forgotten password</strong>.</li>
                <li>Not there? Open the folder where you put Warden and double-click <strong>Reset-Password.bat</strong>.</li>
                <li>It shows every account on this computer, so it is fine if you forgot your email too. Pick yours and type a new password.</li>
              </ol>
              <p className="muted small">If you turned on two-step sign-in, you still need your phone code afterwards. Lost your phone too? The same tool can turn two-step off.</p>
            </div>
            )}
            <div className="help-box">
              <h3>If someone else added you</h3>
              <p>Ask the owner of Warden. In <strong>Settings → People</strong> they can make you a one-time link to choose a new password.</p>
            </div>
          </> : <>
            <h1>Need an account?</h1>
            <p className="muted">Only the owner of this Warden can add people, so nobody can give themselves access.</p>
            <div className="help-box">
              <p>Ask the owner to open <strong>Settings → People → Add someone</strong>. They choose what you can do (view only, or more) and give you a starting password in person.</p>
              <p className="muted small">Setting up Warden for a new team? Install it on your own computer. The first account made there becomes its owner.</p>
            </div>
          </>}
          <button type="button" className="btn primary wide" onClick={() => setHelp('')}>Back to sign in</button>
        </div>
      </main>
    )
  }

  if (ticket) {
    return (
      <main className="login-wrap">
        <form className="login-card" onSubmit={submit}>
          <div className="login-brand"><span className="brand-mark"><Icon.shield /></span><span>Warden</span></div>
          <h1>Enter your code</h1>
          <p className="muted">{useBackup
            ? 'Type one of the backup codes you saved. Each one works only once.'
            : 'Open your authenticator app on your phone and type the 6-digit code for Warden.'}</p>
          <label className="field"><span>{useBackup ? 'Backup code' : '6-digit code'}</span>
            <input className="code-input" value={code} onChange={(e) => setCode(e.target.value)} autoFocus required
                   inputMode={useBackup ? 'text' : 'numeric'} autoComplete="one-time-code"
                   placeholder={useBackup ? 'ABCD-1234' : '123 456'} maxLength={useBackup ? 12 : 7} />
          </label>
          {error && <p className="status-line bad" role="alert"><Icon.warn /> <span>{error}</span></p>}
          <button className="btn primary wide" disabled={busy}>{busy ? 'Checking…' : 'Sign in'}</button>
          <div className="login-links">
            <button type="button" className="link-btn" onClick={() => { setUseBackup(!useBackup); setCode(''); setError('') }}>
              {useBackup ? 'Use the code from my phone' : 'I don\u2019t have my phone'}
            </button>
            <button type="button" className="link-btn" onClick={() => { setTicket(''); setCode(''); setError('') }}>Back</button>
          </div>
        </form>
      </main>
    )
  }

  return (
    <main className="login-wrap">
      <form className="login-card" onSubmit={submit}>
        <div className="login-brand"><span className="brand-mark"><Icon.shield /></span><span>Warden</span></div>
        {remote && <span className="team-badge big">Team access · Warden on {computer}</span>}
        <h1>{setup ? 'Create your account' : 'Welcome back'}</h1>
        <p className="muted">{setup
          ? 'You are the owner of this Warden. Everything it learns stays on this computer.'
          : remote
            ? <>You are signing in to the Warden on <strong>{computer}</strong> from another computer. Use the account the owner made for you there.</>
            : 'Sign in to see what Warden found.'}</p>

        {setup && (
          <label className="field"><span>Your name</span>
            <input value={name} onChange={(e) => setName(e.target.value)} autoComplete="name" required autoFocus />
          </label>
        )}
        <label className="field"><span>Email</span>
          <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="username" required autoFocus={!setup} />
        </label>
        <label className="field"><span>Password</span>
          <div className="pw-row">
            <input type={show ? 'text' : 'password'} value={password} onChange={(e) => setPassword(e.target.value)}
                   autoComplete={setup ? 'new-password' : 'current-password'} required minLength={setup ? 10 : undefined} />
            <button type="button" className="link-btn" onClick={() => setShow(!show)} aria-pressed={show}>{show ? 'Hide' : 'Show'}</button>
          </div>
          {setup && <small className="muted">At least 10 characters, not repetitive or common. Example: three random words and a number.</small>}
        </label>

        {error && <p className="status-line bad" role="alert"><Icon.warn /> <span>{error}</span></p>}
        <button className="btn primary wide" disabled={busy}>{busy ? 'One moment…' : setup ? 'Create account' : 'Sign in'}</button>
        {!setup && (
          <div className="login-links">
            <button type="button" className="link-btn" onClick={() => { setHelp('forgot'); setError('') }}>Forgot password?</button>
            <button type="button" className="link-btn" onClick={() => { setHelp('account'); setError('') }}>Need an account?</button>
          </div>
        )}
      </form>
    </main>
  )
}
