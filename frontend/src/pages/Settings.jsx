import { useEffect, useState } from 'react'
import { useLiveTick } from '../live.js'
import { api } from '../api.js'
import { Icon, ConfirmDialog, timeAgo } from '../ui.jsx'

function Status({ s }) {
  if (!s) return null
  return <p className={`status-line ${s.ok ? 'ok' : 'bad'}`} role="status">{s.ok ? <Icon.check size={16} /> : <Icon.warn />} <span>{s.text}</span></p>
}

// One line of a settings list: label + current value on the left, an action on the right; opens a form below.
function Row({ id, label, value, action, open, onToggle, children, flash }) {
  return (
    <div className={`set-row${flash ? ' flash' : ''}`} id={id}>
      <div className="set-row-head">
        <span className="set-row-text"><strong>{label}</strong>{value && <span className="muted small">{value}</span>}</span>
        {action && <button className="btn outline small-btn" onClick={onToggle} aria-expanded={open}>{open ? 'Cancel' : action}</button>}
      </div>
      {open && <div className="set-row-body">{children}</div>}
    </div>
  )
}

function EmailForm({ onDone }) {
  const [email, setEmail] = useState('')
  const [email2, setEmail2] = useState('')
  const [pw, setPw] = useState('')
  const [code, setCode] = useState('')
  const [twoStep, setTwoStep] = useState(false)
  const [msg, setMsg] = useState(null)
  const [busy, setBusy] = useState(false)
  useEffect(() => { api.twoStep().then((s) => setTwoStep(!!s.on)).catch(() => {}) }, [])
  const save = async (e) => {
    e.preventDefault(); setMsg(null)
    if (email.trim().toLowerCase() !== email2.trim().toLowerCase()) { setMsg({ ok: false, text: 'The two emails are different. Check for a typo.' }); return }
    setBusy(true)
    try {
      const r = await api.changeEmail(email.trim(), pw, code)
      window.dispatchEvent(new CustomEvent('warden-user-changed', { detail: r.user }))
      onDone(`Done. From now on you sign in with ${r.user.email}. Your other devices were signed out.`)
    } catch (err) { setMsg({ ok: false, text: err.message }); setBusy(false) }
  }
  return (
    <form onSubmit={save}>
      <div className="grid2">
        <label className="field"><span>New email</span><input type="email" autoComplete="off" value={email} onChange={(e) => setEmail(e.target.value)} required autoFocus /></label>
        <label className="field"><span>Type it again</span><input type="email" autoComplete="off" value={email2} onChange={(e) => setEmail2(e.target.value)} onPaste={(e) => e.preventDefault()} required /></label>
        <label className="field"><span>Current password</span><input type="password" autoComplete="current-password" value={pw} onChange={(e) => setPw(e.target.value)} required /></label>
        {twoStep && <label className="field"><span>6-digit code from your phone</span><input className="code-input" inputMode="numeric" autoComplete="one-time-code" maxLength={12} value={code} onChange={(e) => setCode(e.target.value)} required placeholder="123 456" /></label>}
      </div>
      <p className="muted small">Warden never sends email, so nothing is sent to check it. The email is only your sign-in name. If you forget it, the Reset a forgotten password tool lists every account.</p>
      <button className="btn primary" disabled={busy}>{busy ? 'Saving…' : 'Save email'}</button>
      <Status s={msg} />
    </form>
  )
}

function PasswordForm({ onDone }) {
  const [oldPw, setOld] = useState('')
  const [newPw, setNew] = useState('')
  const [msg, setMsg] = useState(null)
  const [busy, setBusy] = useState(false)
  const save = async (e) => {
    e.preventDefault(); setBusy(true); setMsg(null)
    try { await api.changePassword(oldPw, newPw); onDone('Password changed. Your other devices were signed out.') }
    catch (err) { setMsg({ ok: false, text: err.message }); setBusy(false) }
  }
  return (
    <form onSubmit={save}>
      <div className="grid2">
        <label className="field"><span>Current password</span><input type="password" autoComplete="current-password" value={oldPw} onChange={(e) => setOld(e.target.value)} required autoFocus /></label>
        <label className="field"><span>New password</span><input type="password" autoComplete="new-password" minLength={10} value={newPw} onChange={(e) => setNew(e.target.value)} required /></label>
      </div>
      <p className="muted small">At least 10 characters, not repetitive or common. Example: three random words and a number.</p>
      <button className="btn primary" disabled={busy}>{busy ? 'Saving…' : 'Save password'}</button>
      <Status s={msg} />
    </form>
  )
}

function AccountCard({ me, focus }) {
  const [open, setOpen] = useState('')
  const [msg, setMsg] = useState(null)
  useEffect(() => { if (focus && ['email', 'password'].includes(focus.item)) { setOpen(focus.item); setMsg(null) } }, [focus])
  const toggle = (k) => { setOpen(open === k ? '' : k); setMsg(null) }
  const done = (text) => { setOpen(''); setMsg({ ok: true, text }) }
  return (
    <section className="card pad">
      <h2>Your account</h2>
      <div className="set-list">
        <Row id="set-name" label="Name" value={`${me.name} · ${me.role}`} />
        <Row id="set-email" label="Email" value={me.email} action="Change email" open={open === 'email'} onToggle={() => toggle('email')} flash={focus?.item === 'email'}>
          <EmailForm onDone={done} />
        </Row>
        <Row id="set-password" label="Password" value="Used to sign in to Warden" action="Change password" open={open === 'password'} onToggle={() => toggle('password')} flash={focus?.item === 'password'}>
          <PasswordForm onDone={done} />
        </Row>
      </div>
      <Status s={msg} />
    </section>
  )
}

export function TwoStepCard({ onDone, canTurnOff = true, title = 'Two-step sign-in' }) {
  const [st, setSt] = useState(null)
  const [setup, setSetup] = useState(null)     // { secret, qr_svg } while scanning
  const [code, setCode] = useState('')
  const [backup, setBackup] = useState(null)   // codes shown once after turning on
  const [offPw, setOffPw] = useState('')
  const [askOff, setAskOff] = useState(false)
  const [msg, setMsg] = useState(null)
  const [busy, setBusy] = useState(false)
  const load = () => api.twoStep().then(setSt).catch((e) => setMsg({ ok: false, text: e.message }))
  useEffect(() => { load() }, [])
  const run = async (fn) => { setBusy(true); setMsg(null); try { await fn() } catch (err) { setMsg({ ok: false, text: err.message }) } setBusy(false) }
  const begin = () => run(async () => { setSetup(await api.twoStepBegin()); setCode('') })
  const confirm = (e) => { e.preventDefault(); run(async () => { const r = await api.twoStepConfirm(code); setBackup(r.backup_codes); setSetup(null); load() }) }
  const off = (e) => { e.preventDefault(); run(async () => { await api.twoStepOff(offPw); setOffPw(''); setAskOff(false); setBackup(null); setMsg({ ok: true, text: 'Two-step sign-in is off.' }); load() }) }
  const copy = () => { try { navigator.clipboard.writeText(backup.join('\n')); setMsg({ ok: true, text: 'Copied. Paste them somewhere safe, away from this computer.' }) } catch { /* ignore */ } }
  if (!st) return null
  return (
    <section className="card pad" id="set-twostep">
      <div className="row between wrap">
        <h2 className="no-margin">{title}</h2>
        <span className={`pill ${st.on ? 'ok' : 'muted-pill'}`}>{st.on ? 'On' : 'Off'}</span>
      </div>
      <p className="muted">After your password, Warden also asks for a 6-digit code from your phone. Someone who learns your password still cannot get in.</p>

      {backup && (
        <div className="backup-box">
          <strong>Save these backup codes now.</strong>
          <p className="muted small">If you lose your phone, each code lets you sign in once. They will not be shown again.</p>
          <ul className="backup-codes">{backup.map((c) => <li key={c}><code>{c}</code></li>)}</ul>
          <div className="row wrap"><button className="btn outline" onClick={copy}>Copy codes</button>
            <button className="btn primary" onClick={() => { setBackup(null); onDone?.() }}>I saved them</button></div>
        </div>
      )}

      {!st.on && !setup && <button className="btn primary" onClick={begin} disabled={busy}>Turn on</button>}

      {setup && (
        <form onSubmit={confirm} className="twostep-setup">
          <ol className="steps-list">
            <li>On your phone, install <strong>Google Authenticator</strong> or <strong>Microsoft Authenticator</strong> (free).</li>
            <li>In the app, tap <strong>+</strong> and scan this picture.</li>
          </ol>
          <div className="qr-box" dangerouslySetInnerHTML={{ __html: setup.qr_svg }} />
          <p className="muted small">Can&rsquo;t scan? Choose &ldquo;Enter a setup key&rdquo; in the app and type: <code className="secret">{setup.secret}</code></p>
          <ol className="steps-list" start={3}><li>Type the 6-digit code the app shows:</li></ol>
          <div className="row wrap">
            <input className="code-input" value={code} onChange={(e) => setCode(e.target.value)} inputMode="numeric"
                   autoComplete="one-time-code" placeholder="123 456" maxLength={7} required autoFocus />
            <button className="btn primary" disabled={busy}>Confirm</button>
            <button type="button" className="link-btn" onClick={() => setSetup(null)}>Cancel</button>
          </div>
        </form>
      )}

      {st.on && !askOff && (
        <div className="row wrap between">
          <span className="muted small">{st.backup_codes_left} backup code{st.backup_codes_left === 1 ? '' : 's'} left.</span>
          {canTurnOff ? <button className="btn outline" onClick={() => setAskOff(true)}>Turn off</button>
            : <span className="muted small">Required when you use Warden from another computer.</span>}
        </div>
      )}
      {st.on && askOff && (
        <form onSubmit={off} className="row wrap">
          <label className="field grow"><span>Type your password to turn it off</span>
            <input type="password" autoComplete="current-password" value={offPw} onChange={(e) => setOffPw(e.target.value)} required autoFocus /></label>
          <button className="btn outline align-end" disabled={busy}>Turn off</button>
          <button type="button" className="link-btn align-end" onClick={() => setAskOff(false)}>Cancel</button>
        </form>
      )}
      <Status s={msg} />
    </section>
  )
}

function TeamCard() {
  const [t, setT] = useState(null)
  const [busy, setBusy] = useState(false)
  const [msg, setMsg] = useState(null)
  const [copied, setCopied] = useState('')
  const [askOff, setAskOff] = useState(false)
  const load = () => api.team().then(setT).catch((e) => setMsg({ ok: false, text: e.message }))
  useEffect(() => { load() }, [])
  const flip = async (on) => {
    setBusy(true); setMsg(null)
    try { setT(await api.setTeam(on)); setAskOff(false) } catch (err) { setMsg({ ok: false, text: err.message }) }
    setBusy(false)
  }
  const copy = async (what, text) => { try { await navigator.clipboard.writeText(text); setCopied(what) } catch { setCopied('') } }
  if (!t) return null
  const fp = (t.fingerprint || '').match(/.{1,4}/g)?.join(' ') || ''
  return (
    <section className="card pad" id="set-team">
      <div className="row between wrap">
        <h2 className="no-margin">Team access</h2>
        <span className={`pill ${t.on ? 'ok' : 'muted-pill'}`}>{t.on ? 'On' : 'Off'}</span>
      </div>
      <p className="muted">Let your team open Warden from their own computers on the same network (for example the office Wi-Fi). Everyone signs in with their own account, the connection is encrypted, and two-step sign-in is required for everyone who signs in from another computer.</p>

      {!t.on && (t.here
        ? <button className="btn primary" disabled={busy} onClick={() => flip(true)}>{busy ? 'Turning on…' : 'Turn on team access'}</button>
        : <p className="muted small">Team access can only be turned on at the computer where Warden is installed.</p>)}
      {t.firewall === false && (
        <p className="status-line warn"><Icon.warn /> <span>Windows Firewall may block your colleagues. Run <code>Install-Warden.bat</code> once more (it adds the rule “Warden - team access”), or install the newest Warden-Setup.exe.</span></p>
      )}

      {t.on && <>
        <h3 className="sub">1. The address</h3>
        <div className="link-out">
          <input readOnly value={t.urls[0] || ''} onFocus={(e) => e.target.select()} aria-label="Team address" />
          <button className="btn outline" onClick={() => copy('url', t.urls[0])}>{copied === 'url' ? 'Copied' : 'Copy'}</button>
        </div>
        {t.urls.length > 1 && <p className="muted small">If that does not open, try: {t.urls.slice(1).join(' · ')}</p>}

        <h3 className="sub">2. Set up each colleague’s computer (once)</h3>
        <ol className="steps">
          <li>Add them in <strong>People</strong> if you have not yet.</li>
          <li>Send them this line. On their Windows computer they open <strong>PowerShell</strong> (no administrator needed), paste it and press Enter.</li>
        </ol>
        <pre className="cmd-box cmd-short">{t.command}</pre>
        <button className="btn outline" onClick={() => copy('cmd', t.command)}>{copied === 'cmd' ? 'Copied' : 'Copy the line'}</button>
        <ol className="steps" start={3}>
          <li>Windows asks whether to install a certificate from <strong>Warden team</strong>. They check that the thumbprint is <code className="secret">{fp}</code> and press <strong>Yes</strong>. This lets their browser trust Warden; it only works for addresses on your own network.</li>
          <li>Their browser opens Warden. They sign in, and set up two-step sign-in with their phone the first time.</li>
        </ol>
        <p className="muted small">Mac or phone? <a href="/team/warden-team.cer" download>Download the certificate</a> and add it as trusted (thumbprint {fp}).</p>
        {t.without_two_step && t.without_two_step.length > 0 && (
          <p className="muted small">Not using two-step sign-in yet (they will be asked to set it up the first time they sign in from another computer): {t.without_two_step.join(', ')}.</p>
        )}

        <h3 className="sub">Good to know</h3>
        <ul className="plain-list muted small">
          <li>It works on the same network only. In Windows, that network must be set to <strong>Private</strong> (Settings → Network → your Wi-Fi → Private).</li>
          <li>If your router gives this computer a new address, Warden updates its certificate by itself. Share the new address, nothing else changes.</li>
          <li>Turning on team access, installing updates and opening ports for other computers still only work here, on this computer.</li>
        </ul>
        {!askOff
          ? <button className="btn outline top-gap" onClick={() => setAskOff(true)}>Turn off team access</button>
          : <div className="row wrap top-gap">
              <span>Your colleagues will no longer reach Warden.{!t.here ? ' You are using it from another computer yourself, so you will be cut off too.' : ''}</span>
              <button className="btn danger" disabled={busy} onClick={() => flip(false)}>Turn off</button>
              <button className="link-btn" onClick={() => setAskOff(false)}>Cancel</button>
            </div>}
      </>}
      {t.error && !t.on && <p className="status-line bad"><Icon.warn /> <span>{t.error}</span></p>}
      <Status s={msg} />
    </section>
  )
}

// The audit trail in plain words. Nothing in Warden can edit or delete it.
const ACT = {
  setup: () => 'created the first account (the owner)',
  login: (d) => 'signed in' + (d.from ? ` from another computer (${d.from})` : '') + (d.two_step ? ' with two-step' : ''),
  change_password: () => 'changed their password',
  change_email: (d) => `changed an email: ${d.from} → ${d.to}`,
  two_step_on: (d) => 'turned on two-step sign-in' + (d.from && d.from !== 'this computer' ? ` from ${d.from}` : ''),
  two_step_off: () => 'turned off two-step sign-in',
  add_user: (d) => `added ${d.email} (${d.role})`,
  delete_user: () => 'removed a person',
  reset_password: (d) => 'set a new password for someone' + (d.two_step_off ? ' and turned off their two-step' : ''),
  reset_link_made: () => 'made a password reset link',
  reset_link_cancelled: () => 'cancelled a password reset link',
  reset_link_used: () => 'chose a new password with a reset link',
  delete_incident: (d) => `deleted “${d.title || d.incident}”` + (d.severity ? ` (${d.severity})` : '') + (d.reason ? `, reason: “${d.reason}”` : ''),
  restore_incident: (d) => `restored “${d.title || d.incident}”`,
  feedback: (d) => (d.verdict === 'false_positive' ? 'marked an incident as a false alarm' : 'confirmed an incident is real'),
  acknowledge: () => 'started handling an incident',
  approve_action: (d) => `marked a step as done${d.action ? ` (${d.action})` : ''}`,
  team_access: (d) => `turned team access ${d.enabled ? 'on' : 'off'}`,
  entrance: (d) => `${d.enabled ? 'opened' : 'closed'} the entrance for other computers`,
  add_device: (d) => `added a computer: ${d.name} (${d.kind})`,
  remove_device: () => 'removed a computer',
  save_alert_settings: (d) => `changed phone alerts (${d.enabled ? 'on' : 'off'}, ${d.min_severity})`,
  update: (d) => `installed Warden ${d.to || ''}`,
  fix_requested: (d) => `asked Warden to fix ${d.host}: ${d.fix}${d.param ? ` (${d.param})` : ''}`,
  fix_done: (d) => `fixed ${d.host}: ${d.fix}${d.param ? ` (${d.param})` : ''}, asked by ${d.by}`,
  fix_failed: (d) => `could not fix ${d.host}: ${d.fix} (${d.result})`,
  events_pruned: (d) => `forgot ${d.count} raw events older than ${d.days} days (incidents keep theirs)`,
  backup_confirmed: (d) => `said ${d.host} has a backup`,
  backup_unconfirmed: (d) => `took back "${d.host} has a backup"`,
  deleted_purged: (d) => `removed ${d.count} old deleted incident${d.count === 1 ? '' : 's'} for good (${d.rule})`,
  incident_withdrawn: (d) => `withdrew "${d.title}": it was normal activity after all`,
}
const NOISY = ['analyze', 'ingest', 'ask']

function ActivityCard() {
  const [rows, setRows] = useState(null)
  const [all, setAll] = useState(false)
  const [err, setErr] = useState('')
  useEffect(() => { api.audit(500).then(setRows).catch((e) => setErr(e.message)) }, [])
  if (err) return <section className="card pad"><p className="status-line bad">{err}</p></section>
  if (!rows) return null
  const shown = rows.filter((r) => all || ['deleted_purged', 'fix_done', 'fix_failed', 'incident_withdrawn'].includes(r.action) || (!NOISY.includes(r.action) && r.actor.startsWith('user:')))
  const parse = (d) => { try { return JSON.parse(d || '{}') || {} } catch { return {} } }
  return (
    <section className="card pad" id="set-activity">
      <div className="row between wrap">
        <h2 className="no-margin">Activity log</h2>
        <label className="check"><input type="checkbox" checked={all} onChange={(e) => setAll(e.target.checked)} /> Also show Warden's own work</label>
      </div>
      <p className="muted">Everything people did in Warden, newest first: sign-ins, deleted incidents and why, changes to people and settings. Nobody can edit or delete this list from inside Warden, not even the owner.</p>
      <ul className="activity-list">
        {shown.length === 0 && <li className="muted">Nothing yet.</li>}
        {shown.slice(0, 300).map((r, n) => {
          const d = parse(r.detail)
          const who = r.actor.startsWith('user:') ? r.actor.slice(5) : r.actor
          const what = ACT[r.action] ? ACT[r.action](d) : `${r.action.replaceAll('_', ' ')}`
          return (
            <li key={n}>
              <span className="when">{new Date(r.ts).toLocaleString([], { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' })}</span>
              <span><strong>{who}</strong> {what}</span>
            </li>
          )
        })}
      </ul>
    </section>
  )
}

const AI_CHOICES = [
  { id: 'off', name: 'Off', note: 'Rules only. Nothing leaves this computer.' },
  { id: 'groq', name: 'Groq', note: 'Free to start. Fast. Names are hidden before sending.' },
  { id: 'ollama', name: 'Ollama', note: 'Runs on this computer. Private and free, but slower.' },
  { id: 'anthropic', name: 'Claude', note: 'Most accurate. Paid per use. Names are hidden before sending.' },
]

function AiCard({ canEdit }) {
  const [st, setSt] = useState(null)
  const [provider, setProvider] = useState('off')
  const [key, setKey] = useState('')
  const [model, setModel] = useState('')
  const [models, setModels] = useState([])
  const [msg, setMsg] = useState(null)
  const [busy, setBusy] = useState('')
  const [showSent, setShowSent] = useState(false)
  const load = () => api.aiSettings().then((s) => { setSt(s); setProvider(s.provider); setModel(s.model || '') }).catch((e) => setMsg({ ok: false, text: e.message }))
  useEffect(() => { load() }, [])
  const run = async (what, fn) => { setBusy(what); setMsg(null); try { await fn() } catch (err) { setMsg({ ok: false, text: err.message }) } setBusy('') }
  const pick = (id) => { setProvider(id); setModels([]); setKey(''); setMsg(null); setModel(id === st?.provider ? (st.model || '') : (st?.defaults?.[id] || '')) }
  const loadModels = () => run('models', async () => {
    const r = await api.aiModels(provider, key)
    setModels(r.models)
    if (r.models.length && !r.models.includes(model)) setModel(r.models.includes(st?.defaults?.[provider]) ? st.defaults[provider] : r.models[0])
    if (!r.models.length) setMsg({ ok: false, text: provider === 'ollama' ? 'Ollama has no models yet. In a terminal run: ollama pull llama3.2' : 'No models found.' })
  })
  useEffect(() => { if (provider === 'ollama' && canEdit) loadModels() }, [provider])
  const save = (e) => { e.preventDefault(); run('save', async () => {
    const s = await api.saveAi({ provider, key: key || null, model })
    setSt(s); setKey('')
    if (provider === 'off') { setMsg({ ok: true, text: 'AI is off. Warden uses its rules only.' }); return }
    const t = await api.testAi()
    if (!t.ok) { setMsg({ ok: false, text: 'Saved, but the test did not work: ' + t.error }); load(); return }
    setMsg({ ok: true, text: `Connected in ${t.seconds}s. The AI said: “${t.answer}” Explaining your current incidents now…` })
    await api.reexplain()
    setMsg({ ok: true, text: `Connected in ${t.seconds}s. Your incidents now have AI explanations.` })
    load()
  }) }
  if (!st) return null
  const changed = provider !== st.provider || model !== (st.model || '') || key
  const needsKey = provider === 'groq' || provider === 'anthropic'
  return (
    <section className="card pad" id="set-ai">
      <div className="row between wrap">
        <h2 style={{ margin: 0 }}>AI explanations</h2>
        <span className={`pill ${st.active ? 'ok' : 'muted-pill'}`}>{st.active ? (st.paused ? 'Paused after an error' : 'On') : 'Off'}</span>
      </div>
      <p className="muted">Warden&rsquo;s rules always find the attacks and decide how serious they are. An AI only adds a clearer explanation and answers your questions. It can raise the level of an incident, never lower it.</p>

      <form onSubmit={save}>
        <div className="ai-choices" role="radiogroup" aria-label="Which AI">
          {AI_CHOICES.map((c) => (
            <label key={c.id} className={`ai-choice ${provider === c.id ? 'on' : ''}`}>
              <input type="radio" name="ai" value={c.id} checked={provider === c.id} onChange={() => pick(c.id)} disabled={!canEdit} />
              <strong>{c.name}</strong><span className="muted small">{c.note}</span>
            </label>
          ))}
        </div>

        {needsKey && (
          <label className="field"><span>{provider === 'groq' ? 'Groq API key' : 'Anthropic API key'}</span>
            <input type="password" autoComplete="off" value={key} onChange={(e) => setKey(e.target.value)} disabled={!canEdit}
                   placeholder={st.provider === provider && st.key_set ? `Saved (${st.key_hint}). Paste a new one to replace it.` : (provider === 'groq' ? 'gsk_…' : 'sk-ant-…')} />
            <small className="muted">{provider === 'groq'
              ? <>Free: sign in at <strong>console.groq.com</strong> → API Keys → Create API Key, then paste it here.</>
              : <>Create one at <strong>console.anthropic.com</strong> → API Keys.</>}</small>
          </label>
        )}

        {provider !== 'off' && (
          <label className="field"><span>Model</span>
            <div className="row wrap">
              {models.length
                ? <select value={model} onChange={(e) => setModel(e.target.value)} disabled={!canEdit}>{models.map((m) => <option key={m}>{m}</option>)}</select>
                : <input value={model} onChange={(e) => setModel(e.target.value)} disabled={!canEdit} placeholder={provider === 'ollama' ? 'e.g. llama3.2' : ''} />}
              {canEdit && <button type="button" className="btn outline" onClick={loadModels} disabled={busy === 'models' || (needsKey && !key && !(st.provider === provider && st.key_set))}>{busy === 'models' ? 'Looking…' : 'Show available models'}</button>}
            </div>
          </label>
        )}

        {canEdit && <button className="btn primary" disabled={!!busy || !changed}>{busy === 'save' ? 'Connecting…' : provider === 'off' ? 'Save' : 'Save and test'}</button>}
        {canEdit && st.active && !changed && <button type="button" className="btn outline" style={{ marginLeft: 8 }} onClick={() => run('test', async () => { const t = await api.testAi(); setMsg(t.ok ? { ok: true, text: `Working (${t.seconds}s): “${t.answer}”` } : { ok: false, text: t.error }); load() })} disabled={!!busy}>{busy === 'test' ? 'Testing…' : 'Test again'}</button>}
      </form>
      <Status s={msg} />
      {st.last_error && !msg && <p className="status-line bad"><Icon.warn /> <span>Last problem: {st.last_error}</span></p>}

      {st.active && st.leaves_computer && (
        <div className="privacy-note">
          <p className="small"><strong>What leaves this computer:</strong> a summary of each incident, with account names, computer names, private addresses and anything that looks like a password or key replaced by placeholders (ACCOUNT_1, COMPUTER_1…). Names are put back only here, on your screen.</p>
          {st.last_sent && <button type="button" className="link-btn" onClick={() => setShowSent(!showSent)}>{showSent ? 'Hide' : 'Show'} exactly what was sent last time</button>}
          {showSent && <pre className="sent-preview">{st.last_sent}</pre>}
        </div>
      )}
    </section>
  )
}

function UpdatesRow({ owner }) {
  const [st, setSt] = useState(null)
  const [busy, setBusy] = useState('')
  const [ask, setAsk] = useState(false)
  const [msg, setMsg] = useState(null)
  useEffect(() => { api.updates().then(setSt).catch(() => {}) }, [])
  const check = async () => { setBusy('check'); setMsg(null); try { setSt(await api.checkUpdates()) } catch (e) { setMsg({ ok: false, text: e.message }) } setBusy('') }
  const install = async () => {
    setAsk(false); setBusy('install'); setMsg(null)
    try {
      await api.installUpdate()
      setMsg({ ok: true, text: 'Updating… Windows may ask for permission. Warden will be back in about a minute and this page will reload by itself.' })
      const from = st.current
      const t = setInterval(async () => {
        try { const h = await api.health(); if (h.version && h.version !== from) { clearInterval(t); window.location.reload() } } catch { /* still restarting */ }
      }, 3000)
    } catch (e) { setMsg({ ok: false, text: e.message }); setBusy('') }
  }
  if (!st) return null
  const a = st.available
  return (
    <>
      <li className="row between" id="set-updates"><span>Version</span>
        <span className="row" style={{ gap: 10 }}>
          <span className={`pill-note ${a ? 'warn' : 'ok'}`}>
            {st.current}{a ? ` · ${a.version} is available` : st.configured ? ' · up to date' : ''}
          </span>
          {owner && st.configured && !a && <button className="link-btn" onClick={check} disabled={!!busy}>{busy === 'check' ? 'Checking…' : 'Check now'}</button>}
        </span>
      </li>
      {a && (
        <li className="update-box">
          <strong>Warden {a.version} is ready to install.</strong>
          {a.notes && <p className="small">{a.notes}</p>}
          {owner
            ? <button className="btn primary" onClick={() => setAsk(true)} disabled={!!busy || st.installing}>{busy === 'install' || st.installing ? 'Updating…' : 'Update now'}</button>
            : <p className="muted small">Ask the owner to update.</p>}
        </li>
      )}
      {!st.configured && <li className="muted small">Automatic updates are on in copies installed with Warden-Setup.exe.</li>}
      {st.error && <li className="muted small">{st.error}</li>}
      {msg && <li><Status s={msg} /></li>}
      {ask && <ConfirmDialog title={`Update to Warden ${a.version}?`} body="Windows will ask for permission. Warden stops for about a minute while it updates; your data and settings stay." confirmLabel="Update now" danger={false} onConfirm={install} onCancel={() => setAsk(false)} />}
    </>
  )
}

function OtherComputersCard() {
  const [data, setData] = useState(null)
  const [name, setName] = useState('kali')
  const [kind, setKind] = useState('linux')
  const [added, setAdded] = useState(null)        // { device, command } shown once, right after adding
  const [copied, setCopied] = useState(false)
  const [remove, setRemove] = useState(null)
  const [msg, setMsg] = useState(null)
  const [busy, setBusy] = useState('')
  const load = () => api.devices().then(setData).catch((e) => setMsg({ ok: false, text: e.message }))
  useEffect(() => { load(); const t = setInterval(load, 5000); return () => clearInterval(t) }, [])
  const run = async (what, fn) => { setBusy(what); setMsg(null); try { await fn() } catch (err) { setMsg({ ok: false, text: err.message }) } setBusy('') }
  const toggle = () => run('toggle', async () => { await api.setEntrance(!data.entrance.on); setAdded(null); await load() })
  const add = (e) => { e.preventDefault(); run('add', async () => { const r = await api.addDevice(name.trim(), kind); setAdded(r); setCopied(false); setName(''); await load() }) }
  const copy = async () => { try { await navigator.clipboard.writeText(added.command); setCopied(true) } catch { setCopied(false) } }
  const doRemove = () => run('remove', async () => { await api.removeDevice(remove.id); setRemove(null); if (added && added.device.id === remove.id) setAdded(null); await load() })
  if (!data) return null
  const on = data.entrance.on
  const state = (d) => {
    if (!d.last_seen) return { cls: 'warn', text: 'Waiting for the first report…' }
    const age = Date.now() - new Date(d.last_seen).getTime()
    return age < 2 * 60 * 1000 ? { cls: 'ok', text: 'Connected · reporting live' } : { cls: 'warn', text: `Last report ${timeAgo(d.last_seen)}` }
  }
  return (
    <section className="card pad" id="set-devices">
      <div className="row between wrap">
        <h2 style={{ margin: 0 }}>Other computers</h2>
        <span className={`pill ${on ? 'ok' : 'muted-pill'}`}>{on ? 'Receiving' : 'Off'}</span>
      </div>
      <p className="muted">Let your other computers, like a colleague&rsquo;s Windows laptop, a Linux server or a Kali virtual machine, send their security events here. Each one connects over an encrypted link with its own key. Warden&rsquo;s pages stay reachable only from this computer.</p>
      <button className={`btn ${on ? 'outline' : 'primary'}`} onClick={toggle} disabled={!!busy}>
        {busy === 'toggle' ? 'One moment…' : on ? 'Stop receiving' : 'Let other computers send events'}
      </button>
      {data.entrance.error && !on && <p className="status-line bad"><Icon.warn /> <span>{data.entrance.error}</span></p>}

      {data.devices.length > 0 && (
        <ul className="people devices">
          {data.devices.map((d) => {
            const s = state(d)
            return (
              <li key={d.id}>
                <span className="who"><strong>{d.name}</strong><span className="muted small">{d.kind === 'windows' ? 'Windows' : 'Linux'}{d.host && d.host.toLowerCase() !== d.name.toLowerCase() ? ` · ${d.host}` : ''}</span></span>
                <span className="acts">
                  <span className={`pill-note ${on ? s.cls : 'warn'}`}>{on ? s.text : 'Paused while receiving is off'}</span>
                  <button className="link-btn danger-link" onClick={() => setRemove(d)}>Remove</button>
                </span>
              </li>
            )
          })}
        </ul>
      )}

      {on && !added && (
        <form onSubmit={add} className="add-device">
          <div className="kind-row" role="radiogroup" aria-label="Kind of computer">
            <strong>Add a computer</strong>
            <label className="kind-opt"><input type="radio" name="kind" checked={kind === 'linux'} onChange={() => { setKind('linux'); if (!name || name === 'laptop') setName('kali') }} /> Linux</label>
            <label className="kind-opt"><input type="radio" name="kind" checked={kind === 'windows'} onChange={() => { setKind('windows'); if (!name || name === 'kali') setName('laptop') }} /> Windows</label>
          </div>
          <div className="row wrap">
            <label className="field grow"><span>Give it a short name</span>
              <input value={name} onChange={(e) => setName(e.target.value)} placeholder={kind === 'windows' ? 'e.g. sara-laptop' : 'e.g. kali'} maxLength={40} required /></label>
            <button className="btn primary align-end" disabled={!!busy || !name.trim()}>{busy === 'add' ? 'Preparing…' : 'Get the install command'}</button>
          </div>
        </form>
      )}

      {added && (
        <div className="install-box">
          <strong>Set up “{added.device.name}”</strong>
          {added.device.kind === 'windows' ? (
            <ol className="steps-list">
              <li>On the Windows computer, right-click <strong>Start</strong> and choose <strong>Terminal (Admin)</strong> or <strong>Windows PowerShell (Admin)</strong>.</li>
              <li>Paste this line and press <strong>Enter</strong>.</li>
              <li>Wait for <strong>“Connected”</strong>. It then shows up in the list above within a few seconds.</li>
            </ol>
          ) : (
            <ol className="steps-list">
              <li>On the Linux computer, open a <strong>terminal</strong>.</li>
              <li>Paste this command and press <strong>Enter</strong>. It will ask for that computer&rsquo;s password (sudo).</li>
              <li>Wait for <strong>“Connected”</strong>. It then shows up in the list above within a few seconds.</li>
            </ol>
          )}
          <pre className="cmd-box">{added.command}</pre>
          <div className="row wrap">
            <button className="btn primary" onClick={copy}>{copied ? 'Copied' : 'Copy command'}</button>
            <button className="btn outline" onClick={() => setAdded(null)}>Done</button>
          </div>
          <p className="muted small">This command holds a private key for this one computer, and it is shown only now. Don&rsquo;t share it. If it leaks, remove the computer and add it again.</p>
        </div>
      )}

      {on && (
        <details className="specialist">
          <summary>If a computer can&rsquo;t connect</summary>
          <ul className="small">
            <li>Warden must be running on this PC, and “Receiving” must be on.</li>
            <li>A Kali or other virtual machine in VirtualBox works with the default network setting (NAT).</li>
            <li>For a computer elsewhere on your network: in Windows Settings → Network, set this PC&rsquo;s network to <strong>Private</strong>.</li>
            <li>Encrypted entrance: port {data.entrance.port}, certificate fingerprint <code>{data.entrance.fingerprint.slice(0, 16)}…</code></li>
            <li>To stop a computer from sending: remove it here. Then on Linux run <code>sudo python3 /usr/local/lib/warden-collector/warden-collector.py uninstall</code>; on Windows (as Administrator) run <code>powershell -ExecutionPolicy Bypass -File C:\ProgramData\Warden\remote\Join-Warden.ps1 -Uninstall</code></li>
          </ul>
        </details>
      )}
      <Status s={msg} />
      {remove && <ConfirmDialog title={`Remove ${remove.name}?`} body="Its key stops working right away, so it can no longer send events. Incidents it already reported stay." confirmLabel="Remove" onConfirm={doRemove} onCancel={() => setRemove(null)} />}
    </section>
  )
}

function PeopleCard({ me, focus }) {
  const [people, setPeople] = useState([])
  const [form, setForm] = useState({ name: '', email: '', role: 'viewer', password: '' })
  const [msg, setMsg] = useState(null)
  const [reset, setReset] = useState(null)   // id of the person whose password is being reset
  const [newPw, setNewPw] = useState('')
  const [offTwo, setOffTwo] = useState(false)
  const [typeIt, setTypeIt] = useState(false)   // owner types the new password instead of making a link
  const [link, setLink] = useState(null)        // { url, until } just made
  const [copied, setCopied] = useState(false)
  const [remove, setRemove] = useState(null)
  const [editEmail, setEditEmail] = useState(null)   // { id, name, email, email2 }
  const load = () => api.users().then(setPeople).catch((e) => setMsg({ ok: false, text: e.message }))
  useEffect(() => { load() }, [])
  const add = async (e) => {
    e.preventDefault(); setMsg(null)
    try { await api.addUser(form); setForm({ name: '', email: '', role: 'viewer', password: '' }); setMsg({ ok: true, text: 'Added. Share the password with them in person; they can change it after signing in.' }); load() }
    catch (err) { setMsg({ ok: false, text: err.message }) }
  }
  const doReset = async () => { try { await api.resetUser(reset, newPw, offTwo); setReset(null); setNewPw(''); setOffTwo(false); load(); setMsg({ ok: true, text: offTwo ? 'Password reset and two-step sign-in turned off. They were signed out everywhere.' : 'Password reset. They were signed out everywhere.' }) } catch (err) { setMsg({ ok: false, text: err.message }) } }
  const saveEmail = async (e) => {
    e.preventDefault(); setMsg(null)
    if (editEmail.email.trim().toLowerCase() !== editEmail.email2.trim().toLowerCase()) { setMsg({ ok: false, text: 'The two emails are different. Check for a typo.' }); return }
    try { const u = await api.changeUserEmail(editEmail.id, editEmail.email.trim()); setEditEmail(null); load(); setMsg({ ok: true, text: `${u.name} now signs in with ${u.email}. They were signed out, so tell them.` }) }
    catch (err) { setMsg({ ok: false, text: err.message }) }
  }
  const openReset = (id) => { setReset(id); setNewPw(''); setOffTwo(false); setTypeIt(false); setLink(null); setCopied(false); setMsg(null) }
  const makeLink = async () => {
    setMsg(null)
    try {
      const r = await api.makeResetLink(reset)
      // with team access on, the link must work on the colleague's computer, not only on this one
      const t = await api.team().catch(() => null)
      const base = t && t.on && t.urls && t.urls[0] ? t.urls[0] : window.location.origin
      setLink({ url: `${base}/reset-password#${r.token}`, until: r.expires_at, local: base.includes('127.0.0.1') || base.includes('localhost') }); setCopied(false); load()
    } catch (err) { setMsg({ ok: false, text: err.message }) }
  }
  const copyLink = async () => { try { await navigator.clipboard.writeText(link.url); setCopied(true) } catch { setCopied(false) } }
  const cancelLink = async (id) => { try { await api.cancelResetLink(id); if (id === reset) setLink(null); load(); setMsg({ ok: true, text: 'Link cancelled. It no longer works.' }) } catch (err) { setMsg({ ok: false, text: err.message }) } }
  const until = (iso) => new Date(iso).toLocaleString([], { weekday: 'short', hour: 'numeric', minute: '2-digit' })
  const doRemove = async () => { try { await api.deleteUser(remove.id); setRemove(null); load() } catch (err) { setRemove(null); setMsg({ ok: false, text: err.message }) } }
  return (
    <section className="card pad" id="set-people">
      <h2>People</h2>
      <p className="muted">Who can open this Warden. <strong>Owner</strong> can do everything, <strong>Admin</strong> can do everything except manage people, <strong>Viewer</strong> can only look.</p>
      <ul className="people">
        {people.map((p) => (
          <li key={p.id}>
            <span className="who"><strong>{p.name}{p.email === me.email && <span className="muted"> (you)</span>}</strong><span className="muted small">{p.email}</span></span>
            <span className="acts">
              {p.two_step && <span className="role-pill ok-pill" title="Two-step sign-in is on">2-step</span>}
              {p.reset_link_until && <span className="role-pill" title={`An unused reset link works until ${until(p.reset_link_until)}`}>link waiting</span>}
              <span className="role-pill">{p.role}</span>
              {p.email !== me.email && <>
                <button className="link-btn" onClick={() => { setReset(null); setMsg(null); setEditEmail({ id: p.id, name: p.name, email: '', email2: '' }) }}>Change email</button>
                <button className="link-btn" onClick={() => { setEditEmail(null); openReset(p.id) }}>Reset password</button>
                <button className="link-btn danger-link" onClick={() => setRemove(p)}>Remove</button>
              </>}
            </span>
          </li>
        ))}
      </ul>
      {editEmail && (
        <form className="reset-panel" onSubmit={saveEmail}>
          <h3 className="sub">Change the email for {editEmail.name}</h3>
          <p className="muted small">Now: {people.find((x) => x.id === editEmail.id)?.email}. Their password stays the same; they are signed out and sign in with the new email.</p>
          <div className="grid2">
            <label className="field"><span>New email</span><input type="email" autoComplete="off" value={editEmail.email} onChange={(e) => setEditEmail({ ...editEmail, email: e.target.value })} required autoFocus /></label>
            <label className="field"><span>Type it again</span><input type="email" autoComplete="off" value={editEmail.email2} onPaste={(e) => e.preventDefault()} onChange={(e) => setEditEmail({ ...editEmail, email2: e.target.value })} required /></label>
          </div>
          <div className="row">
            <button className="btn primary">Save email</button>
            <button type="button" className="link-btn" onClick={() => setEditEmail(null)}>Cancel</button>
          </div>
        </form>
      )}
      {reset && (() => {
        const p = people.find((x) => x.id === reset)
        if (!p) return null
        return (
          <div className="reset-panel">
            <h3 className="sub">Reset the password for {p.name}</h3>
            {!typeIt ? <>
              <p className="muted">Make a one-time link and give it to {p.name} (in person or in a message only they read). They open it on this computer and choose their own password. It works once and stops after 24 hours. Their old password keeps working until they use it.</p>
              {link ? <>
                <div className="link-out">
                  <input readOnly value={link.url} onFocus={(e) => e.target.select()} aria-label="Reset link" />
                  <button className="btn outline" onClick={copyLink}>{copied ? 'Copied' : 'Copy'}</button>
                </div>
                <p className="muted small">Works until {until(link.until)}. Anyone who has this link can set the password, so do not post it in a group chat.{p.two_step ? ' Two-step sign-in stays on.' : ''}</p>
                {link.local && <p className="muted small">This link only opens on this computer. To let {p.name} use it from their own computer, turn on <strong>Team access</strong> first, then make a new link.</p>}
              </> : <button className="btn primary" onClick={makeLink}>Make a reset link</button>}
              <div className="row wrap">
                {p.reset_link_until && <button className="link-btn danger-link" onClick={() => cancelLink(p.id)}>Cancel the link</button>}
                <button className="link-btn" onClick={() => setTypeIt(true)}>Type a new password for them instead</button>
                <button className="link-btn" onClick={() => setReset(null)}>Close</button>
              </div>
            </> : (
              <div className="row wrap">
                <label className="field grow"><span>New password for {p.name}</span>
                  <input type="text" minLength={10} value={newPw} onChange={(e) => setNewPw(e.target.value)} autoComplete="off" /></label>
                {p.two_step && (
                  <label className="check align-end"><input type="checkbox" checked={offTwo} onChange={(e) => setOffTwo(e.target.checked)} /> Also turn off two-step (lost phone)</label>
                )}
                <button className="btn primary align-end" onClick={doReset} disabled={newPw.length < 10}>Save</button>
                <button className="link-btn align-end" onClick={() => setTypeIt(false)}>Back</button>
              </div>
            )}
          </div>
        )
      })()}
      <h3 className="sub" id="set-add">Add someone</h3>
      <form onSubmit={add}>
        <div className="grid2">
          <label className="field"><span>Name</span><input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} required /></label>
          <label className="field"><span>Email</span><input type="email" value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} required /></label>
          <label className="field"><span>Role</span>
            <select value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })}><option value="viewer">Viewer</option><option value="admin">Admin</option><option value="owner">Owner</option></select></label>
          <label className="field"><span>Starting password</span><input type="text" minLength={10} autoComplete="off" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} required /></label>
        </div>
        <button className="btn outline">Add person</button>
      </form>
      <Status s={msg} />
      <p className="muted small">By default Warden only answers on this computer. To let a colleague reach it, they need a secure address; see the guide.</p>
      {remove && <ConfirmDialog title={`Remove ${remove.name}?`} body="They will be signed out and can no longer open Warden." confirmLabel="Remove" onConfirm={doRemove} onCancel={() => setRemove(null)} />}
    </section>
  )
}

const SECTIONS = [
  { id: 'account', label: 'Your account', hint: 'Email, password, two-step' },
  { id: 'people', label: 'People', hint: 'Who can open Warden', owner: true },
  { id: 'alerts', label: 'Phone alerts', hint: 'Telegram messages' },
  { id: 'ai', label: 'AI explanations', hint: 'Which AI writes the stories' },
  { id: 'computer', label: 'This computer', hint: 'Collector, backup, updates' },
  { id: 'team', label: 'Team access', hint: 'Open Warden from other computers', owner: true },
  { id: 'devices', label: 'Other computers', hint: 'Send events from servers, laptops', owner: true },
  { id: 'activity', label: 'Activity log', hint: 'Who did what, and when', owner: true },
]

// What the search box can find. words = other ways people say it.
const SEARCH = [
  { label: 'Change password', sec: 'account', item: 'password', words: 'new password update password forgot' },
  { label: 'Change email', sec: 'account', item: 'email', words: 'email address username sign-in name mail' },
  { label: 'Two-step sign-in', sec: 'account', item: 'twostep', words: '2fa two factor authenticator phone code backup codes mfa otp' },
  { label: 'Add someone', sec: 'people', item: 'add', words: 'new account invite user colleague employee member create account', owner: true },
  { label: 'Reset someone’s password', sec: 'people', item: 'people', words: 'forgot password reset link employee', owner: true },
  { label: 'Change someone’s email', sec: 'people', item: 'people', words: 'employee email user', owner: true },
  { label: 'Remove someone', sec: 'people', item: 'people', words: 'delete user remove account kick', owner: true },
  { label: 'Roles and permissions', sec: 'people', item: 'people', words: 'owner admin viewer access rights role', owner: true },
  { label: 'Telegram alerts', sec: 'alerts', item: 'telegram', words: 'phone notifications messages bot token chat alert' },
  { label: 'What reaches my phone', sec: 'alerts', item: 'level', words: 'urgent medium notifications severity quiet' },
  { label: 'AI provider', sec: 'ai', item: 'ai', words: 'groq ollama claude anthropic model api key artificial intelligence privacy' },
  { label: 'Live collector', sec: 'computer', item: 'collector', words: 'watching live events windows status' },
  { label: 'Backups', sec: 'computer', item: 'backup', words: 'backup restore copy data' },
  { label: 'Updates and version', sec: 'computer', item: 'updates', words: 'update version upgrade new release' },
  { label: 'Team access', sec: 'team', item: 'team', words: 'remote other computer colleague browser network office wifi share dashboard open from laptop access lan', owner: true },
  { label: 'Activity log', sec: 'activity', item: 'activity', words: 'history audit log who deleted changes record trail', owner: true },
  { label: 'Add a computer', sec: 'devices', item: 'devices', words: 'linux kali server laptop windows device agent install command other computers', owner: true },
]

export default function Settings({ user, remote, path, go }) {
  const section = (path || '').split('/')[2] || 'account'
  const [query, setQuery] = useState('')
  const [focus, setFocus] = useState(null)
  const [cfg, setCfg] = useState(null)
  const [sys, setSys] = useState(null)
  const [token, setToken] = useState('')
  const [chat, setChat] = useState('')
  const [enabled, setEnabled] = useState(true)
  const [level, setLevel] = useState('high')
  const [msg, setMsg] = useState(null)
  const [busy, setBusy] = useState('')

  const load = () => {
    api.alertSettings().then((c) => { setCfg(c); setChat(c.telegram_chat_id || ''); setEnabled(c.enabled || !c.telegram_token_set); setLevel(c.min_severity) }).catch((e) => setMsg({ ok: false, text: e.message }))
    api.system().then(setSys).catch(() => {})
  }
  const tick = useLiveTick()
  useEffect(() => { api.system().then(setSys).catch(() => {}) }, [tick])
  useEffect(() => { load(); const t = setInterval(() => api.system().then(setSys).catch(() => {}), 10000); return () => clearInterval(t) }, [])

  const find = async () => {
    setBusy('find'); setMsg(null)
    const r = await api.findChat(token).catch((e) => ({ ok: false, error: e.message }))
    if (r.ok) { setChat(r.chat_id); setMsg({ ok: true, text: 'Found your chat. Now press “Save”, then “Send a test message”.' }) } else setMsg({ ok: false, text: r.error })
    setBusy('')
  }
  const save = async () => {
    setBusy('save'); setMsg(null)
    try {
      const c = await api.saveAlertSettings({ enabled, telegram_token: token || null, telegram_chat_id: chat, min_severity: level })
      setCfg(c); setToken(''); setMsg({ ok: true, text: 'Saved.' })
    } catch (e) { setMsg({ ok: false, text: e.message }) }
    setBusy('')
  }
  const test = async () => {
    setBusy('test'); setMsg(null)
    const r = await api.testAlert(token, chat).catch((e) => ({ ok: false, error: e.message }))
    setMsg(r.ok ? { ok: true, text: 'Sent. Check Telegram on your phone.' } : { ok: false, text: r.error })
    setBusy('')
  }

  const collectors = sys ? sys.collectors : []
  const fresh = (iso) => (Date.now() - new Date(iso).getTime()) < 90 * 1000
  const backups = sys && sys.backups

  const owner = user && user.role === 'owner'
  const sections = SECTIONS.filter((x) => !x.owner || owner)
  const current = sections.find((x) => x.id === section) || sections[0]
  const open = (sec, item) => {
    setQuery('')
    go(`/settings/${sec}`)
    setFocus({ item, n: Date.now() })
    if (item) setTimeout(() => {
      const el = document.getElementById(`set-${item}`)
      if (!el) return
      el.scrollIntoView({ behavior: 'smooth', block: 'center' })
      el.classList.remove('flash'); void el.offsetWidth; el.classList.add('flash')
      setTimeout(() => el.classList.remove('flash'), 1700)
      el.querySelector('input:not([type=hidden])')?.focus({ preventScroll: true })
    }, 150)
  }
  const q = query.trim().toLowerCase()
  const hits = q ? SEARCH.filter((h) => (!h.owner || owner) && (h.label + ' ' + h.words).toLowerCase().includes(q)).slice(0, 8) : []

  const alertsCard = (
      <section className="card pad">
        <h2>Alerts on your phone</h2>
        <p className="muted">When something serious happens, Warden sends you a Telegram message, even if this page is closed. It takes about two minutes to set up.</p>
        <ol className="steps">
          <li>In Telegram, open <strong>@BotFather</strong>, send <code>/newbot</code>, and follow the questions. It gives you a long <strong>token</strong>.</li>
          <li>Paste the token below.</li>
          <li>Open your new bot in Telegram, press <strong>Start</strong> and send it any message.</li>
          <li>Press <strong>Find my chat</strong>, then <strong>Save</strong>, then <strong>Send a test message</strong>.</li>
        </ol>

        <label className="field" id="set-telegram">
          <span>Bot token {cfg && cfg.telegram_token_set && <em className="ok-tag">saved</em>}</span>
          <input type="password" autoComplete="off" value={token} onChange={(e) => setToken(e.target.value)}
                 placeholder={cfg && cfg.telegram_token_set ? 'Saved — paste a new one only to replace it' : '123456789:AA…'} />
        </label>
        <div className="row wrap">
          <label className="field grow">
            <span>Chat</span>
            <input value={chat} onChange={(e) => setChat(e.target.value)} placeholder="Filled in by “Find my chat”" />
          </label>
          <button className="btn outline align-end" disabled={busy === 'find'} onClick={find}>{busy === 'find' ? 'Looking…' : 'Find my chat'}</button>
        </div>

        <fieldset className="choice" id="set-level">
          <legend>What should reach your phone?</legend>
          <label><input type="radio" name="lvl" checked={level === 'high'} onChange={() => setLevel('high')} /> Only urgent things <span className="muted">(recommended)</span></label>
          <label><input type="radio" name="lvl" checked={level === 'medium'} onChange={() => setLevel('medium')} /> Urgent and medium things</label>
        </fieldset>
        <label className="check"><input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} /> Phone alerts are on</label>

        <div className="row wrap">
          <button className="btn primary" disabled={busy === 'save'} onClick={save}>Save</button>
          <button className="btn outline" disabled={busy === 'test'} onClick={test}>{busy === 'test' ? 'Sending…' : 'Send a test message'}</button>
        </div>
        <Status s={msg} />
        <p className="muted small">Your token is stored only on this computer and is never shown again after saving.</p>
      </section>
  )
  const computerCard = (
      <section className="card pad">
        <h2>This computer</h2>
        <ul className="plain">
          <li className="row between" id="set-collector"><span>Live collector</span>
            {collectors.length === 0
              ? <span className="pill-note warn">Not connected</span>
              : collectors.map((c) => <span key={c.host} className={`pill-note ${fresh(c.last_seen) ? 'ok' : 'warn'}`}>{c.host}: {fresh(c.last_seen) ? 'watching live' : `last seen ${timeAgo(c.last_seen)}`}</span>)}
          </li>
          <li className="row between" id="set-backup"><span>Automatic backup</span>
            <span className={`pill-note ${backups && backups.count ? 'ok' : 'warn'}`}>
              {backups ? (backups.count ? `${backups.count} saved · latest ${backups.last_hours_ago < 1 ? 'less than an hour' : Math.round(backups.last_hours_ago) + ' h'} ago` : 'None yet') : '…'}
            </span>
          </li>
          {user && <UpdatesRow owner={owner} />}
        </ul>
        {collectors.length === 0 && <p className="muted small">To watch this computer live and start Warden automatically, double-click <code>Install-Warden.bat</code>.</p>}
        {collectors.some((c) => !fresh(c.last_seen)) && <p className="muted small">The live collector stopped sending. Restarting the computer starts it again.</p>}
      </section>
  )

  return (
    <main className="page settings-page">
      <h1>Settings</h1>
      <div className="settings-layout">
        <nav className="settings-nav" aria-label="Settings sections">
          <div className="settings-search">
            <Icon.search />
            <input type="search" placeholder="Search settings" value={query} onChange={(e) => setQuery(e.target.value)}
                   aria-label="Search settings" onKeyDown={(e) => { if (e.key === 'Enter' && hits[0]) open(hits[0].sec, hits[0].item) }} />
          </div>
          {q ? (
            <ul className="settings-hits" role="listbox">
              {hits.length === 0 && <li className="muted small pad-s">Nothing found for “{query}”.</li>}
              {hits.map((h) => (
                <li key={h.label}><button onClick={() => open(h.sec, h.item)}>
                  <strong>{h.label}</strong><span className="muted small">{SECTIONS.find((x) => x.id === h.sec)?.label}</span>
                </button></li>
              ))}
            </ul>
          ) : (
            <ul className="settings-menu">
              {sections.map((x) => (
                <li key={x.id}><button className={x.id === current.id ? 'active' : ''} aria-current={x.id === current.id ? 'page' : undefined}
                                       onClick={() => { go(`/settings/${x.id}`); setFocus(null) }}>
                  <span>{x.label}</span><span className="muted small">{x.hint}</span>
                </button></li>
              ))}
            </ul>
          )}
        </nav>
        <div className="settings-body">
          {current.id === 'account' && user && <><AccountCard me={user} focus={focus} /><TwoStepCard canTurnOff={!remote} /></>}
          {current.id === 'team' && owner && <TeamCard />}
          {current.id === 'people' && owner && <PeopleCard me={user} focus={focus} />}
          {current.id === 'alerts' && alertsCard}
          {current.id === 'ai' && user && <AiCard canEdit={user.role !== 'viewer'} />}
          {current.id === 'computer' && computerCard}
          {current.id === 'devices' && owner && <OtherComputersCard />}
          {current.id === 'activity' && owner && <ActivityCard />}
        </div>
      </div>
    </main>
  )
}
