import { useEffect, useState } from 'react'
import { useLiveTick } from '../live.js'
import { api } from '../api.js'
import { Icon, fmt, timeAgo, ConfirmDialog } from '../ui.jsx'

const TYPES = [
  { id: 'windows', label: 'Windows computer', hint: 'The events.json file made by Collect-WindowsEvents.ps1 -OutFile events.json' },
  { id: 'wazuh', label: 'Wazuh alerts', hint: 'alerts.json from the Wazuh manager (/var/ossec/logs/alerts/alerts.json), one alert per line' },
  { id: 'cloudtrail', label: 'AWS CloudTrail', hint: 'JSON file with a "Records" list (as CloudTrail writes to S3, unzipped)' },
  { id: 'vpc_flow', label: 'AWS VPC Flow Logs', hint: 'Text file, one flow record per line (default v2 format)' },
  { id: 'gcp_audit', label: 'GCP Audit Logs', hint: 'JSON list of log entries exported from Cloud Logging' },
  { id: 'auth', label: 'App sign-in logs', hint: 'JSON list: {"ts","event","user","ip","user_agent","app","mfa"}' },
  { id: 'google_workspace', label: 'Google Workspace login audit', hint: 'JSON from the Reports API (activities.list, applicationName=login): {"items": [...]}' },
  { id: 'microsoft365', label: 'Microsoft 365 audit records', hint: 'JSON list of records from the Office 365 Management Activity API (Audit.AzureActiveDirectory / Audit.Exchange)' },
]

function EmailProvider({ id, name, st, onChange, children }) {
  const [busy, setBusy] = useState('')
  const [ask, setAsk] = useState(false)
  const [msg, setMsg] = useState(null)
  const run = async (what, fn) => { setBusy(what); setMsg(null); try { await fn() } catch (e) { setMsg(e.message) } setBusy('') }
  if (!st) return null
  return (
    <div className="card stack email-provider">
      <div className="row between wrap">
        <h3 style={{ margin: 0 }}>{name}</h3>
        <span className={`pill ${st.connected ? 'ok' : 'muted-pill'}`}>{st.connected ? 'Connected' : 'Not connected'}</span>
      </div>
      {st.connected ? (
        <>
          <p className="body">{st.label ? <>Watching <strong>{st.label}</strong>. </> : null}
            {st.last_sync ? `Last checked ${timeAgo(st.last_sync)} · ${fmt(st.events)} events so far.` : 'Reading the first events now…'}</p>
          {st.last_error && <p className="status-line bad"><Icon.warn /> <span>{st.last_error}</span></p>}
          {id === 'microsoft' && !st.events && <p className="muted small">Microsoft can take up to 12 hours to deliver the first events after connecting.</p>}
          <div className="row wrap">
            <button className="btn outline" disabled={!!busy} onClick={() => run('sync', async () => onChange(await api.emailSync()))}>{busy === 'sync' ? 'Checking…' : 'Check now'}</button>
            <button className="link-btn danger-link" onClick={() => setAsk(true)}>Disconnect</button>
          </div>
        </>
      ) : children(run, busy)}
      {msg && <p className="status-line bad" role="alert"><Icon.warn /> <span>{msg}</span></p>}
      {ask && <ConfirmDialog title={`Disconnect ${name}?`} body="Warden stops reading new events from it and forgets the saved access. Incidents already found stay."
                             confirmLabel="Disconnect" onConfirm={() => { setAsk(false); run('off', async () => onChange(await api.emailDisconnect(id))) }} onCancel={() => setAsk(false)} />}
    </div>
  )
}

function EmailAccounts() {
  const [st, setSt] = useState(null)
  const [err, setErr] = useState(null)
  const [g, setG] = useState({ id: '', secret: '' })
  const [m, setM] = useState({ tenant: '', id: '', secret: '' })
  const params = new URLSearchParams(window.location.search)
  const [notice] = useState(params.get('email') === 'google' ? { ok: true, text: 'Google Workspace is connected. Warden is reading the last two days of sign-ins.' }
    : params.get('email_error') ? { ok: false, text: params.get('email_error') } : null)
  const load = () => api.emailStatus().then(setSt).catch((e) => setErr(e.message))
  useEffect(() => { load(); const t = setInterval(load, 15000); return () => clearInterval(t) }, [])
  if (err) return <div className="card"><p className="body">{/only the owner/i.test(err) ? 'Only the owner can connect email accounts.' : err}</p></div>
  if (!st) return <div className="card"><p className="muted">Loading…</p></div>
  return (
    <div className="stack">
      <p className="body">Most break-ins at small companies start with an email account: a guessed or phished password, then mail quietly forwarded to the attacker. Warden reads the sign-in and mailbox security records (read-only) and warns you.</p>
      {notice && <p className={`status-line ${notice.ok ? 'ok' : 'bad'}`} role="status">{notice.ok ? <Icon.check size={16} /> : <Icon.warn />} <span>{notice.text}</span></p>}

      <EmailProvider id="google" name="Google Workspace" st={st.google} onChange={(s) => setSt((x) => ({ ...x, ...s }))}>
        {(run, busy) => (
          <form className="stack" onSubmit={(e) => { e.preventDefault(); run('go', async () => { const r = await api.googleStart(g.id, g.secret); window.location.href = r.auth_url }) }}>
            <p className="muted small">About 10 minutes, once. You need a Workspace administrator account (super admin, or an admin allowed to see reports).</p>
            <ol className="steps">
              <li>Open <strong>console.cloud.google.com</strong> signed in as that admin and create a project (for example “Warden”).</li>
              <li><strong>APIs &amp; Services → Library</strong>: search for <strong>Admin SDK API</strong> and press <strong>Enable</strong>.</li>
              <li><strong>OAuth consent screen</strong> (Google Auth Platform): choose <strong>Internal</strong>, name it “Warden”, save.</li>
              <li><strong>Clients → Create client</strong>: type <strong>Desktop app</strong>. Copy the <strong>Client ID</strong> and <strong>Client secret</strong>.</li>
              <li>Paste them below and press <strong>Sign in with Google</strong>. Allow read-only access to audit reports.</li>
            </ol>
            <div className="grid2">
              <label className="field"><span>Client ID</span><input value={g.id} onChange={(e) => setG({ ...g, id: e.target.value })} placeholder="1234-abc.apps.googleusercontent.com" required /></label>
              <label className="field"><span>Client secret</span><input type="password" autoComplete="off" value={g.secret} onChange={(e) => setG({ ...g, secret: e.target.value })} placeholder="GOCSPX-…" required /></label>
            </div>
            <div><button className="btn primary" disabled={!!busy}>{busy === 'go' ? 'Opening Google…' : 'Sign in with Google'}</button></div>
            <p className="muted small">Warden can only read sign-in audit reports. It can&rsquo;t read anyone&rsquo;s mail or change anything. The secret is stored encrypted on this computer.</p>
          </form>
        )}
      </EmailProvider>

      <EmailProvider id="microsoft" name="Microsoft 365" st={st.microsoft} onChange={(s) => setSt((x) => ({ ...x, ...s }))}>
        {(run, busy) => (
          <form className="stack" onSubmit={(e) => { e.preventDefault(); run('go', async () => { setSt(await api.microsoftConnect(m.tenant, m.id, m.secret)); setM({ tenant: '', id: '', secret: '' }) }) }}>
            <p className="muted small">About 10 minutes, once. You need a Microsoft 365 global administrator.</p>
            <ol className="steps">
              <li>Check auditing is on: <strong>purview.microsoft.com → Audit</strong>. If you see “Start recording user and admin activity”, press it.</li>
              <li><strong>entra.microsoft.com → App registrations → New registration</strong>: name “Warden”, “this organizational directory only”, Register.</li>
              <li><strong>API permissions → Add a permission → Office 365 Management APIs → Application permissions → ActivityFeed.Read</strong>, then <strong>Grant admin consent</strong>.</li>
              <li><strong>Certificates &amp; secrets → New client secret</strong>: copy its <strong>Value</strong> (it is shown only once).</li>
              <li>From <strong>Overview</strong>, copy the <strong>Application (client) ID</strong> and <strong>Directory (tenant) ID</strong>. Paste all three below.</li>
            </ol>
            <div className="grid2">
              <label className="field"><span>Directory (tenant) ID</span><input value={m.tenant} onChange={(e) => setM({ ...m, tenant: e.target.value })} placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" required /></label>
              <label className="field"><span>Application (client) ID</span><input value={m.id} onChange={(e) => setM({ ...m, id: e.target.value })} placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" required /></label>
              <label className="field"><span>Client secret value</span><input type="password" autoComplete="off" value={m.secret} onChange={(e) => setM({ ...m, secret: e.target.value })} required /></label>
            </div>
            <div><button className="btn primary" disabled={!!busy}>{busy === 'go' ? 'Connecting…' : 'Connect Microsoft 365'}</button></div>
            <p className="muted small">The app may only read the audit feed. Warden can&rsquo;t read mail or change anything. The secret is stored encrypted on this computer.</p>
          </form>
        )}
      </EmailProvider>
    </div>
  )
}

function Copy({ text }) {
  const [done, setDone] = useState(false)
  return (
    <div className="code-box">
      <pre>{text}</pre>
      <button className="btn soft small-btn" onClick={() => { navigator.clipboard?.writeText(text); setDone(true); setTimeout(() => setDone(false), 1500) }}>
        {done ? 'Copied' : 'Copy'}
      </button>
    </div>
  )
}

export default function Sources({ initialTab }) {
  const [sources, setSources] = useState(null)
  const [error, setError] = useState(null)
  const fromEmail = /[?&]email(_error)?=/.test(window.location.search)
  const [tab, setTab] = useState(initialTab || (fromEmail ? 'email' : 'windows'))
  const [type, setType] = useState('cloudtrail')
  const [file, setFile] = useState(null)
  const [status, setStatus] = useState(null)
  const [busy, setBusy] = useState(false)
  const [cleared, setCleared] = useState(null)

  const load = () => api.sources().then(setSources).catch(setError)
  const tick = useLiveTick()
  useEffect(() => { load() }, [tick])
  useEffect(() => { if (initialTab) setTab(initialTab) }, [initialTab])

  const upload = async (e) => {
    e.preventDefault()
    if (!file) { setStatus({ ok: false, text: 'Choose a file first.' }); return }
    setBusy(true)
    setStatus({ ok: true, text: 'Reading and analyzing…' })
    try {
      const text = await file.text()
      const r = await api.ingest(type, text)
      setStatus({ ok: true, text: `Done — ${fmt(r.received)} events read, ${fmt(r.stored)} new${r.duplicates ? `, ${fmt(r.duplicates)} already seen` : ''}.${r.analysis ? ` Warden now has ${r.analysis.incidents} incident(s).` : ''}` })
      load()
    } catch (err) {
      setStatus({ ok: false, text: err.status === 402 ? `Plan limit: ${err.message}` : `Couldn't read this file: ${err.message}` })
    } finally { setBusy(false) }
  }

  const origin = window.location.origin
  return (
    <main className="page narrow-wide">
      <section className="stack-sm">
        <h1>Sources</h1>
        <p className="lead">Where Warden reads your activity from. Warden only reads — it never changes anything in your accounts without your OK.</p>
      </section>

      <section className="card list" aria-label="Connected sources">
        {error && <div className="list-row error">{error.message}</div>}
        {sources && sources.length === 0 && <div className="list-row muted">No sources yet. Connect one below.</div>}
        {sources?.map((s) => (
          <div key={s.source + s.source_type} className="list-row">
            <span className="row-icon green"><Icon.check size={20} /></span>
            <span className="list-text"><strong>{s.label}</strong><span className="muted small">{s.source} · {fmt(s.events)} events · latest {timeAgo(s.last_seen)}</span></span>
            {s.example ? <span className="pill sev-fp">Example data</span> : <span className="status-ok"><span className="dot" />Working</span>}
          </div>
        ))}
      </section>

      {sources?.some((s) => s.example) && (
        <section className="card tip row between wrap">
          <p className="body">Done exploring? Remove the example company (Acme) so you only see your own computer and accounts.</p>
          <button className="btn outline" onClick={async () => {
            if (!window.confirm('Remove all example data? Your own data stays.')) return
            try { const r = await api.clearDemo(); setCleared(`Removed ${r.events_removed} example events and ${r.incidents_removed} example incidents. Only your own data is left.`); load() }
            catch (e) { setCleared(`Couldn't remove the example data: ${e.message}`) }
          }}>Remove example data</button>
        </section>
      )}
      {cleared && <div className="card tip" role="status"><p className="body">{cleared}</p></div>}

      <section id="connect" className="stack">
        <h2>Connect a new source</h2>
        <div className="tabs" role="tablist">
          {[['windows', 'This Windows computer'], ['email', 'Email accounts'], ['wazuh', 'Wazuh'], ['upload', 'Upload a log file'], ['aws', 'Connect AWS'], ['api', 'Send from your app']].map(([id, label]) => (
            <button key={id} role="tab" aria-selected={tab === id} className={`tab ${tab === id ? 'active' : ''}`} onClick={() => setTab(id)}>{label}</button>
          ))}
        </div>

        {tab === 'windows' && (
          <div className="card stack">
            <p className="body">Warden watches this computer live: sign-ins, wrong passwords, new accounts, new background programs. It only reads the Windows security log.</p>
            <ol className="steps">
              <li><strong>Check it is on:</strong> Settings → This computer should say <em>watching live</em>.</li>
              <li><strong>If it isn&rsquo;t:</strong> installed with Warden-Setup.exe? Run the installer again. Using the folder version? Double-click <code>Install-Warden.bat</code> and click <em>Yes</em> when Windows asks.</li>
              <li><strong>Other computers</strong> (a colleague&rsquo;s laptop, a Linux server): Settings → Other computers.</li>
            </ol>
            <p className="muted small">Want to see it react? Lock the screen (Windows key + L), type a wrong password a few times, then sign in. It shows up here within seconds.</p>
          </div>
        )}

        {tab === 'email' && <EmailAccounts />}

        {tab === 'wazuh' && (
          <div className="card stack">
            <p className="body">Already using Wazuh? Warden can read its alerts and turn them into a few clear incidents.</p>
            <ol className="steps">
              <li><strong>Quickest:</strong> copy <code>/var/ossec/logs/alerts/alerts.json</code> from the Wazuh manager and upload it in the <em>Upload a log file</em> tab (type: Wazuh alerts).</li>
              <li><strong>Automatic:</strong> let Warden read the Wazuh indexer directly:</li>
            </ol>
            <Copy text={'python -m warden.cli pull-wazuh --tenant demo --url https://localhost:9200 --user admin --password <password> --insecure'} />
            <p className="muted small"><code>--insecure</code> accepts the self-signed certificate of a fresh Wazuh install; use it only for a Wazuh on your own computer or network.</p>
          </div>
        )}

        {tab === 'upload' && (
          <form className="card stack" onSubmit={upload}>
            <p className="body">The quickest way to try Warden with your own data: download a log file from your cloud console and drop it here.</p>
            <div className="stack-xs">
              <label htmlFor="type" className="strong">What kind of log is it?</label>
              <select id="type" className="input" value={type} onChange={(e) => setType(e.target.value)}>
                {TYPES.map((t) => <option key={t.id} value={t.id}>{t.label}</option>)}
              </select>
              <span className="muted small">{TYPES.find((t) => t.id === type).hint}</span>
            </div>
            <div className="stack-xs">
              <label htmlFor="file" className="strong">Log file</label>
              <input id="file" type="file" className="input file" accept=".json,.txt,.log" onChange={(e) => setFile(e.target.files[0])} />
            </div>
            <div className="row wrap">
              <button className="btn primary" type="submit" disabled={busy}>{busy ? 'Analyzing…' : 'Upload and analyze'}</button>
              {status && <span className={status.ok ? 'muted' : 'warn-text'} role="status">{status.text}</span>}
            </div>
          </form>
        )}

        {tab === 'aws' && (
          <div className="card stack">
            <p className="body">Warden reads your CloudTrail logs through a <strong>read-only</strong> role. It can't change, delete or see your passwords.</p>
            <ol className="steps">
              <li><strong>Create the read-only role.</strong> In the AWS console open IAM → Roles → Create role, choose “Another AWS account”, tick “Require external ID”, and paste the permissions from <code>iam/warden-readonly-role.json</code> in the Warden folder.</li>
              <li><strong>Find your CloudTrail bucket.</strong> CloudTrail → Trails → the S3 bucket name shown next to your trail.</li>
              <li><strong>Run this command</strong> in the Warden folder (replace the three values):</li>
            </ol>
            <Copy text={'python -m warden.cli pull-aws --tenant demo ^\n  --role-arn arn:aws:iam::<ACCOUNT_ID>:role/WardenReadOnly ^\n  --external-id <YOUR_EXTERNAL_ID> ^\n  --bucket <YOUR_CLOUDTRAIL_BUCKET>'} />
            <p className="muted small">Needs <code>pip install boto3</code>. Run it on a schedule (for example every 15 minutes with Task Scheduler) to keep Warden up to date.</p>
          </div>
        )}

        {tab === 'api' && (
          <div className="card stack">
            <p className="body">Send sign-in events from your own app as they happen. Each request is analyzed right away.</p>
            <Copy text={`curl -X POST ${origin}/api/v1/ingest/auth \\\n  -H "Content-Type: application/json" \\\n  -H "X-API-Key: <your key>" \\\n  -d '[{"ts":"2026-11-18T09:00:00Z","event":"login_failure","user":"sara@acme.io","ip":"203.0.113.7","app":"web"}]'`} />
            <p className="muted small">Other endpoints: <code>/api/v1/ingest/cloudtrail</code>, <code>/vpc_flow</code>, <code>/gcp_audit</code>. Create an API key with <code>python -m warden.cli create-tenant</code>. Full list at <a href="/docs">/docs</a>.</p>
          </div>
        )}
      </section>
    </main>
  )
}
