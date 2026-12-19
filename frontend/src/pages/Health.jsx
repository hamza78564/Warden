import { useEffect, useRef, useState } from 'react'
import { useLiveTick } from '../live.js'
import { api, download } from '../api.js'
import { ConfirmDialog, Icon, timeAgo } from '../ui.jsx'

const STATUS = {
  bad: { label: 'Fix this', cls: 'hc-bad' },
  warn: { label: 'Worth a look', cls: 'hc-warn' },
  unknown: { label: "Couldn't check", cls: 'hc-unknown' },
  good: { label: 'Good', cls: 'hc-good' },
  off: { label: 'Optional', cls: 'hc-optional' },
}

function CommandBox({ command, onCopied }) {
  const [copied, setCopied] = useState(false)
  const copy = () => {
    onCopied && onCopied()
    try { navigator.clipboard.writeText(command).then(() => { setCopied(true); setTimeout(() => setCopied(false), 2000) }).catch(() => {}) } catch { /* no clipboard */ }
  }
  return (
    <div className="hc-cmd">
      <code>{command}</code>
      <button className="btn outline" onClick={copy}>{copied ? 'Copied' : 'Copy'}</button>
    </div>
  )
}

export function scoreClass(score) {
  if (score == null) return 'hc-unknown'
  return score >= 80 ? 'hc-good' : score >= 50 ? 'hc-warn' : 'hc-bad'
}

export function ScoreRing({ score, size = 96 }) {
  const r = 42, c = 2 * Math.PI * r
  const part = score == null ? 0 : Math.max(0, Math.min(100, score)) / 100
  return (
    <div className={`hc-ring ${scoreClass(score)}`} style={{ width: size, height: size }} role="img" aria-label={score == null ? 'No score yet' : `Score ${score} out of 100`}>
      <svg viewBox="0 0 100 100" width={size} height={size} aria-hidden="true">
        <circle cx="50" cy="50" r={r} className="hc-ring-track" />
        <circle cx="50" cy="50" r={r} className="hc-ring-value" strokeDasharray={`${c * part} ${c}`} transform="rotate(-90 50 50)" />
      </svg>
      <span className="hc-ring-num">{score == null ? '–' : score}</span>
    </div>
  )
}

// A fix finished but the computer has not sent a new check since: the old result on screen is out of date.
// (For a few minutes only, in case the computer went off right after.)
const confirming = (j, checkedAt) => j.status === 'done' && j.finished_at && (!checkedAt || checkedAt < j.finished_at)
  && Date.now() - new Date(j.finished_at).getTime() < 3 * 60 * 1000
const JOB_TEXT = { queued: 'Waiting for the computer…', running: 'Fixing now…', done: 'Done', failed: 'Could not fix' }

function FixButtons({ c, host, jobs, onChanged }) {
  const [ask, setAsk] = useState(null)
  const [err, setErr] = useState('')
  // Finished fixes that the next check confirmed are history (kept in Settings → activity), not news: showing
  // "Done" next to a problem that came back later would only confuse.
  const mine = jobs.filter((j) => j.check === c.id && !(j.status === 'done' && !j.confirming && j.took !== false)
    && !(j.status !== 'queued' && j.status !== 'running' && Date.now() - new Date(j.finished_at || j.requested_at).getTime() > 60 * 60 * 1000))
    .slice(-3).reverse()
  const busy = (f) => mine.some((j) => j.fix === f.fix && j.param === f.param && (j.status === 'queued' || j.status === 'running' || j.confirming))
  const go = async (f) => {
    setAsk(null); setErr('')
    try { await api.healthFix(host, f.fix, f.param); onChanged() } catch (e) { setErr(e.message) }
  }
  return (
    <div className="hc-fixes stack-sm">
      <div className="row wrap">
        {c.fixes.map((f) => (
          <button key={f.fix + f.param} className="btn primary" disabled={busy(f)} onClick={() => setAsk(f)}>
            {busy(f) ? <><span className="hc-spinner light" aria-hidden="true" /> {mine.some((j) => j.confirming) ? 'Checking that it worked…' : `${f.label}…`}</> : <>Fix it: {f.label}</>}
          </button>
        ))}
      </div>
      {mine.map((j) => (
        <p key={j.id} className={`small hc-job ${j.status}`} role="status">
          {(j.status === 'queued' || j.status === 'running' || j.confirming) && <span className="hc-spinner" aria-hidden="true" />}
          <strong>{j.label}:</strong> {JOB_TEXT[j.status]}{j.result ? ` — ${j.result}` : ''}{j.confirming ? ' Checking the computer again…' : ''}{j.took === false ? ' But the next check still found this problem: try again, or use the steps above.' : ''} <span className="muted">· asked by {j.requested_by} {timeAgo(j.requested_at)}</span>
        </p>
      ))}
      {err && <p className="small hc-job failed">{err}</p>}
      {ask && (
        <ConfirmDialog title={`Fix ${host}: ${ask.label}?`} body={`${ask.what} Warden does it through its collector on that computer, and writes it in the activity log.`}
          confirmLabel={ask.label} danger={false} onConfirm={() => go(ask)} onCancel={() => setAsk(null)} />
      )}
    </div>
  )
}

function Check({ c, host, canEdit, onChanged, waiting, onWait, jobs = [], open, onToggle }) {
  const s = STATUS[c.status] || STATUS.unknown
  const backupConfirmed = c.id === 'backup' && c.status === 'good' && c.detail.startsWith('You told Warden')
  const confirm = (yes) => api.healthBackup(host, yes).then(onChanged)
  return (
    <div className={`hc-check ${s.cls}`}>
      <button className="hc-check-head" onClick={onToggle} aria-expanded={open}>
        <span className={`hc-dot ${s.cls}`} aria-hidden="true">{c.status === 'good' ? <Icon.check size={14} /> : c.status === 'unknown' ? '?' : c.status === 'off' ? '+' : '!'}</span>
        <span className="hc-check-title">{c.title}</span>
        <span className={`hc-tag ${s.cls}`}>{s.label}</span>
      </button>
      {open && (
        <div className="hc-check-body stack-sm">
          <p className="body">{c.detail}</p>
          {c.fix && c.status !== 'good' && (
            <div className="hc-fix"><strong>{c.status === 'off' ? 'How to turn it on' : 'How to fix'}</strong><p className="body">{c.fix}</p>
              {c.command && <CommandBox command={c.command} onCopied={c.id === 'sysmon' ? onWait : undefined} />}
              {c.id === 'sysmon' && waiting && (
                <p className="hc-waiting" role="status"><span className="hc-spinner" aria-hidden="true" />
                  Waiting for Sysmon… Run the command in PowerShell (as Administrator). This page updates by itself about a minute after it finishes.</p>
              )}
            </div>
          )}
          {c.fixes && canEdit && c.status !== 'good' && <FixButtons c={c} host={host} jobs={jobs} onChanged={onChanged} />}
          {c.id === 'backup' && canEdit && c.status === 'unknown' && (
            <div><button className="btn outline" onClick={() => confirm(true)}>I have a backup</button></div>
          )}
          {backupConfirmed && canEdit && (
            <div><button className="btn outline" onClick={() => confirm(false)}>Undo: I am not sure anymore</button></div>
          )}
        </div>
      )}
    </div>
  )
}

// "How is the office doing": one number for everyone, and the computer that needs help first.
export function officeScore(computers) {
  const scored = computers.filter((c) => c.score != null)
  if (!scored.length) return null
  return Math.round(scored.reduce((a, c) => a + c.score, 0) / scored.length)
}

function OfficeSummary({ computers, go }) {
  const score = officeScore(computers)
  const ranked = [...computers].filter((c) => c.score != null).sort((a, b) => a.score - b.score)
  const weakest = ranked[0]
  const stale = computers.filter((c) => c.stale)
  const issues = {}
  for (const pc of computers) for (const c of pc.checks) if (c.status === 'bad' || c.status === 'warn') (issues[c.title] = issues[c.title] || []).push(pc.host)
  const common = Object.entries(issues).sort((a, b) => b[1].length - a[1].length).filter(([, h]) => h.length > 1).slice(0, 3)
  return (
    <section className="card stack office">
      <div className="hc-head">
        <ScoreRing score={score} />
        <div className="stack-xs">
          <h2>Your office</h2>
          <span className="muted small">{computers.length} computers · average score</span>
          {weakest && <span className="body">Start with <button className="link-btn inline" onClick={() => go(`/health/pc-${encodeURIComponent(weakest.host)}`)}>{weakest.host}</button>: it scores lowest ({weakest.score}/100).</span>}
        </div>
      </div>
      <div className="office-grid">
        {ranked.map((pc) => (
          <button key={pc.host} onClick={() => go(`/health/pc-${encodeURIComponent(pc.host)}`)} className="office-pc">
            <ScoreRing score={pc.score} size={48} />
            <span className="list-text"><strong>{pc.host}</strong><span className="muted small">{pc.to_fix === 0 ? 'All good' : `${pc.to_fix} to fix`}{pc.stale ? ' · not checked lately' : ''}</span></span>
          </button>
        ))}
      </div>
      {common.length > 0 && (
        <p className="body small-body">On several computers: {common.map(([t, h]) => `${t} (${h.length})`).join(', ')}.</p>
      )}
      {stale.length > 0 && <p className="muted small">{stale.map((c) => c.host).join(', ')} {stale.length === 1 ? 'has' : 'have'} not reported for 2 days: switched off, or Warden stopped there?</p>}
    </section>
  )
}

// Email accounts: two-step sign-in and addresses found in data breaches (owner / admin)
function Accounts({ tick }) {
  const [v, setV] = useState(null)
  const [msg, setMsg] = useState('')
  const load = () => api.accounts().then(setV).catch(() => {})
  useEffect(() => { load() }, [tick])
  useEffect(() => {
    if (!v || !(v.result && v.result.running)) return
    const t = setInterval(load, 3000)
    return () => clearInterval(t)
  }, [v])
  if (!v) return null
  const r = v.result
  const running = r && r.running
  const check = () => { setMsg(''); api.accountsCheck().then(load).catch((e) => setMsg(e.message)) }
  const leaked = r ? Object.entries(r.leaked || {}) : []
  const has = r && r.providers && r.providers.length > 0
  return (
    <section className="card stack" aria-label="Email accounts">
      <div className="row between wrap">
        <div className="stack-xs">
          <h2>Email accounts</h2>
          <span className="muted small">Most break-ins at small companies start with a stolen email password.</span>
        </div>
        {v.connected.length > 0 && (
          <button className="btn outline" onClick={check} disabled={running}>
            {running ? <><span className="hc-spinner" aria-hidden="true" /> Checking…</> : 'Check now'}</button>
        )}
      </div>
      {v.connected.length === 0 && !has && (
        <p className="body">Connect Google Workspace or Microsoft 365 under <a href="/sources" className="link">Sources → Email</a>, and Warden shows who signs in without two-step sign-in.</p>
      )}
      {has && (
        <div className={`hc-check-inline ${r.without_2fa.length ? 'hc-warn' : 'hc-good'}`}>
          <span className={`hc-dot ${r.without_2fa.length ? 'hc-bad' : 'hc-good'}`} aria-hidden="true">{r.without_2fa.length ? '!' : <Icon.check size={14} />}</span>
          <div className="stack-xs">
            <strong>{r.users_total - r.without_2fa.length} of {r.users_total} people use two-step sign-in</strong>
            {r.without_2fa.length > 0 && <span className="body">Not yet: {r.without_2fa.slice(0, 12).join(', ')}{r.without_2fa.length > 12 ? ` and ${r.without_2fa.length - 12} more` : ''}.
              Ask them to turn it on ({r.provider_label} → account security), or require it for everyone in the admin console.</span>}
          </div>
        </div>
      )}
      {leaked.length > 0 && (
        <div className="hc-check-inline hc-bad">
          <span className="hc-dot hc-bad" aria-hidden="true">!</span>
          <div className="stack-xs">
            <strong>{leaked.length} address{leaked.length === 1 ? '' : 'es'} found in data breaches</strong>
            {leaked.slice(0, 10).map(([e, bs]) => (
              <span key={e} className="body">{e}: {bs.slice(0, 3).map((b) => `${b.name} (${(b.date || '').slice(0, 4)}${b.passwords ? ', passwords' : ''})`).join('; ')}{bs.length > 3 ? '…' : ''}</span>
            ))}
            <span className="body">If a breach included passwords, change that password everywhere it was used, and turn on two-step sign-in.</span>
          </div>
        </div>
      )}
      {r && (r.errors || []).map((e, i) => <p key={i} className="small hc-job failed">{e}</p>)}
      {r && r.checked_at && <span className="muted small">Last checked {timeAgo(r.checked_at)}. Warden checks again every 12 hours.</span>}
      {msg && <p className="small">{msg}</p>}
    </section>
  )
}

// Free leaked-password check (Pwned Passwords, k-anonymity) and links to check an email address on HIBP
function LeakCheck() {
  const [pw, setPw] = useState('')
  const [res, setRes] = useState(null)
  const [busy, setBusy] = useState(false)
  const check = async (e) => {
    e.preventDefault()
    if (!pw) return
    setBusy(true); setRes(null)
    try { setRes(await api.passwordCheck(pw)) } catch (err) { setRes({ error: err.message }) } finally { setBusy(false); setPw('') }
  }
  const out = { target: '_blank', rel: 'noopener noreferrer', className: 'btn outline' }
  return (
    <section className="card stack" aria-label="Leaked passwords">
      <div className="stack-xs">
        <h2>Leaked passwords</h2>
        <span className="muted small">Free. Passwords from old data breaches are the first ones attackers try.</span>
      </div>
      <form className="stack-sm" onSubmit={check}>
        <label className="field"><span>Is this password leaked?</span>
          <input type="password" value={pw} onChange={(e) => { setPw(e.target.value); setRes(null) }} autoComplete="off" placeholder="Type a password" /></label>
        <div className="row wrap">
          <button className="btn primary" disabled={!pw || busy}>{busy ? 'Checking…' : 'Check'}</button>
          <span className="muted small">The password is not saved and never leaves Warden: the checking service only gets the first 5 characters of a scrambled fingerprint of it.</span>
        </div>
      </form>
      {res && !res.error && !res.checked && <p className="small hc-job failed">Warden could not reach the checking service. Is this computer online?</p>}
      {res && res.error && <p className="small hc-job failed">{res.error}</p>}
      {res && res.checked && res.count > 0 && (
        <div className="hc-check-inline hc-bad"><span className="hc-dot hc-bad" aria-hidden="true">!</span>
          <div className="stack-xs"><strong>Leaked: this password appears {res.count.toLocaleString()} times in data breaches.</strong>
            <span className="body">Stop using it everywhere it is used, and turn on two-step sign-in for those accounts.</span></div></div>
      )}
      {res && res.checked && res.count === 0 && (
        <div className="hc-check-inline hc-good"><span className="hc-dot hc-good" aria-hidden="true"><Icon.check size={14} /></span>
          <div className="stack-xs"><strong>Not found in known breaches.</strong>
            <span className="body">Good. That alone does not make it strong: use a different password for each account.</span></div></div>
      )}
      <div className="stack-sm">
        <strong>Is an email address in a breach?</strong>
        <span className="body">Check it on Have I Been Pwned, the free service security teams use. Each person can check their own address and ask to be emailed if it shows up in a new breach.</span>
        <div className="row wrap">
          <a href="https://haveibeenpwned.com/" {...out}>Check an email address</a>
          <a href="https://haveibeenpwned.com/NotifyMe" {...out}>Get an email if it happens</a>
          <a href="https://haveibeenpwned.com/Dashboard#Domains" {...out}>Watch your company domain</a>
        </div>
        <span className="muted small">Watching your company's own domain (like @yourshop.com) is free for small companies.</span>
      </div>
    </section>
  )
}

export default function Health({ user, path, go }) {
  const [data, setData] = useState(null)
  const [error, setError] = useState(null)
  const tick = useLiveTick()
  const [waiting, setWaiting] = useState({})        // host -> true after "Copy" on the Sysmon command
  const [connected, setConnected] = useState([])     // hosts where Sysmon just came on while this page was open
  const seen = useRef({})
  const load = () => api.computerHealth().then((d) => {
    const now = {}
    for (const pc of d.computers) {
      const sm = pc.checks.find((c) => c.id === 'sysmon')
      now[pc.host] = sm ? sm.status : null
      const before = seen.current[pc.host]
      if (sm && sm.status === 'good' && before !== undefined && before !== 'good') {
        setConnected((h) => (h.includes(pc.host) ? h : [...h, pc.host]))
        setWaiting((w) => ({ ...w, [pc.host]: false }))
      }
    }
    seen.current = now
    setData(d)
  }).catch(setError)
  useEffect(() => { load() }, [tick])
  // One check open at a time (opening another closes the last). At first: the first one that needs fixing.
  const [openCheck, setOpenCheck] = useState({})
  const shownCheck = (pc) => openCheck[pc.host] !== undefined ? openCheck[pc.host] : (pc.checks.find((c) => c.status === 'bad') || {}).id
  const [asked, setAsked] = useState({})        // host -> checked_at when "Check again now" was pressed
  const recheck = (pc) => { setAsked((a) => ({ ...a, [pc.host]: pc.checked_at })); api.healthRecheck(pc.host).then(load).catch(setError) }
  const pendingFix = (data?.computers || []).some((pc) => pc.recheck_pending || asked[pc.host] === pc.checked_at
    || (pc.fix_jobs || []).some((j) => j.status === 'queued' || j.status === 'running' || confirming(j, pc.checked_at)))
  useEffect(() => {      // a fix is on its way: ask every 3 seconds until the computer answers
    if (!pendingFix) return
    const t = setInterval(load, 3000)
    return () => clearInterval(t)
  }, [pendingFix])
  useEffect(() => {      // while waiting, also ask every 5 seconds (the live updates may be slower)
    if (!Object.values(waiting).some(Boolean)) return
    const t = setInterval(load, 5000)
    const stop = setTimeout(() => setWaiting({}), 10 * 60 * 1000)
    return () => { clearInterval(t); clearTimeout(stop) }
  }, [waiting])
  const canEdit = user && (user.role === 'owner' || user.role === 'admin')
  const [pcOpen, setPcOpen] = useState(null)       // null: decide from the number of computers
  const [find, setFind] = useState('')

  if (error) return <main className="page"><div className="card error">Couldn't load the health check: {error.message}</div></main>
  if (!data) return <main className="page"><p className="muted">Loading…</p></main>

  const pcs = [...data.computers].sort((a, b) => (a.score ?? 101) - (b.score ?? 101))
  const sections = [
    ...(pcs.length > 1 ? [{ id: 'office', label: 'Your office', hint: `${pcs.length} computers · ${officeScore(pcs) ?? '–'}/100` }] : []),
    ...pcs.map((pc) => ({ id: `pc-${pc.host}`, label: pc.host, pc,
      hint: (pc.platform === 'linux' ? 'Linux · ' : '') + (pc.missing ? 'No health check yet' : pc.score == null ? 'Not checked yet'
        : `${pc.score}/100 · ${pc.to_fix === 0 ? 'all good' : `${pc.to_fix} to fix`}`) })),
    ...(canEdit ? [{ id: 'accounts', label: 'Email accounts', hint: 'Two-step sign-in' }] : []),
    { id: 'passwords', label: 'Leaked passwords', hint: 'Free check' },
    { id: 'readiness', label: 'Readiness report', hint: 'For insurance or customers' },
  ]
  const wanted = decodeURIComponent((path || '').replace(/^\/health\/?/, ''))
  // one computer: open on it; several: open on the office overview (it lists the weakest first)
  const current = sections.find((x) => x.id === wanted) || (pcs.length > 1 ? sections[0] : sections.find((x) => x.pc)) || sections[0]
  const pc = current.pc
  const needFix = pcs.filter((p) => p.to_fix > 0 || p.stale).length
  const open = pcOpen ?? pcs.length <= 5          // many computers: the list starts folded
  const item = (x) => (
    <li key={x.id} className={x.pc && pcs.length > 1 ? 'hc-indent' : ''}><button className={x.id === current.id ? 'active' : ''} aria-current={x.id === current.id ? 'page' : undefined}
                           onClick={() => go(`/health/${encodeURIComponent(x.id)}`)}>
      <span className="hc-nav-label">{x.pc && <span className={`hc-nav-dot ${scoreClass(x.pc.score)}`} aria-hidden="true" />}{x.label}</span>
      <span className="muted small">{x.hint}</span>
    </button></li>
  )

  return (
    <main className="page settings-page">
      <h1>Security health</h1>
      {connected.map((h) => (
        <div key={h} className="hc-success" role="status">
          <span className="hc-dot hc-good" aria-hidden="true"><Icon.check size={14} /></span>
          <div><strong>Sysmon is connected on {h}.</strong> Warden now sees much more of what programs do on this computer.</div>
          <button className="btn outline" onClick={() => setConnected((x) => x.filter((y) => y !== h))}>OK</button>
        </div>
      ))}
      <div className="settings-layout">
        <nav className="settings-nav" aria-label="Health sections">
          <ul className="settings-menu">
            {sections.filter((x) => !x.pc).slice(0, pcs.length > 1 ? 1 : 0).map(item)}
            {pcs.length > 1 && (
              <li className="hc-group">
                <button className="hc-group-head" aria-expanded={open} onClick={() => setPcOpen(!open)}>
                  <span className="hc-nav-label"><span className={`hc-chev ${open ? 'open' : ''}`} aria-hidden="true">›</span>Computers ({pcs.length})</span>
                  {needFix > 0 && <span className="muted small">{needFix} need attention</span>}
                </button>
              </li>
            )}
            {open && pcs.length > 6 && (
              <li className="hc-find"><div className="settings-search"><Icon.search />
                <input type="search" placeholder="Find a computer" value={find} onChange={(e) => setFind(e.target.value)} aria-label="Find a computer" /></div></li>
            )}
            {sections.filter((x) => x.pc && (pcs.length === 1 || (open ? x.label.toLowerCase().includes(find.trim().toLowerCase()) : x.id === current.id))).map(item)}
            {open && pcs.length > 6 && find && !pcs.some((pc) => pc.host.toLowerCase().includes(find.trim().toLowerCase())) && <li className="muted small pad-s">No computer called “{find}”.</li>}
            {sections.filter((x) => !x.pc).slice(pcs.length > 1 ? 1 : 0).map(item)}
          </ul>
        </nav>
        <div className="settings-body">
          {current.id === 'office' && <OfficeSummary computers={pcs} go={go} />}
          {current.id === 'accounts' && <Accounts tick={tick} />}
          {current.id === 'passwords' && <LeakCheck />}
          {current.id === 'readiness' && (
            <section className="card stack">
              <h2>Readiness report</h2>
              <p className="body">A ready-to-share answer to the questions cyber-insurance forms and customers ask: encryption, backups,
                updates, antivirus, Remote Desktop, two-step sign-in and monitoring, for every computer. What Warden could not check is
                marked Unknown, never guessed.</p>
              <div className="row wrap">
                <button className="btn primary" onClick={() => download('/api/v1/reports/readiness.pdf', 'warden-security-readiness.pdf').catch((e) => setError(e))}>Download PDF</button>
                <button className="btn outline" onClick={() => download('/api/v1/reports/readiness.md', 'warden-security-readiness.md').catch((e) => setError(e))}>Markdown</button>
              </div>
            </section>
          )}
          {data.computers.length === 0 && current.id !== 'accounts' && current.id !== 'passwords' && current.id !== 'readiness' && (
            <div className="card stack-sm">
              <h2 className="h-sm">No health check yet</h2>
              <p className="body">The first check arrives a minute after Warden's Windows collector starts. Restart Warden if you just updated it.</p>
            </div>
          )}
          {pc && pc.missing && (
            <section className="card stack">
              <div className="stack-xs">
                <h2>{pc.host}</h2>
                <span className="muted small">{pc.platform === 'linux' ? 'Linux' : 'Windows'} · sends security events{pc.last_event ? ` · latest ${timeAgo(pc.last_event)}` : ''}</span>
              </div>
              {pc.platform === 'linux' ? (
                <p className="body">This computer sends its security events to Warden, but no health check yet. Its Warden collector is an older
                  version. To update it: in Warden open <strong>Settings → Other computers</strong>, remove {pc.host}, add it again (Linux), and
                  run the new command on {pc.host}. The new collector also checks the firewall, updates, SSH, disk encryption and accounts
                  every 6 hours.</p>
              ) : (
                <p className="body">This computer sends its security events, but its first health check has not arrived. It comes a minute after
                  Warden's collector starts there; restarting that computer, or Warden on it, sends it.</p>
              )}
            </section>
          )}
          {pc && !pc.missing && (
            <section className="card stack">
              <div className="hc-head">
                <ScoreRing score={pc.score} />
                <div className="stack-xs">
                  <h2>{pc.host}</h2>
                  <span className="muted small">{pc.os ? `${pc.os} · ` : ''}checked {pc.checked_at ? timeAgo(pc.checked_at) : 'never'}</span>
                  <span className="body">{pc.to_fix === 0 ? 'Everything Warden can see looks good.' : `${pc.to_fix} thing${pc.to_fix === 1 ? '' : 's'} worth fixing.`}</span>
                  {pc.stale && <span className="hc-tag hc-warn">This check is old: is the computer off, or Warden's collector stopped?</span>}
                </div>
                <div className="hc-recheck">
                  {pc.recheck_pending || asked[pc.host] === pc.checked_at
                    ? <span className="hc-waiting" role="status"><span className="hc-spinner" aria-hidden="true" />Checking {pc.host} again… usually under a minute</span>
                    : <button className="btn outline" onClick={() => recheck(pc)}>Check again now</button>}
                </div>
              </div>
              <p className="muted small">{pc.platform === 'linux'
                ? 'Warden checks every 6 hours and only reads settings. Fixes are shown as commands to run in a terminal on that computer.'
                : 'Warden checks every 6 hours. It only reads settings, and changes something only when you press a Fix button.'}</p>
              <div className="hc-list">
                {pc.checks.map((c) => <Check key={pc.host + c.id} c={c} host={pc.host} canEdit={canEdit} onChanged={load}
                  open={shownCheck(pc) === c.id} onToggle={() => setOpenCheck((o) => ({ ...o, [pc.host]: shownCheck(pc) === c.id ? null : c.id }))}
                  waiting={!!waiting[pc.host]} onWait={() => setWaiting((w) => ({ ...w, [pc.host]: true }))} jobs={(pc.fix_jobs || []).map((j) => ({ ...j, confirming: confirming(j, pc.checked_at) }))} />)}
              </div>
              <p className="muted small">Checks Warden couldn't read, and optional extras, are not counted in the score.</p>
            </section>
          )}
        </div>
      </div>
    </main>
  )
}
