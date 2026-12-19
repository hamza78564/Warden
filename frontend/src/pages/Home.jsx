import { useEffect, useState } from 'react'
import { useLiveTick } from '../live.js'
import { api, download } from '../api.js'
import { Link } from '../App.jsx'
import { Icon, SeverityPill, SOURCE, fmt, timeAgo } from '../ui.jsx'
import { ScoreRing, officeScore } from './Health.jsx'

function greeting() {
  const h = new Date().getHours()
  return h < 12 ? 'Good morning' : h < 18 ? 'Good afternoon' : 'Good evening'
}

// "Hamza Talep" -> "Hamza"; but "The Goat" or "Dr Lee" stay whole (a first word that short is not a name)
function callName(user, fallback) {
  const name = ((user && user.name) || '').trim()
  if (!name) return fallback
  const first = name.split(/\s+/)[0]
  return first.length <= 3 || /^(the|mr|mrs|ms|dr)\.?$/i.test(first) ? name : first
}

export default function Home({ go, user }) {
  const [data, setData] = useState(null)
  const [error, setError] = useState(null)
  const [busy, setBusy] = useState(false)

  const tick = useLiveTick()
  const [health, setHealth] = useState([])
  const [hiddenLookback, setHiddenLookback] = useState(() => {
    try { return JSON.parse(localStorage.getItem('warden_lookback_seen') || '[]') } catch { return [] }
  })
  const hideLookback = (k) => {
    const next = [...hiddenLookback, k]
    setHiddenLookback(next)
    try { localStorage.setItem('warden_lookback_seen', JSON.stringify(next)) } catch { /* private mode */ }
  }
  const load = () => {
    api.computerHealth().then((h) => setHealth(h.computers || [])).catch(() => {})
    return api.summary().then(setData).catch(setError)
  }
  useEffect(() => { load() }, [tick])

  const demo = async () => {
    setBusy(true)
    try { await api.loadDemo(); await load() } catch (e) { setError(e) } finally { setBusy(false) }
  }

  if (error) return <main className="page"><div className="card error">Couldn't load your summary: {error.message}</div></main>
  if (!data) return <main className="page"><p className="muted">Loading…</p></main>

  const empty = data.events_received === 0 && data.needs_you.length === 0
  if (empty) {
    return (
      <main className="page narrow">
        <h1>Welcome to Warden</h1>
        <p className="lead">Connect a log source and Warden will start watching it. It reads only — it never changes anything without your OK.</p>
        <div className="card stack">
          <h2>1. Connect AWS (read-only)</h2>
          <p className="muted">Upload a log file or connect AWS with a read-only role.</p>
          <Link to="/sources/connect" go={go} className="btn outline-accent">Connect a source</Link>
          <h2>2. Or try it with example data</h2>
          <button className="btn primary" onClick={demo} disabled={busy}>{busy ? 'Analyzing…' : 'Load example data'}</button>
        </div>
      </main>
    )
  }

  const need = data.needs_decision
  const headline = need === 0
    ? 'Nothing needs your decision today.'
    : need === 1 ? 'Just one thing needs your decision today.' : `${need} things need your decision today.`

  return (
    <main className="page">
      <section className="stack-sm">
        {data.as_of && <p className="muted small">Latest activity {timeAgo(data.as_of)}</p>}
        <h1>{greeting()}, {callName(user, data.tenant.name)}. {headline}</h1>
        <p className="lead">Warden reviewed everything that happened in your accounts in the last {data.period_hours} hours and handled the rest on its own. We'll explain everything in plain language.</p>
      </section>

      <section className="card stats" aria-label="What Warden did">
        <div className="stat"><span className="stat-label">Events received</span><span className="stat-num">{fmt(data.events_received)}</span><span className="stat-sub">in the last {data.period_hours} hours, from {data.sources_connected} source{data.sources_connected === 1 ? '' : 's'}</span></div>
        <div className="stat divider"><span className="stat-label">Grouped into incidents</span><span className="stat-num">{fmt(data.incidents)}</span><span className="stat-sub">{data.handled_automatically} were safe and closed automatically</span></div>
        <div className={`stat ${need ? 'stat-attention' : 'divider'}`}><span className="stat-label">Need your decision</span><span className="stat-num">{need}</span><span className="stat-sub">{need ? 'takes about 2 minutes' : 'all clear'}</span></div>
      </section>

      {(data.lookback || []).filter((l) => !hiddenLookback.includes(l.source + l.at)).map((l) => (
        <section key={l.source} className="card lookback stack-sm" aria-label={`First check of ${l.host}`}>
          <div className="row between wrap">
            <h2>First check of {l.host}</h2>
            <button className="btn outline" onClick={() => hideLookback(l.source + l.at)}>Got it</button>
          </div>
          {(() => {
            const pc = health.find((h) => h.host === l.host)
            return (
              <p className="body">
                Warden looked back over this computer's last 30 days (as far as Windows kept its records)
                {l.total === 0 ? ' and found nothing worrying. ' : ` and found ${l.total} thing${l.total === 1 ? '' : 's'} from before it was watching${l.serious ? `, ${l.serious} worth a look` : ''}. `}
                {pc && pc.score != null && <>Its health score is <Link to={`/health/pc-${encodeURIComponent(pc.host)}`} go={go} className="link">{pc.score}/100</Link>.</>}
              </p>
            )
          })()}
          {l.items.length > 0 && (
            <div className="list lookback-list">
              {l.items.map((i) => (
                <Link key={i.id} to={`/incidents/${i.id}`} go={go} className="list-row">
                  <SeverityPill severity={i.severity} />
                  <span className="list-text"><strong>{i.title}</strong><span className="muted small">{timeAgo(i.updated_at)}</span></span>
                  <Icon.arrow />
                </Link>
              ))}
            </div>
          )}
          {l.total > l.items.length && <Link to="/incidents" go={go} className="link">See all {l.total}</Link>}
        </section>
      ))}

      <div className="columns">
        <div className="main-col">
          <section className="stack">
            <h2>Needs your decision</h2>
            {data.needs_you.length === 0 && <div className="card muted">Nothing right now. Warden will notify you if that changes.</div>}
            {data.needs_you.map((i) => (
              <article key={i.id} className="card stack-sm">
                <div className="row"><SeverityPill severity={i.severity} /><span className="muted small">{timeAgo(i.updated_at)} · {SOURCE[i.source] || i.source}</span></div>
                <h3><Link to={`/incidents/${i.id}`} go={go} className="plain-link">{i.title}</Link></h3>
                <p className="body">{i.summary}</p>
                <div className="row wrap">
                  <Link to={`/incidents/${i.id}`} go={go} className="btn primary">Review and decide <Icon.arrow /></Link>
                  {i.suggestion && <span className="muted small">Warden suggests: {i.suggestion}</span>}
                </div>
              </article>
            ))}
          </section>

          <section className="stack">
            <div className="row between"><h2>Handled by Warden</h2><Link to="/incidents" go={go} className="link">View all</Link></div>
            <div className="card list">
              {data.handled.length === 0 && <div className="list-row muted">Nothing yet.</div>}
              {data.handled.map((i) => (
                <Link key={i.id} to={`/incidents/${i.id}`} go={go} className="list-row">
                  <span className={`row-icon ${i.status === 'watching' ? 'blue' : 'green'}`}>{i.status === 'watching' ? <Icon.clock /> : <Icon.check size={20} />}</span>
                  <span className="list-text"><strong>{i.title}</strong><span className="muted small">{(SEVERITY_TEXT[i.severity] || '')} — {i.summary.split('. ')[0]}</span></span>
                  <span className={`small ${i.status === 'watching' ? 'accent strong' : 'muted'}`}>{i.status === 'watching' ? 'Watching' : i.status === 'resolved' ? 'Resolved' : 'Closed'}</span>
                </Link>
              ))}
            </div>
          </section>
        </div>

        <aside className="side-col">
          {health.length > 0 && (
            <section className="card stack-sm" aria-label="Computer health">
              <h2 className="h-sm">{health.length > 1 ? `Office health · ${officeScore(health) ?? '–'}/100` : 'Computer health'}</h2>
              {health.map((pc) => (
                <Link key={pc.host} to={`/health/pc-${encodeURIComponent(pc.host)}`} go={go} className="hc-mini">
                  <ScoreRing score={pc.score} size={56} />
                  <span className="list-text"><strong>{pc.host}</strong>
                    <span className="muted small">{pc.to_fix === 0 ? 'All good' : `${pc.to_fix} thing${pc.to_fix === 1 ? '' : 's'} to fix`}</span></span>
                </Link>
              ))}
            </section>
          )}
          <section id="sources" className="card stack">
            <h2 className="h-sm">Connected sources</h2>
            {data.sources.map((s) => (
              <div key={s.source + s.source_type} className="row between">
                <span>{s.label}</span><span className="status-ok"><span className="dot" />Working</span>
              </div>
            ))}
            <Link to="/sources/connect" go={go} className="btn dashed">+ Connect a new source</Link>
          </section>
          {data.tip && (
            <section className="card tip stack-sm">
              <h2 className="h-sm">{data.tip.title}</h2>
              <p className="body small-body">{data.tip.text}</p>
              <Link to={`/incidents/${data.tip.incident}`} go={go} className="link">Show me how</Link>
            </section>
          )}
          <section id="report" className="card stack-sm">
            <h2 className="h-sm">Weekly report</h2>
            <p className="muted small-body">A ready-to-share summary for investors, customers or auditors — written without jargon.</p>
            <div className="row">
              <button className="btn outline grow" onClick={() => download('/api/v1/reports/weekly.pdf', 'warden-weekly.pdf').catch((e) => setError(e))}>Download PDF</button>
              <button className="btn outline grow" onClick={() => download('/api/v1/reports/weekly.md', 'warden-weekly.md').catch((e) => setError(e))}>Markdown</button>
            </div>
          </section>
        </aside>
      </div>
    </main>
  )
}

const SEVERITY_TEXT = { false_positive: 'False alarm', low: 'Low', medium: 'Medium', high: 'High', critical: 'Critical' }
