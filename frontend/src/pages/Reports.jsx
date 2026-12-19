import { useEffect, useState } from 'react'
import { api, download } from '../api.js'
import { Link } from '../App.jsx'
import { SeverityPill, timeAgo } from '../ui.jsx'

function Metric({ label, value, sub }) {
  return (
    <div className="stat">
      <span className="stat-label">{label}</span>
      <span className="stat-num">{value ?? '—'}</span>
      {sub && <span className="stat-sub">{sub}</span>}
    </div>
  )
}

export default function Reports({ go }) {
  const [k, setK] = useState(null)
  const [items, setItems] = useState([])
  const [msg, setMsg] = useState(null)
  const [noisy, setNoisy] = useState(null)
  useEffect(() => {
    api.kpis().then(setK).catch((e) => setMsg(e.message))
    api.noisyRules().then((r) => setNoisy(r.rules)).catch(() => {})
    api.incidents().then(setItems).catch(() => {})
  }, [])
  const get = (path, name) => download(path, name).catch((e) => setMsg(e.message))

  return (
    <main className="page narrow-wide">
      <section className="stack-sm">
        <h1>Reports</h1>
        <p className="lead">Plain-language summaries you can share with investors, customers or auditors.</p>
      </section>
      {msg && <div className="card error">{msg}</div>}

      <section className="card stack">
        <div className="row between wrap">
          <div className="stack-xs">
            <h2>Weekly security summary</h2>
            <span className="muted">The last 7 days: what happened, what Warden handled, what you decided.</span>
          </div>
          <div className="row">
            <button className="btn primary" onClick={() => get('/api/v1/reports/weekly.pdf', 'warden-weekly.pdf')}>Download PDF</button>
            <button className="btn outline" onClick={() => get('/api/v1/reports/weekly.md', 'warden-weekly.md')}>Markdown</button>
          </div>
        </div>
      </section>

      <section className="card stack">
        <div className="row between wrap">
          <div className="stack-xs">
            <h2>Security readiness</h2>
            <span className="muted">Answers to the questions insurance forms and customers ask (encryption, backups, updates, two-step sign-in…), from Warden's own checks. What it could not check is marked Unknown.</span>
          </div>
          <div className="row">
            <button className="btn primary" onClick={() => get('/api/v1/reports/readiness.pdf', 'warden-security-readiness.pdf')}>Download PDF</button>
            <button className="btn outline" onClick={() => get('/api/v1/reports/readiness.md', 'warden-security-readiness.md')}>Markdown</button>
          </div>
        </div>
      </section>

      {noisy && noisy.some((r) => r.false_alarms > 0 || r.incidents >= 3) && (
        <section className="card stack-sm">
          <h2>Rules that alerted the most</h2>
          <span className="muted">The last 30 days. If one keeps raising things that turn out to be nothing, open one of them, press "This is a false alarm", then "Help fix this rule".</span>
          <table className="fa-table">
            <thead><tr><th>Rule</th><th>Incidents</th><th>You called false alarm</th><th>Closed by Warden</th></tr></thead>
            <tbody>{noisy.map((r) => (
              <tr key={r.rule}><td><strong>{r.title || r.rule}</strong><div className="muted small">{r.rule}</div></td>
                <td>{r.incidents}</td><td>{r.false_alarms}</td><td>{r.closed_by_warden}</td></tr>))}</tbody>
          </table>
        </section>
      )}

      {k && (
        <section className="stack">
          <h2>How Warden is doing</h2>
          <div className="card stats">
            <Metric label="Alerts that needed no one" value={k.alert_reduction_pct != null ? `${k.alert_reduction_pct}%` : null} sub={`${k.alerts_total - k.alerts_needing_human} of ${k.alerts_total} · goal 80–90%`} />
            <Metric label="Time to first look" value={k.mtta_minutes != null ? `${k.mtta_minutes} min` : null} sub="from alert to you opening it" />
            <Metric label="Warden's accuracy" value={k.decision_accuracy_pct != null ? `${k.decision_accuracy_pct}%` : null} sub={k.feedback_count ? `based on ${k.feedback_count} of your answers` : 'mark incidents as real / false alarm to measure this'} />
          </div>
        </section>
      )}

      <section className="stack">
        <h2>Report for one incident</h2>
        <div className="card list">
          {items.length === 0 && <div className="list-row muted">No incidents yet.</div>}
          {items.map((i) => (
            <div key={i.id} className="list-row">
              <SeverityPill severity={i.severity} />
              <span className="list-text">
                <Link to={`/incidents/${i.id}`} go={go} className="plain-link"><strong>{i.title}</strong></Link>
                <span className="muted small">{timeAgo(i.updated_at)}</span>
              </span>
              <button className="btn outline" onClick={() => get(`/api/v1/incidents/${i.id}/report.pdf`, `warden-${i.id}.pdf`)}>PDF</button>
              <button className="btn outline" onClick={() => get(`/api/v1/incidents/${i.id}/report.md`, `warden-${i.id}.md`)}>MD</button>
            </div>
          ))}
        </div>
      </section>
    </main>
  )
}
