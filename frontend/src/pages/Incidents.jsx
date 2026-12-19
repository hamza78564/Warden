import { useEffect, useState } from 'react'
import { useLiveTick } from '../live.js'
import { api } from '../api.js'
import { Link } from '../App.jsx'
import { SeverityPill, ConfirmDialog, timeAgo } from '../ui.jsx'

const STATUS = { open: 'Needs a decision', watching: 'Watching', auto_closed: 'Closed by Warden', resolved: 'Resolved' }
const Trash = () => (
  <svg aria-hidden="true" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><path d="M4 7h16M10 11v6M14 11v6M6 7l1 12a2 2 0 002 2h6a2 2 0 002-2l1-12M9 7V4h6v3" /></svg>
)

const SERIOUS = ['high', 'critical']

export default function Incidents({ go, user }) {
  const [items, setItems] = useState(null)
  const [deleted, setDeleted] = useState([])
  const [tab, setTab] = useState('active')
  const [error, setError] = useState(null)
  const [msg, setMsg] = useState('')
  const [confirm, setConfirm] = useState(null)  // incident being deleted, or 'all'
  const load = () => { api.incidents().then(setItems).catch(setError); api.deletedIncidents().then(setDeleted).catch(() => {}) }
  const tick = useLiveTick()
  useEffect(() => { load() }, [tick])
  const canRestore = user && (user.role === 'owner' || user.role === 'admin')
  const restore = async (id) => {
    setMsg('')
    try { await api.restoreIncident(id); setMsg('Restored. It is back in your list.'); load() } catch (e) { setMsg(e.message) }
  }
  if (error) return <main className="page"><div className="card error">{error.message}</div></main>
  if (!items) return <main className="page"><p className="muted">Loading…</p></main>

  const remove = async (id, reason) => {
    setConfirm(null); setMsg('')
    try { await api.deleteIncident(id, reason); setItems((l) => l.filter((i) => i.id !== id)) } catch (e) { setMsg(e.message) }
    load()
  }
  const target = confirm && confirm !== 'all' ? items.find((i) => i.id === confirm) : null
  const clearClosed = async () => { setConfirm(null); await api.clearClosed().catch(() => {}); load() }
  const closed = items.filter((i) => i.status === 'auto_closed' || i.status === 'resolved').length

  return (
    <main className="page">
      <div className="row between wrap">
        <h1>All incidents</h1>
        {tab === 'active' && closed > 0 && <button className="btn outline" onClick={() => setConfirm('all')}>Clear closed ({closed})</button>}
      </div>
      <div className="tabs" role="tablist">
        <button role="tab" aria-selected={tab === 'active'} className={`tab ${tab === 'active' ? 'active' : ''}`} onClick={() => setTab('active')}>Active ({items.length})</button>
        <button role="tab" aria-selected={tab === 'deleted'} className={`tab ${tab === 'deleted' ? 'active' : ''}`} onClick={() => setTab('deleted')}>Deleted ({deleted.length})</button>
      </div>
      {msg && <p className="status-line" role="status">{msg}</p>}
      {tab === 'deleted' ? (
        <div className="card list">
          {deleted.length === 0 && <div className="list-row muted">Nothing was deleted.</div>}
          {deleted.map((d) => (
            <div key={d.id} className="list-item">
              <div className="list-row">
                {d.severity && <SeverityPill severity={d.severity} />}
                <span className="list-text"><strong>{d.title}</strong>
                  <span className="muted small">Deleted by {d.deleted_by} · {timeAgo(d.deleted_at)}{d.reason ? ` · “${d.reason}”` : ' · no reason given'}
                    {d.removed_for_good_at && ` · removed for good on ${new Date(d.removed_for_good_at).toLocaleDateString([], { month: 'short', day: 'numeric', year: 'numeric' })}`}</span></span>
              </div>
              {canRestore && <button className="btn outline small-btn restore-btn" onClick={() => restore(d.id)}>Restore</button>}
            </div>
          ))}
        </div>
      ) : <>
      <div className="card list">
        {items.length === 0 && <div className="list-row muted">No incidents yet.</div>}
        {items.map((i) => (
          <div key={i.id} className="list-item">
            <Link to={`/incidents/${i.id}`} go={go} className="list-row">
              <SeverityPill severity={i.severity} />
              <span className="list-text"><strong>{i.title}</strong><span className="muted small">{i.alert_count} alert{i.alert_count === 1 ? '' : 's'} · {timeAgo(i.updated_at)}</span></span>
              <span className="small muted">{STATUS[i.status] || i.status}</span>
            </Link>
            <button className="row-del" aria-label={`Delete incident: ${i.title}`} title="Delete" onClick={() => setConfirm(i.id)}><Trash /></button>
          </div>
        ))}
      </div>
      </>}
      {target && <ConfirmDialog title="Delete this incident?" body={`“${target.title}” will move to Deleted, with your name. It comes back by itself if new, related activity is detected.`}
                                askReason={SERIOUS.includes(target.severity) ? 'required' : 'optional'}
                                onConfirm={(why) => remove(target.id, why)} onCancel={() => setConfirm(null)} />}
      {confirm === 'all' && <ConfirmDialog title={`Delete ${closed} closed incident${closed === 1 ? '' : 's'}?`} body="Only incidents Warden already closed, or that you marked as handled. Anything that still needs a decision stays." confirmLabel="Delete all closed" onConfirm={clearClosed} onCancel={() => setConfirm(null)} />}
      <p className="muted small">Deleted incidents stay under Deleted, with who removed them and why, for 90 days (a year for high and critical ones), then they are removed for good. The activity log keeps the record of who deleted what. They also come back by themselves if new, related activity is detected.</p>
    </main>
  )
}
