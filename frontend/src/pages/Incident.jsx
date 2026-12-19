import { useEffect, useRef, useState } from 'react'
import { useLiveTick } from '../live.js'
import { api, download, CHAT_PREFIX } from '../api.js'
import { Link } from '../App.jsx'
import { Icon, SeverityPill, ConfirmDialog, clock } from '../ui.jsx'

const KIND_LABEL = { ip: 'Outside address', identity: 'Account', access_key: 'Access key', resource: 'Your resource' }
const STATE_LABEL = { touched: 'Reached', attempted: 'Tried', at_risk: 'Could reach next' }
function CommandBox({ text }) {
  const [done, setDone] = useState(false)
  return (
    <div className="code-box">
      <pre>{text}</pre>
      <button className="btn soft small-btn" onClick={() => { navigator.clipboard?.writeText(text); setDone(true); setTimeout(() => setDone(false), 1500) }}>{done ? 'Copied' : 'Copy'}</button>
    </div>
  )
}

const RISK_NOTE = { safe: 'Safe · can be undone', needs_approval: 'Needs your approval', manual_only: 'You run this yourself — copy the command into a terminal opened as administrator' }

function AttackPath({ graph }) {
  if (!graph?.nodes?.length) return null
  // Order the chain: outside address -> account -> key -> resources.
  const order = { ip: 0, identity: 1, access_key: 2, resource: 3 }
  const nodes = [...graph.nodes].sort((a, b) => order[a.kind] - order[b.kind] || (a.state === 'at_risk') - (b.state === 'at_risk'))
  return (
    <section className="stack">
      <div className="stack-xs">
        <h2>How far did they get?</h2>
        <p className="muted">Filled boxes are what was actually reached. Dashed boxes are what could be reached next if nothing is done.</p>
      </div>
      <div className="card path">
        {nodes.slice(0, 8).map((n, idx) => (
          <div key={n.id} className="path-item">
            {idx > 0 && <span className="path-arrow"><Icon.arrow size={24} /></span>}
            <div className={`node node-${n.state}`}>
              <span className="node-kind">{KIND_LABEL[n.kind]} · {STATE_LABEL[n.state]}</span>
              <span className="node-label">{n.label}</span>
              {n.note && <span className="node-note">{n.note}</span>}
            </div>
          </div>
        ))}
      </div>
      <p className="muted small">{graph.blast_radius?.summary}</p>
    </section>
  )
}

// "Who was told, and when": proof of what Warden did and who looked, for when someone says "nobody told us".
const LOG_TEXT = {
  detected: (l) => `Warden found it${l.detail ? ` (${l.detail.split(' · ')[0]})` : ''}${(l.detail || '').includes('not announced') ? ': normal activity, not announced in the bell' : ' and showed it in the bell'}`,
  sent: (l) => `Sent to ${l.detail === 'telegram' ? 'your phone (Telegram)' : l.detail}`,
  send_failed: (l) => `Could not send to ${l.detail === 'telegram' ? 'Telegram' : l.detail}. Check Settings → Phone alerts`,
  opened: (l) => `Opened by ${l.who}`,
  acknowledged: (l) => `${l.who} started handling it`,
  false_alarm: (l) => `${l.who} marked it as a false alarm`,
  confirmed: (l) => `${l.who} confirmed it is real`,
  reopened: () => 'Opened again: new, different activity joined it',
  deleted: (l) => `Deleted by ${l.who}${l.detail ? `: “${l.detail}”` : ''}`,
  restored: (l) => `Restored by ${l.who}`,
}

function WhoWasTold({ log }) {
  if (!log.length) return null
  return (
    <section className="card pad">
      <h2>Who was told, and when</h2>
      <ul className="who-told">
        {log.map((l, n) => (
          <li key={n}>
            <span className="when">{new Date(l.ts).toLocaleString([], { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' })}</span>
            <span className={l.kind === 'send_failed' ? 'bad' : ''}>{(LOG_TEXT[l.kind] || ((x) => `${x.kind} ${x.who || ''}`))(l)}</span>
          </li>
        ))}
      </ul>
    </section>
  )
}

// After "This is a false alarm": the customer can send Warden's makers what is needed to fix the rule. They see
// every word first; names, computer names and addresses are already replaced. Nothing is sent by itself.
function ShareFalseAlarm({ id }) {
  const [open, setOpen] = useState(false)
  const [note, setNote] = useState('')
  const [rep, setRep] = useState(null)
  const [err, setErr] = useState('')
  const [copied, setCopied] = useState(false)
  useEffect(() => {
    if (!open) return
    const t = setTimeout(() => api.falseAlarmReport(id, note).then(setRep).catch((e) => setErr(e.message)), 300)
    return () => clearTimeout(t)
  }, [open, note, id])
  const text = rep ? JSON.stringify(rep.report, null, 2) : ''
  const copy = () => { try { navigator.clipboard.writeText(text).then(() => { setCopied(true); setTimeout(() => setCopied(false), 2000) }).catch(() => {}) } catch { /* no clipboard */ } }
  const save = () => {
    const a = document.createElement('a')
    a.href = URL.createObjectURL(new Blob([text], { type: 'application/json' }))
    a.download = `warden-false-alarm-${id}.json`; a.click(); URL.revokeObjectURL(a.href)
  }
  const mail = () => {
    const body = text.length < 1800 ? text : 'The report is attached (warden-false-alarm-' + id + '.json).'
    if (text.length >= 1800) save()
    window.location.href = `mailto:${rep.send_to}?subject=${encodeURIComponent('Warden false alarm: ' + rep.report.rule)}&body=${encodeURIComponent(body)}`
  }
  if (!open) return (
    <section className="card tip row between wrap">
      <p className="body">Help stop this false alarm for everyone: send the details to Warden's makers so the rule gets fixed.</p>
      <button className="btn outline" onClick={() => setOpen(true)}>Help fix this rule</button>
    </section>
  )
  return (
    <section className="card stack-sm">
      <h2>Help fix this rule</h2>
      <p className="muted">This is everything that would be sent. Names of people and computers, IP and e-mail addresses and account IDs are already replaced (for example &lt;name&gt;, &lt;ip&gt;). Nothing leaves until you send it.</p>
      <label className="stack-xs"><span className="small">Anything that helps (optional): what is this program, why is it normal for you?</span>
        <textarea className="input" dir="auto" rows={2} value={note} maxLength={1000} onChange={(e) => setNote(e.target.value)} placeholder="For example: it is our game's anti-cheat" /></label>
      {err && <p className="small hc-job failed">{err}</p>}
      <pre className="fa-preview">{text || 'Preparing…'}</pre>
      <div className="row wrap">
        {rep?.send_to && <button className="btn primary" disabled={!rep} onClick={mail}>Send by e-mail</button>}
        <button className={rep?.send_to ? 'btn outline' : 'btn primary'} disabled={!rep} onClick={copy}>{copied ? 'Copied' : 'Copy'}</button>
        <button className="btn outline" disabled={!rep} onClick={save}>Download</button>
        <button className="link-btn" onClick={() => setOpen(false)}>Close</button>
      </div>
    </section>
  )
}

// Warden's call in plain words, the way an analyst states it first: real, needs a look, or nothing.
function call(v, inc) {
  if (v.severity === 'false_positive') return { k: 'fp', text: 'False alarm' }
  if (v.severity === 'info' || (v.severity === 'low' && inc.status === 'auto_closed')) return { k: 'ok', text: 'Normal activity' }
  if (v.severity === 'low') return { k: 'ok', text: 'Probably fine' }
  if (v.severity === 'medium') return { k: 'look', text: 'Needs a look' }
  return v.confidence === 'high' ? { k: 'real', text: 'Likely a real attack' } : { k: 'real', text: 'Possibly a real attack' }
}

export default function Incident({ id, go }) {
  const [inc, setInc] = useState(null)
  const [error, setError] = useState(null)
  const [pending, setPending] = useState(null)
  const [question, setQuestion] = useState('')
  const chatKey = CHAT_PREFIX + id
  const [thread, setThread] = useState(() => { try { return JSON.parse(sessionStorage.getItem(chatKey) || '[]') } catch { return [] } })
  const threadRef = useRef(null)
  const inputRef = useRef(null)

  const load = () => api.incident(id).then(setInc).catch(setError)
  const tick = useLiveTick()
  useEffect(() => { load() }, [id, tick])
  const working = (inc?.actions || []).some((a) => a.job && ['queued', 'running'].includes(a.job.status))
  useEffect(() => {                      // a step Warden is doing on the computer: follow it until it is done
    if (!working) return
    const t = setTimeout(load, 3000)
    return () => clearTimeout(t)
  }, [working, inc])
  const doIt = async (a) => {
    if (a.fix === 'isolate' && !window.confirm(`${a.title}?\n\nEverything on that computer loses the network and the internet until you reconnect it. Warden stays connected.`)) return
    setPending(a.id)
    try { await api.doAction(id, a.id); await load() } catch (e) { alert(e.message) } finally { setPending(null) }
  }

  const approve = async (a) => {
    if (a.risk === 'needs_approval' && !window.confirm(`${a.title}?\n\n${a.explanation}`)) return
    setPending(a.id)
    try { await api.approve(id, a.id); await load() } catch (e) { alert(e.message) } finally { setPending(null) }
  }
  const [changing, setChanging] = useState(false)
  const [confirmDel, setConfirmDel] = useState(false)
  const [delError, setDelError] = useState('')
  const del = async (why) => {
    setConfirmDel(false); setDelError('')
    try { await api.deleteIncident(id, why); go('/incidents') } catch (e) { setDelError(e.message) }
  }
  const feedback = async (v) => { await api.feedback(id, v).catch((e) => alert(e.message)); setChanging(false); load() }
  const [asking, setAsking] = useState(false)
  const busyRef = useRef(false)          // blocks a second click before the screen updates
  useEffect(() => {
    try { sessionStorage.setItem(chatKey, JSON.stringify(thread.filter((t) => !t.pending))) } catch { /* storage not available */ }
    const el = threadRef.current
    if (el) el.scrollTop = el.scrollHeight
  }, [thread])
  useEffect(() => {                      // grow the box with the text, shrink it again once sent
    const el = inputRef.current
    if (!el) return
    el.style.height = 'auto'
    el.style.height = Math.min(el.scrollHeight, 160) + 'px'
  }, [question])
  const send = async (raw, retryAt) => {
    const text = (raw || '').trim()
    if (!text || busyRef.current) return
    busyRef.current = true; setAsking(true)
    const before = retryAt == null ? thread : thread.slice(0, retryAt)
    const history = before.filter((t) => t.a && !t.error && !['retrieval-only', 'warden'].includes(t.engine)).slice(-4).map((t) => ({ q: t.q, a: t.a }))
    setThread([...before, { q: text, pending: true }])
    if (retryAt == null) setQuestion('')
    let r
    try { r = await api.ask(id, text, history) } catch (err) { r = { answer: err.message, engine: 'error' } }
    setThread([...before, { q: text, a: r.answer, engine: r.engine, error: r.engine === 'error',
                            refs: r.engine === 'retrieval-only' ? r.references : undefined }])
    setAsking(false); busyRef.current = false
    inputRef.current?.focus()
  }
  const onKey = (e) => {
    if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing) { e.preventDefault(); send(question) }
  }

  if (error && error.status === 404) return (
    <main className="page"><div className="card stack-xs">
      <strong>This incident is no longer here</strong>
      <p className="muted">Warden looked at it again and decided it was normal activity, or someone deleted it.
        Deleted incidents are listed in Settings, where they can be restored.</p>
      <div><button className="btn outline" onClick={() => go('/')}>Back to home</button></div>
    </div></main>)
  if (error) return <main className="page"><div className="card error">{error.message}</div></main>
  if (!inc) return <main className="page"><p className="muted">Loading…</p></main>
  const v = inc.verdict
  const runnable = inc.actions.filter((a) => a.risk !== 'manual_only')
  const allDone = runnable.length > 0 && runnable.every((a) => ['executed', 'dry_run'].includes(a.status))

  return (
    <main className="page narrow-wide">
      <div className="row between wrap">
        <Link to="/" go={go} className="link row"><Icon.arrow back /> Back to home</Link>
        <span className="muted small">Incident {inc.id} · detected {inc.detected_at ? clock(inc.detected_at) : ''}</span>
      </div>

      <section className="stack-sm">
        <div className="row wrap">
          <SeverityPill severity={v.severity} />
          {(allDone || inc.status === 'resolved') && <span className="pill sev-ok">Under control</span>}
        </div>
        <h1>{v.title}</h1>
        {inc.alert_count > 1 && <p className="lead">Warden grouped {inc.alert_count} separate alerts into this one story, so you don't have to read them one by one.</p>}
        <p className="lead">{v.summary}</p>
      </section>

      <section className="card stack" aria-label="Warden's verdict">
        <div className="row">
          <span className="verdict-icon"><Icon.shield alert size={24} /></span>
          <div className="stack-xs">
            <h2>{v.severity === 'false_positive' ? 'Why this is a false alarm' : v.severity === 'low' ? 'Why this looks fine' : 'Why we think this matters'}</h2>
            <span className="muted small"><strong className={`call call-${call(v, inc).k}`}>{call(v, inc).text}</strong> · Warden's confidence: {v.confidence}</span>
          </div>
        </div>
        <ul className="reasons">{v.reasons.map((r, i) => <li key={i}>{r}</li>)}</ul>
        <details className="tech">
          <summary>For specialists: technical evidence</summary>
          <ul className="mono">
            {inc.mitre.map((m) => <li key={m.technique_id}>MITRE ATT&amp;CK {m.technique_id} {m.name} ({m.tactic}) — {m.evidence}</li>)}
            {v.evidence.map((e, i) => <li key={i}>{e}</li>)}
          </ul>
        </details>
      </section>

      {inc.plain_timeline.length > 0 && (
        <section className="stack">
          <h2>What happened, step by step</h2>
          <ol className="card timeline">
            {inc.plain_timeline.map((t, i) => (
              <li key={i}>
                <span className="t-time">{clock(t.time)}</span>
                <div className="stack-xs"><span className="t-text">{t.text}</span>{t.detail && <span className="muted">{t.detail}</span>}</div>
              </li>
            ))}
          </ol>
          {inc.timeline_hidden > 0 && <p className="muted small">The most important steps are shown; {inc.timeline_hidden} less important event{inc.timeline_hidden === 1 ? ' is' : 's are'} in the technical evidence and the downloadable report.</p>}
        </section>
      )}

      {v.severity !== 'false_positive' && <AttackPath graph={inc.graph} />}

      {inc.actions.length > 0 && (
        <section className="stack">
          <div className="stack-xs">
            <h2>What to do now</h2>
            <p className="muted">Ordered by importance. Warden won't do anything without your approval.</p>
          </div>
          <div className="card list">
            {inc.actions.map((a, n) => (
              <div key={a.id} className="action-row">
                <span className={`step-num ${a.risk === 'manual_only' ? 'grey' : ''}`}>{n + 1}</span>
                <div className="grow stack-xs">
                  <strong>{a.title}</strong>
                  <span className="muted">{a.explanation}</span>
                  {a.job && a.job.result && <span className={`small ${a.job.status === 'failed' ? 'error-text' : 'muted'}`}>{a.job.result}</span>}
                  {!(a.fix && a.can_do) && <span className="small muted">{RISK_NOTE[a.risk]}{a.result ? ` · ${a.result}` : ''}</span>}
                  {a.command && (a.fix && a.can_do
                    ? <details className="small"><summary className="muted">Or do it by hand</summary><CommandBox text={a.command} /></details>
                    : <CommandBox text={a.command} />)}
                </div>
                {['executed', 'dry_run'].includes(a.status)
                  ? <span className="done"><Icon.check /> {a.status === 'dry_run' ? 'Done (dry run)' : 'Done'}</span>
                  : a.fix && a.can_do
                    ? (a.job && a.job.status === 'done'
                        ? <span className="done"><Icon.check /> Done</span>
                        : a.job && ['queued', 'running'].includes(a.job.status)
                          ? <span className="muted small">{a.job.status === 'queued' ? 'Waiting for the computer…' : 'Working on it…'}</span>
                          : <button className="btn primary" disabled={pending === a.id} onClick={() => doIt(a)}>
                              {pending === a.id ? 'Asking…' : a.job && a.job.status === 'failed' ? 'Try again' : 'Do it for me'}</button>)
                  : a.risk === 'manual_only'
                    ? (a.command ? null : <button className="btn soft" onClick={() => download(`/api/v1/incidents/${id}/report.md`, `warden-${id}.md`)}>Open the guide</button>)
                    : <button className={`btn ${a.risk === 'safe' ? 'primary' : 'outline-accent'}`} disabled={pending === a.id} onClick={() => approve(a)}>
                        {pending === a.id ? 'Working…' : a.risk === 'safe' ? 'Do it in one click' : 'Approve'}
                      </button>}
              </div>
            ))}
            {inc.status !== 'resolved' && inc.actions.some((a) => a.risk === 'manual_only') && (
              <div className="action-row">
                <span className="step-num grey"><Icon.check size={18} /></span>
                <div className="grow stack-xs"><strong>Done with the steps above?</strong><span className="muted">Tell Warden so this leaves your to-do list.</span></div>
                <button className="btn primary" onClick={async () => { await api.resolve(id).catch((e) => alert(e.message)); load() }}>I've handled it</button>
              </div>
            )}
          </div>
        </section>
      )}

      <section className="card tip row between wrap">
        {inc.user_feedback && !changing ? (
          <>
            <p className="body row"><span className="done-dot"><Icon.check size={16} /></span>
              {inc.user_feedback === 'false_positive'
                ? 'You marked this as a false alarm. If exactly the same thing happens again, Warden closes it by itself. Anything different or serious still reaches you.'
                : 'You confirmed this is real. Thanks — it helps Warden judge similar activity.'}
              <button className="link-btn" onClick={() => setChanging(true)}>Change</button>
            </p>
            <button className="btn outline" onClick={() => download(`/api/v1/incidents/${id}/report.pdf`, `warden-${id}.pdf`).catch((e) => alert(e.message))}>Download report</button>
          </>
        ) : (
          <>
            <p className="body">Is this right? Tell Warden and it will learn from your answer.</p>
            <div className="row wrap">
              <button className="btn outline" onClick={() => feedback('false_positive')}>This is a false alarm</button>
              <button className="btn outline" onClick={() => feedback('confirmed')}>Yes, this is real</button>
              {changing
                ? <button className="link-btn" onClick={() => setChanging(false)}>Cancel</button>
                : <button className="btn outline" onClick={() => download(`/api/v1/incidents/${id}/report.pdf`, `warden-${id}.pdf`).catch((e) => alert(e.message))}>Download report</button>}
            </div>
          </>
        )}
      </section>
      {inc.user_feedback === 'false_positive' && !changing && <ShareFalseAlarm id={id} />}
      <WhoWasTold log={inc.log || []} />
      {confirmDel && <ConfirmDialog title="Delete this incident?" body="It moves to Deleted, with your name, and comes back by itself if new, related activity is detected."
                                    askReason={['high', 'critical'].includes(v.severity) ? 'required' : 'optional'}
                                    onConfirm={del} onCancel={() => setConfirmDel(false)} />}
      {delError && <p className="status-line bad" role="alert">{delError}</p>}
      <div className="row between wrap del-bar">
        <span className="small muted">Checked it and don't want to see it again?</span>
        <button className="link-btn danger-link" onClick={() => setConfirmDel(true)}>Delete this incident</button>
      </div>

      <section className="card stack-sm ask-card" aria-label="Ask Warden about this incident">
        <div className="row between">
          <strong>Ask Warden about this incident</strong>
          {thread.length > 0 && !asking && <button type="button" className="link-btn" onClick={() => setThread([])}>New conversation</button>}
        </div>
        {thread.length === 0 && <p className="muted small">Ask anything in your own words, in English or Arabic. You can keep asking follow-up questions.</p>}

        {thread.length > 0 && (
          <div className="thread" ref={threadRef} aria-live="polite">
            {thread.map((t, i) => (
              <div key={i} className="turn">
                <div className="bubble me" dir="auto">{t.q}</div>
                {t.pending
                  ? <div className="bubble ai typing" aria-label="Warden is thinking"><span /><span /><span /></div>
                  : (
                    <div className={`bubble ai ${t.error ? 'err' : ''}`}>
                      <p dir="auto">{t.a}</p>
                      {t.refs?.map((r, k) => <p key={k} className="muted small pre">{r}</p>)}
                      {t.error
                        ? <button type="button" className="link-btn" onClick={() => send(t.q, i)} disabled={asking}>Try again</button>
                        : null}
                    </div>
                  )}
              </div>
            ))}
          </div>
        )}

        {thread.length === 0 && (
          <div className="chips">
            {['What does this mean?', 'Should I be worried?', 'What should I do now?', 'شو معنى هاد؟'].map((q) => (
              <button key={q} type="button" className="chip" dir="auto" onClick={() => send(q)} disabled={asking}>{q}</button>
            ))}
          </div>
        )}

        <form className="ask-row" onSubmit={(e) => { e.preventDefault(); send(question) }}>
          <textarea ref={inputRef} id="ask" className="input grow ask-input" rows={1} dir="auto"
                    placeholder={thread.length ? 'Ask a follow-up question…' : 'e.g. Could they have copied our customer data?'}
                    value={question} onChange={(e) => setQuestion(e.target.value)} onKeyDown={onKey} maxLength={2000} />
          <button className="btn primary" type="submit" disabled={asking || !question.trim()}>{asking ? 'Thinking…' : 'Send'}</button>
        </form>
        <p className="muted small hint">Enter sends · Shift + Enter for a new line</p>
      </section>
    </main>
  )
}
