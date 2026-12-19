import { useEffect, useRef, useState } from 'react'
import { useLiveTick } from './live.js'
import { api } from './api.js'
import { Link } from './App.jsx'
import { Icon, timeAgo } from './ui.jsx'

const KIND = {
  decision: { cls: 'n-decision', icon: () => <Icon.warn />, label: 'Needs your decision' },
  watching: { cls: 'n-watching', icon: () => <Icon.clock />, label: 'Watching' },
  handled: { cls: 'n-handled', icon: () => <Icon.check size={16} />, label: 'Handled' },
  action: { cls: 'n-handled', icon: () => <Icon.check size={16} />, label: 'Step done' },
  warning: { cls: 'n-decision', icon: () => <Icon.warn />, label: 'Problem' },
  source: { cls: 'n-watching', icon: () => <Icon.shield size={16} />, label: 'Source' },
}

export default function Notifications({ go, path }) {
  const [open, setOpen] = useState(false)
  const [data, setData] = useState({ unread: 0, items: [], open_incidents: 0 })
  const box = useRef(null)

  const load = () => api.notifications().then(setData).catch(() => {})
  const tick = useLiveTick()
  useEffect(() => { load() }, [path, tick])
  useEffect(() => {  // keep the badge fresh while the page is open
    const t = setInterval(load, 30000)
    return () => clearInterval(t)
  }, [])
  useEffect(() => {
    const close = (e) => { if (box.current && !box.current.contains(e.target)) setOpen(false) }
    const esc = (e) => { if (e.key === 'Escape') setOpen(false) }
    document.addEventListener('mousedown', close)
    document.addEventListener('keydown', esc)
    return () => { document.removeEventListener('mousedown', close); document.removeEventListener('keydown', esc) }
  }, [])

  const toggle = async () => {
    const next = !open
    setOpen(next)
    if (next) {
      await load()
      if (data.unread) { api.readNotifications().then(() => setData((d) => ({ ...d, unread: 0 }))).catch(() => {}) }
    }
  }
  const dismiss = async (e, id) => {
    e.preventDefault()
    e.stopPropagation()
    setData((d) => ({ ...d, items: d.items.filter((n) => n.id !== id) }))
    api.dismissNotification(id).catch(load)
  }
  const clearAll = async () => {
    setData((d) => ({ ...d, items: [], unread: 0 }))
    api.clearNotifications().catch(load)
  }
  const openLink = (to) => { setOpen(false); go(to) }

  return (
    <div className="notif" ref={box}>
      <button className="icon-btn" aria-label={`Notifications${data.unread ? `, ${data.unread} new` : ''}`} aria-expanded={open} onClick={toggle}>
        <Icon.bell />
        {data.unread > 0 && <span className="badge">{data.unread > 99 ? '99+' : data.unread}</span>}
      </button>
      {open && (
        <div className="notif-panel" role="dialog" aria-label="Notifications">
          <div className="notif-top">
            <span className="strong">Notifications</span>
            {data.items.length > 0 && <button className="link-btn" onClick={clearAll}>Clear all</button>}
          </div>

          {data.open_incidents > 0 && (
            <Link to="/incidents" go={openLink} className="notif-banner">
              <Icon.warn />
              <span>{data.open_incidents === 1 ? '1 incident needs your decision' : `${data.open_incidents} incidents need your decision`}</span>
              <Icon.arrow size={16} />
            </Link>
          )}

          {data.items.length === 0 && <div className="notif-empty"><Icon.check size={20} /> You're all caught up.</div>}

          <ul className="notif-list">
            {data.items.map((n) => {
              const k = KIND[n.kind] || KIND.source
              const content = (
                <>
                  <span className={`n-icon ${k.cls}`}>{k.icon()}</span>
                  <span className="n-text">
                    <span className="n-title">{n.title}</span>
                    {n.body && <span className="n-body">{n.body}</span>}
                    <span className="n-meta">{k.label} · {timeAgo(n.ts)}</span>
                  </span>
                </>
              )
              return (
                <li key={n.id} className={`n-item ${n.read ? '' : 'unread'}`}>
                  {n.link
                    ? <Link to={n.link} go={openLink} className="n-main">{content}</Link>
                    : <div className="n-main">{content}</div>}
                  <button className="n-dismiss" aria-label={`Remove notification: ${n.title}`} onClick={(e) => dismiss(e, n.id)}>
                    <svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round"><path d="M6 6l12 12M18 6L6 18" /></svg>
                  </button>
                </li>
              )
            })}
          </ul>
        </div>
      )}
    </div>
  )
}
