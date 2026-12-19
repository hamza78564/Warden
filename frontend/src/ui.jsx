import { useEffect, useRef, useState } from 'react'
// Shared building blocks: icons, severity pill, formatting.

export const Icon = {
  search: () => (
    <svg aria-hidden="true" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <circle cx="11" cy="11" r="7" /><path d="M20 20l-3.5-3.5" />
    </svg>
  ),
  shield: (p) => (
    <svg aria-hidden="true" width={p.size || 22} height={p.size || 22} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M12 3l8 3v6c0 4.5-3.4 8.3-8 9-4.6-.7-8-4.5-8-9V6l8-3z" />{p.alert ? <path d="M12 8v4M12 16h.01" /> : <path d="M9 12l2 2 4-4" />}
    </svg>
  ),
  warn: () => (
    <svg aria-hidden="true" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round">
      <path d="M12 9v4M12 17h.01" /><path d="M10.3 3.9L1.8 18a2 2 0 001.7 3h17a2 2 0 001.7-3L13.7 3.9a2 2 0 00-3.4 0z" />
    </svg>
  ),
  check: (p) => (
    <svg aria-hidden="true" width={p?.size || 18} height={p?.size || 18} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round"><path d="M20 6L9 17l-5-5" /></svg>
  ),
  clock: () => (
    <svg aria-hidden="true" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><circle cx="12" cy="12" r="9" /><path d="M12 8v4l3 2" /></svg>
  ),
  arrow: (p) => (
    <svg aria-hidden="true" width={p?.size || 18} height={p?.size || 18} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      {p?.back ? <path d="M19 12H5M11 18l-6-6 6-6" /> : <path d="M5 12h14M13 6l6 6-6 6" />}
    </svg>
  ),
  bell: () => (
    <svg aria-hidden="true" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><path d="M6 8a6 6 0 1112 0c0 7 3 8 3 8H3s3-1 3-8" /><path d="M10 20a2 2 0 004 0" /></svg>
  ),
}

export const SEVERITY = {
  critical: { label: 'Critical', cls: 'sev-critical' },
  high: { label: 'High risk', cls: 'sev-high' },
  medium: { label: 'Medium', cls: 'sev-medium' },
  low: { label: 'Low', cls: 'sev-low' },
  false_positive: { label: 'False alarm', cls: 'sev-fp' },
}

export function SeverityPill({ severity }) {
  const s = SEVERITY[severity] || { label: severity, cls: 'sev-fp' }
  return <span className={`pill ${s.cls}`}>{(severity === 'critical' || severity === 'high') && <Icon.warn />}{s.label}</span>
}

export function timeAgo(iso, now = Date.now()) {
  const m = Math.round((now - new Date(iso).getTime()) / 60000)
  if (m < 1) return 'just now'
  if (m < 60) return `${m} minute${m === 1 ? '' : 's'} ago`
  const h = Math.round(m / 60)
  if (h < 24) return `${h} hour${h === 1 ? '' : 's'} ago`
  const d = Math.round(h / 24)
  return `${d} day${d === 1 ? '' : 's'} ago`
}

export const clock = (iso) => new Date(iso).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' })
export const fmt = (n) => (n ?? 0).toLocaleString()
// Plain-words name for the engine string the server sends (e.g. "rules + groq:openai/gpt-oss-120b").
export function aiName(engine = '') {
  if (engine.startsWith('groq:')) return 'AI (Groq)'
  if (engine.startsWith('anthropic:')) return 'AI (Claude)'
  if (engine.startsWith('ollama:')) return 'AI on this computer'
  return 'AI'
}
export function engineLabel(engine = '') {
  if (!engine || engine === 'rules' || engine.startsWith('rules (offline)')) return "Warden's rules"
  if (engine.startsWith('rules (the AI rated it lower')) return "Warden's rules (the AI's answer was not used)"
  if (engine.startsWith('rules + ')) return `Warden's rules, explained by ${aiName(engine.slice(8))}`
  if (engine.includes(':')) return `Warden's rules, explained by ${aiName(engine)}`
  return "Warden's rules"
}

export const SOURCE = { cloudtrail: 'AWS', vpc_flow: 'AWS network', auth: 'Sign-in logs', gcp_audit: 'GCP', windows: 'Windows', wazuh: 'Wazuh', linux: 'Linux', google_workspace: 'Google Workspace', microsoft365: 'Microsoft 365' }


export function ConfirmDialog({ title, body, confirmLabel = 'Delete', onConfirm, onCancel, danger = true, askReason = '' }) {
  // askReason: '' (no box), 'optional' or 'required' (serious incidents: say why before deleting)
  const ref = useRef(null)
  const [reason, setReason] = useState('')
  useEffect(() => {
    const prev = document.activeElement
    ref.current && ref.current.focus()
    const esc = (e) => { if (e.key === 'Escape') onCancel() }
    document.addEventListener('keydown', esc)
    return () => { document.removeEventListener('keydown', esc); prev && prev.focus && prev.focus() }
  }, [])
  const blocked = askReason === 'required' && reason.trim().length < 3
  return (
    <div className="modal-back" onMouseDown={(e) => { if (e.target === e.currentTarget) onCancel() }}>
      <div className="modal" role="alertdialog" aria-modal="true" aria-labelledby="dlg-title" aria-describedby="dlg-body">
        <h2 id="dlg-title">{title}</h2>
        <p id="dlg-body" className="muted">{body}</p>
        {askReason && (
          <label className="field">
            <span>Why? {askReason === 'required' ? <em className="muted">(needed for serious incidents)</em> : <em className="muted">(optional)</em>}</span>
            <input ref={askReason === 'required' ? ref : undefined} value={reason} maxLength={300} onChange={(e) => setReason(e.target.value)}
                   placeholder="For example: a test, or it was me" />
            <small className="muted">Saved with your name in the Deleted list, so everyone can see who removed it and why.</small>
          </label>
        )}
        <div className="modal-actions">
          <button ref={askReason === 'required' ? undefined : ref} className="btn outline" onClick={onCancel}>Cancel</button>
          <button className={`btn ${danger ? 'danger' : 'primary'}`} disabled={blocked} onClick={() => onConfirm(reason.trim())}>{confirmLabel}</button>
        </div>
      </div>
    </div>
  )
}
