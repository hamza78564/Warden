import { useEffect, useRef, useState } from 'react'

export default function UserMenu({ user, onSignOut, go }) {
  const [open, setOpen] = useState(false)
  const box = useRef(null)
  useEffect(() => {
    const close = (e) => { if (box.current && !box.current.contains(e.target)) setOpen(false) }
    const esc = (e) => { if (e.key === 'Escape') setOpen(false) }
    document.addEventListener('mousedown', close); document.addEventListener('keydown', esc)
    return () => { document.removeEventListener('mousedown', close); document.removeEventListener('keydown', esc) }
  }, [])
  const initial = (user.name || user.email || '?').trim().charAt(0).toUpperCase()
  return (
    <div className="notif" ref={box}>
      <button className="avatar" aria-label={`Account: ${user.name}`} aria-expanded={open} onClick={() => setOpen(!open)}>{initial}</button>
      {open && (
        <div className="notif-panel user-panel" role="menu">
          <div className="user-info"><strong>{user.name}</strong><span className="muted small">{user.email}</span><span className="role-pill">{user.role}</span></div>
          <button className="menu-item" role="menuitem" onClick={() => { setOpen(false); go('/settings/account') }}>Your account</button>
          <button className="menu-item" role="menuitem" onClick={onSignOut}>Sign out</button>
        </div>
      )}
    </div>
  )
}
