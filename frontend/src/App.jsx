import { useEffect, useState } from 'react'
import Home from './pages/Home.jsx'
import Incident from './pages/Incident.jsx'
import Incidents from './pages/Incidents.jsx'
import Reports from './pages/Reports.jsx'
import Sources from './pages/Sources.jsx'
import Health from './pages/Health.jsx'
import Notifications from './Notifications.jsx'
import Settings from './pages/Settings.jsx'
import { Icon } from './ui.jsx'
import { startLive } from './live.js'
import Login from './pages/Login.jsx'
import ResetPassword from './pages/ResetPassword.jsx'
import EnrollTwoStep from './pages/EnrollTwoStep.jsx'
import UserMenu from './UserMenu.jsx'
import { api, clearChats } from './api.js'

// Minimal router: /, /incidents, /incidents/:id
function usePath() {
  const [path, setPath] = useState(window.location.pathname)
  useEffect(() => {
    const on = () => setPath(window.location.pathname)
    window.addEventListener('popstate', on)
    return () => window.removeEventListener('popstate', on)
  }, [])
  const go = (to) => {
    window.history.pushState({}, '', to)
    setPath(to)
    window.scrollTo(0, 0)
  }
  return [path, go]
}

export function Link({ to, go, className, children, ...rest }) {
  return (
    <a href={to} className={className} onClick={(e) => { if (!e.metaKey && !e.ctrlKey) { e.preventDefault(); go(to) } }} {...rest}>
      {children}
    </a>
  )
}

function Shell({ user, remote, computer, onSignOut }) {
  const [path, go] = usePath()
  useEffect(() => startLive(), [])
  const incidentMatch = path.match(/^\/incidents\/([\w-]+)$/)
  const page = incidentMatch ? 'incident'
    : path.startsWith('/incidents') ? 'incidents'
    : path.startsWith('/sources') ? 'sources'
    : path.startsWith('/health') ? 'health'
    : path.startsWith('/reports') ? 'reports'
    : path.startsWith('/settings') ? 'settings' : 'home'
  const isIncident = page === 'incident' || page === 'incidents'

  return (
    <div className="app">
      <header className="topbar">
        <div className="topbar-inner">
          <Link to="/" go={go} className="brand">
            <span className="brand-mark"><Icon.shield /></span>
            <span>Warden</span>
          </Link>
          {remote && <span className="team-badge" title={`You are using the Warden on ${computer} from another computer`}>Team access · {computer}</span>}
          <nav aria-label="Main navigation" className="nav">
            <Link to="/" go={go} className={page === 'home' ? 'active' : ''}>Home</Link>
            <Link to="/incidents" go={go} className={isIncident ? 'active' : ''}>Incidents</Link>
            <Link to="/health" go={go} className={page === 'health' ? 'active' : ''}>Health</Link>
            <Link to="/sources" go={go} className={page === 'sources' ? 'active' : ''}>Sources</Link>
            <Link to="/reports" go={go} className={page === 'reports' ? 'active' : ''}>Reports</Link>
            <Link to="/settings" go={go} className={page === 'settings' ? 'active' : ''}>Settings</Link>
          </nav>
          <div className="topbar-right">
            <Notifications go={go} path={path} />
            <UserMenu user={user} onSignOut={onSignOut} go={go} />
          </div>
        </div>
      </header>
      {page === 'home' && <Home go={go} user={user} />}
      {page === 'incidents' && <Incidents go={go} user={user} />}
      {page === 'incident' && <Incident key={incidentMatch[1]} id={incidentMatch[1]} go={go} />}
      {page === 'sources' && <Sources initialTab={path === '/sources/connect' ? 'upload' : undefined} />}
      {page === 'health' && <Health user={user} path={path} go={go} />}
      {page === 'reports' && <Reports go={go} />}
      {page === 'settings' && <Settings user={user} remote={remote} path={path} go={go} />}
    </div>
  )
}

export default function App() {
  const [state, setState] = useState({ loading: true, user: null, setup: false, remote: false, enroll: false, computer: '' })
  const [resetPage, setResetPage] = useState(window.location.pathname === '/reset-password')
  const refresh = () => api.authStatus()
    .then((s) => setState({ loading: false, user: s.user, setup: s.setup_required, remote: !!s.remote, enroll: !!s.needs_two_step_setup, computer: s.computer || '' }))
    .catch(() => setState({ loading: false, user: null, setup: false, remote: false, enroll: false }))
  useEffect(() => {
    refresh()
    const out = () => { clearChats(); setState((s) => ({ ...s, user: null })) }
    const changed = (e) => setState((s) => (s.user ? { ...s, user: { ...s.user, ...e.detail } } : s))
    window.addEventListener('warden-signed-out', out)
    window.addEventListener('warden-user-changed', changed)
    return () => { window.removeEventListener('warden-signed-out', out); window.removeEventListener('warden-user-changed', changed) }
  }, [])
  const signOut = async () => { clearChats(); await api.logout().catch(() => {}); window.history.pushState({}, '', '/'); setState((s) => ({ ...s, loading: false, user: null, setup: false, enroll: false })) }
  if (resetPage) return <ResetPassword onDone={() => { setResetPage(false); refresh() }} />
  if (state.loading) return <main className="login-wrap"><p className="muted">Loading…</p></main>
  if (!state.user) return <Login setup={state.setup} remote={state.remote} computer={state.computer} onDone={() => refresh()} />
  // from another computer, two-step sign-in comes first
  if (state.enroll) return <EnrollTwoStep user={state.user} computer={state.computer} onDone={refresh} onSignOut={signOut} />
  return <Shell user={state.user} remote={state.remote} computer={state.computer} onSignOut={signOut} />
}
