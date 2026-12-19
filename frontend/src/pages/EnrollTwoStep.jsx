import { Icon } from '../ui.jsx'
import { TwoStepCard } from './Settings.jsx'

// Shown when someone signs in from another computer (team access) and has no two-step sign-in yet.
// The server refuses everything else until it is on, so this is the only page they can use.
export default function EnrollTwoStep({ user, computer, onDone, onSignOut }) {
  return (
    <main className="login-wrap enroll-wrap">
      <div className="enroll">
        <div className="login-brand"><span className="brand-mark"><Icon.shield /></span><span>Warden</span></div>
        <span className="team-badge big">Team access · Warden on {computer}</span>
        <h1>One more step, {user.name.split(' ')[0]}</h1>
        <p className="muted">You are opening Warden from another computer, so two-step sign-in is required. It takes about a minute with your phone, and then Warden opens.</p>
        <TwoStepCard onDone={onDone} canTurnOff={false} title="Set up two-step sign-in" />
        <button className="link-btn top-gap" onClick={onSignOut}>Sign out</button>
      </div>
    </main>
  )
}
