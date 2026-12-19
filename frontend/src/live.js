import { useSyncExternalStore } from 'react'
import { api } from './api.js'

// One small request every few seconds. When Warden has something new, `tick` goes up and every page reloads its data.
let tick = 0
let stamp = null
let timer = null
const listeners = new Set()
const emit = () => listeners.forEach((l) => l())

async function poll() {
  if (document.hidden) return
  try {
    const { stamp: s } = await api.changes()
    if (stamp !== null && s !== stamp) { tick += 1; emit() }
    stamp = s
  } catch (e) { /* server restarting or offline: try again next time */ }
}

export function startLive() {
  if (timer) return () => {}
  poll()
  timer = setInterval(poll, 3000)
  const onVisible = () => { if (!document.hidden) poll() }
  document.addEventListener('visibilitychange', onVisible)
  return () => { clearInterval(timer); timer = null; document.removeEventListener('visibilitychange', onVisible) }
}

export function useLiveTick() {
  return useSyncExternalStore((cb) => { listeners.add(cb); return () => listeners.delete(cb) }, () => tick)
}
