// Thin client for the Warden API. The API key (if any) is kept in sessionStorage.
const key = () => {
  try { return sessionStorage.getItem('warden_api_key') || '' } catch { return '' }
}

async function request(path, options = {}) {
  const headers = { ...(options.headers || {}) }
  if (key()) headers['X-API-Key'] = key()
  if (options.body && !headers['Content-Type']) headers['Content-Type'] = 'application/json'
  const res = await fetch(path, { ...options, headers })
  if (!res.ok) {
    if (res.status === 401 && !path.startsWith('/api/v1/auth/')) window.dispatchEvent(new Event('warden-signed-out'))
    let detail = res.statusText
    try { detail = (await res.json()).detail || detail } catch { /* not json */ }
    const err = new Error(detail)
    err.status = res.status
    throw err
  }
  const type = res.headers.get('content-type') || ''
  return type.includes('json') ? res.json() : res.text()
}

export const api = {
  authStatus: () => request('/api/v1/auth/status'),
  setup: (name, email, password) => request('/api/v1/auth/setup', { method: 'POST', body: JSON.stringify({ name, email, password }) }),
  login: (email, password) => request('/api/v1/auth/login', { method: 'POST', body: JSON.stringify({ email, password }) }),
  logout: () => request('/api/v1/auth/logout', { method: 'POST' }),
  loginCode: (ticket, code) => request('/api/v1/auth/login/code', { method: 'POST', body: JSON.stringify({ ticket, code }) }),
  twoStep: () => request('/api/v1/auth/two-step'),
  twoStepBegin: () => request('/api/v1/auth/two-step/begin', { method: 'POST' }),
  twoStepConfirm: (code) => request('/api/v1/auth/two-step/confirm', { method: 'POST', body: JSON.stringify({ code }) }),
  twoStepOff: (password) => request('/api/v1/auth/two-step/off', { method: 'POST', body: JSON.stringify({ password }) }),
  changePassword: (old_password, new_password) => request('/api/v1/auth/password', { method: 'POST', body: JSON.stringify({ old_password, new_password }) }),
  changeEmail: (email, password, code = '') => request('/api/v1/auth/email', { method: 'POST', body: JSON.stringify({ email, password, code }) }),
  changeUserEmail: (id, email) => request(`/api/v1/users/${id}/email`, { method: 'POST', body: JSON.stringify({ email }) }),
  computerHealth: () => request('/api/v1/health'),
  healthFix: (host, fix, param) => request('/api/v1/health/fix', { method: 'POST', body: JSON.stringify({ host, fix, param }) }),
  accounts: () => request('/api/v1/accounts'),
  passwordCheck: (password) => request('/api/v1/tools/password-check', { method: 'POST', body: JSON.stringify({ password }) }),
  accountsCheck: () => request('/api/v1/accounts/check', { method: 'POST' }),
  setHibp: (body) => request('/api/v1/settings/hibp', { method: 'PUT', body: JSON.stringify(body) }),
  healthRecheck: (host) => request('/api/v1/health/recheck', { method: 'POST', body: JSON.stringify({ host }) }),
  healthBackup: (host, confirmed) => request('/api/v1/health/backup', { method: 'POST', body: JSON.stringify({ host, confirmed }) }),
  team: () => request('/api/v1/team'),
  setTeam: (enabled) => request('/api/v1/team', { method: 'POST', body: JSON.stringify({ enabled }) }),
  users: () => request('/api/v1/users'),
  addUser: (u) => request('/api/v1/users', { method: 'POST', body: JSON.stringify(u) }),
  deleteUser: (id) => request(`/api/v1/users/${id}`, { method: 'DELETE' }),
  resetUser: (id, password, turn_off_two_step = false) => request(`/api/v1/users/${id}/reset`, { method: 'POST', body: JSON.stringify({ password, turn_off_two_step }) }),
  makeResetLink: (id) => request(`/api/v1/users/${id}/reset-link`, { method: 'POST' }),
  cancelResetLink: (id) => request(`/api/v1/users/${id}/reset-link`, { method: 'DELETE' }),
  checkResetLink: (token) => request('/api/v1/auth/reset-link/check', { method: 'POST', body: JSON.stringify({ token }) }),
  useResetLink: (token, password) => request('/api/v1/auth/reset-link/use', { method: 'POST', body: JSON.stringify({ token, password }) }),
  summary: () => request('/api/v1/summary'),
  incidents: () => request('/api/v1/incidents'),
  incident: (id) => request(`/api/v1/incidents/${id}`),
  approve: (id, actionId) => request(`/api/v1/incidents/${id}/actions/${actionId}/approve`, { method: 'POST' }),
  doAction: (id, actionId) => request(`/api/v1/incidents/${id}/actions/${actionId}/do`, { method: 'POST' }),
  emailStatus: () => request('/api/v1/email'),
  googleStart: (client_id, client_secret) => request('/api/v1/email/google/start', { method: 'POST', body: JSON.stringify({ client_id, client_secret }) }),
  microsoftConnect: (tenant, client_id, client_secret) => request('/api/v1/email/microsoft/connect', { method: 'POST', body: JSON.stringify({ tenant, client_id, client_secret }) }),
  emailDisconnect: (provider) => request(`/api/v1/email/${provider}/disconnect`, { method: 'POST' }),
  emailSync: () => request('/api/v1/email/sync', { method: 'POST' }),
  updates: () => request('/api/v1/updates'),
  checkUpdates: () => request('/api/v1/updates/check', { method: 'POST' }),
  installUpdate: () => request('/api/v1/updates/install', { method: 'POST' }),
  health: () => fetch('/healthz', { cache: 'no-store' }).then((r) => r.json()),
  devices: () => request('/api/v1/devices'),
  setEntrance: (enabled) => request('/api/v1/devices/entrance', { method: 'POST', body: JSON.stringify({ enabled }) }),
  addDevice: (name, kind = 'linux') => request('/api/v1/devices', { method: 'POST', body: JSON.stringify({ name, kind }) }),
  removeDevice: (id) => request(`/api/v1/devices/${id}`, { method: 'DELETE' }),
  aiSettings: () => request('/api/v1/settings/ai'),
  saveAi: (body) => request('/api/v1/settings/ai', { method: 'PUT', body: JSON.stringify(body) }),
  aiModels: (provider, key, url) => request('/api/v1/settings/ai/models', { method: 'POST', body: JSON.stringify({ provider, key: key || null, url: url || '' }) }),
  testAi: () => request('/api/v1/settings/ai/test', { method: 'POST' }),
  reexplain: () => request('/api/v1/settings/ai/reexplain', { method: 'POST' }),
  alertSettings: () => request('/api/v1/settings/alerts'),
  saveAlertSettings: (body) => request('/api/v1/settings/alerts', { method: 'PUT', body: JSON.stringify(body) }),
  findChat: (token) => request('/api/v1/settings/alerts/find-chat', { method: 'POST', body: JSON.stringify({ telegram_token: token || null }) }),
  testAlert: (token, chat) => request('/api/v1/settings/alerts/test', { method: 'POST', body: JSON.stringify({ telegram_token: token || null, telegram_chat_id: chat || null }) }),
  changes: () => request('/api/v1/changes'),
  system: () => request('/api/v1/system'),
  deleteIncident: (id, reason = '') => request(`/api/v1/incidents/${id}?reason=${encodeURIComponent(reason)}`, { method: 'DELETE' }),
  deletedIncidents: () => request('/api/v1/incidents/deleted'),
  restoreIncident: (id) => request(`/api/v1/incidents/${id}/restore`, { method: 'POST' }),
  clearClosed: () => request('/api/v1/incidents/clear-closed', { method: 'POST' }),
  resolve: (id) => request(`/api/v1/incidents/${id}/resolve`, { method: 'POST' }),
  falseAlarmReport: (id, note = '') => request(`/api/v1/incidents/${id}/false-alarm-report?note=${encodeURIComponent(note)}`),
  noisyRules: () => request('/api/v1/reports/noisy-rules'),
  feedback: (id, verdict) => request(`/api/v1/incidents/${id}/feedback`, { method: 'POST', body: JSON.stringify({ verdict }) }),
  ask: (id, question, history = []) => request(`/api/v1/incidents/${id}/ask`, { method: 'POST', body: JSON.stringify({ question, history }) }),
  loadDemo: () => request('/api/v1/demo/load', { method: 'POST' }),
  clearDemo: () => request('/api/v1/demo/clear', { method: 'POST' }),
  kpis: () => request('/api/v1/kpis'),
  sources: () => request('/api/v1/sources'),
  notifications: () => request('/api/v1/notifications'),
  readNotifications: () => request('/api/v1/notifications/read', { method: 'POST' }),
  clearNotifications: () => request('/api/v1/notifications/clear', { method: 'POST' }),
  dismissNotification: (id) => request(`/api/v1/notifications/${id}`, { method: 'DELETE' }),
  audit: (limit = 300) => request(`/api/v1/audit?limit=${limit}`),
  plan: () => request('/api/v1/plan'),
  ingest: (type, text) => request(`/api/v1/ingest/${type}`, {
    method: 'POST', body: text,
    headers: { 'Content-Type': type === 'vpc_flow' ? 'text/plain' : 'application/json' },
  }),
  setKey: (k) => { try { sessionStorage.setItem('warden_api_key', k) } catch { /* ignore */ } },
}

export async function download(path, filename) {
  const headers = key() ? { 'X-API-Key': key() } : {}
  const res = await fetch(path, { headers })
  if (!res.ok) {
    let detail = res.statusText
    try { detail = (await res.json()).detail || detail } catch { /* ignore */ }
    throw new Error(detail)
  }
  const blob = await res.blob()
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  a.click()
  URL.revokeObjectURL(url)
}

// Chats with the AI are kept only in this browser tab, and are wiped when someone signs out.
export const CHAT_PREFIX = 'warden-ask-'
export function clearChats() {
  try {
    Object.keys(sessionStorage).filter((k) => k.startsWith(CHAT_PREFIX)).forEach((k) => sessionStorage.removeItem(k))
  } catch { /* storage not available */ }
}
