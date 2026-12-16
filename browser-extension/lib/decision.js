// Pure decision logic (no chrome.* calls) so it can be unit-tested with Node.
export const DEFAULTS = {
  backendUrl: 'http://localhost:8000',
  autoCheck: true,
  manualOnly: false,
  sensitivity: 'normal', // low = confirmed only | normal = confirmed + suspicious | high = also "caution"
  sendQuery: false,
  allowlist: [],
  timeoutMs: 15000,
}

const PRIVATE_V4 = [/^10\./, /^127\./, /^0\./, /^169\.254\./, /^192\.168\./, /^172\.(1[6-9]|2\d|3[01])\./, /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./]

export function hostIsLocalOrPrivate(host) {
  const h = String(host || '').toLowerCase().replace(/^\[|\]$/g, '')
  if (!h) return true
  if (h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local') || h.endsWith('.internal') || h.endsWith('.lan') || h.endsWith('.home.arpa')) return true
  if (/^\d+\.\d+\.\d+\.\d+$/.test(h)) return PRIVATE_V4.some((r) => r.test(h))
  if (h.includes(':')) return h === '::1' || h === '::' || /^f[cd]/.test(h) || /^fe[89ab]/.test(h) || h.startsWith('::ffff:')
  return !h.includes('.') // single-label intranet names
}

/** -> { skip: boolean, reason?: string }. Skips anything that is not a public http(s) page. */
export function shouldSkipUrl(rawUrl, settings = DEFAULTS) {
  let u
  try { u = new URL(rawUrl) } catch { return { skip: true, reason: 'invalid-url' } }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return { skip: true, reason: 'non-web-scheme' }
  if (u.username || u.password) return { skip: true, reason: 'credentials-in-url' }
  if (hostIsLocalOrPrivate(u.hostname)) return { skip: true, reason: 'local-or-private' }
  try {
    if (settings.backendUrl && new URL(settings.backendUrl).host === u.host) return { skip: true, reason: 'own-backend' }
  } catch { /* ignore malformed backend url */ }
  return { skip: false }
}

export function isAllowlisted(rawUrl, allowlist = []) {
  let host
  try { host = new URL(rawUrl).hostname.toLowerCase() } catch { return false }
  return allowlist.some((entry) => {
    const e = String(entry || '').trim().toLowerCase().replace(/^\*?\./, '')
    return e && (host === e || host.endsWith(`.${e}`))
  })
}

/** Privacy: drop the fragment always, and the query string unless the user opted in. */
export function prepareUrl(rawUrl, { sendQuery = false } = {}) {
  const u = new URL(rawUrl)
  u.hash = ''
  if (!sendQuery) u.search = ''
  return u.toString()
}

export const LABELS = {
  confirmed: 'Confirmed threat',
  suspicious: 'Suspicious',
  caution: 'Some risk signals',
  low: 'No known threats found',
  unknown: 'Unknown - threat-intel sources unavailable',
  error: 'Unable to check',
  skip: 'Not checked',
}

/**
 * result: { ok: true, data } from the backend | { ok: false, error } when unreachable/timeout/rate-limited.
 * Returns { action: 'block'|'confirm'|'allow'|'error', verdict, label, reasons[] }.
 * Failure is NEVER mapped to a "safe" outcome: it is the distinct action 'error'.
 */
export function decide(result, settings = DEFAULTS) {
  if (!result || result.ok !== true || !result.data) {
    return { action: 'error', verdict: 'error', label: LABELS.error, reasons: [result?.error || 'The CyberShield backend did not answer.'] }
  }
  const d = result.data
  const v = d.verdict
  const sens = settings.sensitivity || 'normal'
  const confirmed = (d.confirmed || []).map((c) => `Listed by ${c.source}: ${c.detail}`)
  const suspicious = (d.suspicious || []).map((s) => `${s.label}: ${s.explanation}`)
  if (v === 'confirmed') return { action: 'block', verdict: v, label: LABELS[v], reasons: confirmed }
  if (v === 'suspicious') return { action: sens === 'low' ? 'allow' : 'confirm', verdict: v, label: LABELS[v], reasons: suspicious }
  if (v === 'caution') return { action: sens === 'high' ? 'confirm' : 'allow', verdict: v, label: LABELS[v], reasons: suspicious }
  if (v === 'low' || v === 'unknown') return { action: 'allow', verdict: v, label: LABELS[v], reasons: [] }
  return { action: 'error', verdict: 'error', label: LABELS.error, reasons: ['Unrecognised answer from the backend.'] }
}

/** Full navigation decision incl. skip + allowlist. `result` is only needed when this returns needsCheck. */
export function planNavigation(rawUrl, settings) {
  if (!settings.autoCheck || settings.manualOnly) return { action: 'skip', reason: 'automatic-checking-off' }
  const s = shouldSkipUrl(rawUrl, settings)
  if (s.skip) return { action: 'skip', reason: s.reason }
  if (isAllowlisted(rawUrl, settings.allowlist)) return { action: 'skip', reason: 'allowlisted' }
  return { action: 'check' }
}

export function normaliseBackend(url) {
  const u = new URL(url)
  if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new Error('Backend URL must start with http:// or https://')
  return u.origin
}

export function parseAllowlist(text) {
  return [...new Set(String(text || '').split(/[\s,]+/).map((x) => x.trim().toLowerCase().replace(/^\*?\./, '')).filter((x) => /^[a-z0-9.-]+\.[a-z]{2,}$/.test(x)))]
}