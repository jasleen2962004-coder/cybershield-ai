// Talks ONLY to the user's own CyberShield backend. No third-party endpoints, no API keys.
import { normaliseBackend } from './decision.js'

// "localhost" can resolve to IPv6 (::1) while the backend listens on IPv4 only (or the other way round),
// so for the usual local setup we try both spellings before giving up.
export function candidates(base) {
  const out = [base]
  const u = new URL(base)
  if (u.hostname === 'localhost') { u.hostname = '127.0.0.1'; out.push(u.origin) }
  else if (u.hostname === '127.0.0.1') { u.hostname = 'localhost'; out.push(u.origin) }
  return out
}

async function attempt(base, url, timeoutMs) {
  const ctl = new AbortController()
  const timer = setTimeout(() => ctl.abort(), timeoutMs)
  try {
    const r = await fetch(`${base}/api/extension/check`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ url }), signal: ctl.signal, credentials: 'omit', cache: 'no-store',
    })
    if (r.status === 422) return { ok: false, rejected: true, error: 'The backend does not check this kind of address.' }
    if (r.status === 429) return { ok: false, error: 'The backend rate limit was reached. Try again in a minute.' }
    if (!r.ok) return { ok: false, error: `The backend answered with HTTP ${r.status}.` }
    try { return { ok: true, data: await r.json() } } catch { return { ok: false, error: 'The backend sent an answer the extension could not read.' } }
  } catch (e) {
    return { ok: false, network: true, timeout: e?.name === 'AbortError', detail: e?.message || String(e) }
  } finally { clearTimeout(timer) }
}

export async function checkUrl(settings, url) {
  let base
  try { base = normaliseBackend(settings.backendUrl) } catch (e) { return { ok: false, error: e.message } }
  const timeoutMs = settings.timeoutMs || 15000
  let last
  for (const b of candidates(base)) {
    last = await attempt(b, url, timeoutMs)
    if (!last.network) return last        // the backend answered (even if with an error) - stop here
    if (last.timeout) break               // answered too slowly: do not wait again on another address
  }
  return { ok: false, error: last.timeout
    ? `The backend at ${base} did not answer within ${Math.round(timeoutMs / 1000)} seconds.`
    : `Cannot reach the CyberShield backend at ${base} (${last.detail}). Is it running? Check the address in Settings.` }
}

export async function ping(settings) {
  try {
    const base = normaliseBackend(settings.backendUrl)
    for (const b of candidates(base)) {
      try { const r = await fetch(`${b}/api/extension/ping`, { cache: 'no-store', credentials: 'omit' }); if (r.ok) return true } catch { /* try next */ }
    }
  } catch { /* bad url */ }
  return false
}