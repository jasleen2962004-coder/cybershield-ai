import { decide, planNavigation, prepareUrl } from './lib/decision.js'
import { checkUrl } from './lib/api.js'
import { addWarning, clearLastCheck, getSettings, setLastCheck } from './lib/storage.js'

const BYPASS_MS = 5 * 60 * 1000

async function bypassed(host) {
  const key = `bypass:${host}`
  const v = (await chrome.storage.session.get(key))[key]
  if (v && v > Date.now()) return true
  if (v) await chrome.storage.session.remove(key)
  return false
}

async function runCheck(rawUrl, settings) {
  const result = await checkUrl(settings, prepareUrl(rawUrl, settings))
  const decision = decide(result, settings)
  return { decision, data: result.ok ? result.data : null, rejected: !!result.rejected }
}

async function handleNavigation(d, spa) {
  if (d.frameId !== 0) return // top-level navigations only
  const settings = await getSettings()
  const plan = planNavigation(d.url, settings)
  const host = new URL(d.url).hostname
  if (plan.action !== 'check') { if (plan.reason !== 'automatic-checking-off') await clearLastCheck(d.tabId); return }
  if (spa) { // same-site page changes inside an app (ChatGPT, YouTube...): re-check only when the site changed or last check failed
    const last = await getLastCheck(d.tabId)
    if (last && last.host === host && last.verdict !== 'error') return
  }
  if (await bypassed(host)) return
  const { decision, data, rejected } = await runCheck(d.url, settings)
  if (rejected) { await clearLastCheck(d.tabId); return }
  await setLastCheck(d.tabId, { host, at: Date.now(), verdict: decision.verdict, label: decision.label, action: decision.action, score: data?.risk_score ?? null, error: decision.verdict === 'error' ? decision.reasons[0] : null })
  if (decision.action === 'block' || decision.action === 'confirm') {
    await addWarning({ host, verdict: decision.verdict, label: decision.label, reasons: decision.reasons })
    const id = crypto.randomUUID()
    await chrome.storage.session.set({ [`w:${id}`]: { url: d.url, host, kind: decision.action, label: decision.label, reasons: decision.reasons.slice(0, 6), score: data?.risk_score ?? null, checkedAt: data?.checked_at ?? null } })
    chrome.tabs.update(d.tabId, { url: chrome.runtime.getURL(`warning.html?id=${id}`) })
  }
}

chrome.webNavigation.onBeforeNavigate.addListener((d) => handleNavigation(d, false))
chrome.webNavigation.onHistoryStateUpdated.addListener((d) => handleNavigation(d, true))

chrome.tabs.onRemoved.addListener((tabId) => { clearLastCheck(tabId) })

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    if (msg?.type === 'check-url') {
      const settings = await getSettings()
      const plan = planNavigation(msg.url, { ...settings, autoCheck: true, manualOnly: false })
      if (plan.action !== 'check') return sendResponse({ skipped: true, reason: plan.reason })
      const out = await runCheck(msg.url, settings)
      if (msg.tabId != null && !msg.manual) {
        await setLastCheck(msg.tabId, { host: new URL(msg.url).hostname, at: Date.now(), verdict: out.decision.verdict, label: out.decision.label, action: out.decision.action, score: out.data?.risk_score ?? null, error: out.decision.verdict === 'error' ? out.decision.reasons[0] : null })
      }
      return sendResponse(out)
    }
    if (msg?.type === 'allow-once' && msg.host) {
      await chrome.storage.session.set({ [`bypass:${msg.host}`]: Date.now() + BYPASS_MS })
      return sendResponse({ ok: true })
    }
    return sendResponse({ ok: false })
  })()
  return true // async response
})