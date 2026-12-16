import { LABELS } from './lib/decision.js'
import { getLastCheck, getSettings } from './lib/storage.js'

const $ = (id) => document.getElementById(id)
const text = (el, t) => { el.textContent = t }
function list(el, items, empty) {
  el.replaceChildren()
  if (!items.length) { const li = document.createElement('li'); li.className = 'muted'; li.textContent = empty; el.append(li); return }
  for (const t of items) { const li = document.createElement('li'); li.textContent = t; el.append(li) }
}
function render(out, host) {
  const d = out.decision
  const b = $('status'); b.className = `badge ${d.verdict}`; text(b, d.label)
  text($('host'), host || '')
  text($('score'), out.data ? `Risk score ${out.data.risk_score}/100 (${out.data.risk_level})` : '')
  text($('notice'), d.verdict === 'error' ? `${d.reasons[0]} The page was NOT marked safe.` : d.verdict === 'unknown' ? 'No threat-intelligence source could be queried, so low risk cannot be claimed.' : '')
  list($('threats'), out.data ? out.data.confirmed.map((c) => `${c.source}: ${c.detail}`) : [], 'No confirmed listings')
  list($('warnings'), out.data ? out.data.suspicious.map((s) => `${s.label}: ${s.explanation}`) : [], 'None')
  text($('last'), out.data ? `${new Date(out.data.checked_at).toLocaleString()}${out.data.cached ? ' (cached)' : ''}` : 'Check failed')
}

async function checkTab() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true })
  if (!tab?.url) { text($('host'), 'No page selected.'); return }
  const host = (() => { try { return new URL(tab.url).hostname } catch { return '' } })()
  const settings = await getSettings()
  const out = await chrome.runtime.sendMessage({ type: 'check-url', url: tab.url, tabId: tab.id })
  if (out?.skipped) {
    const b = $('status'); b.className = 'badge skip'; text(b, LABELS.skip)
    text($('host'), host || tab.url.slice(0, 40)); text($('notice'), `Not checked (${out.reason}). Browser, local and private pages are never sent to the backend.`)
    return
  }
  render(out, host)
  if (settings.manualOnly) text($('notice'), 'Manual-only mode is on: pages are only checked when you ask.')
}

async function initial() {
  // Always check live when the popup opens - never show an old saved result (it may be a stale "unable to check").
  text($('status'), 'Checking…'); $('status').className = 'badge skip'
  await checkTab()
}

$('recheck').addEventListener('click', checkTab)
$('opts').addEventListener('click', (e) => { e.preventDefault(); chrome.runtime.openOptionsPage() })
$('manual').addEventListener('submit', async (e) => {
  e.preventDefault()
  text($('manualOut'), 'Checking…')
  const out = await chrome.runtime.sendMessage({ type: 'check-url', url: $('url').value.trim(), manual: true })
  if (out?.skipped) return text($('manualOut'), `Not checked (${out.reason}). Only public http(s) addresses can be checked.`)
  const d = out.decision
  text($('manualOut'), `${d.label}${out.data ? ` - risk ${out.data.risk_score}/100` : ''}${d.reasons.length ? `: ${d.reasons[0]}` : ''}`)
})
initial()