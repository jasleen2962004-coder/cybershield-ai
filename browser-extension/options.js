import { DEFAULTS, normaliseBackend, parseAllowlist } from './lib/decision.js'
import { ping } from './lib/api.js'
import { clearAll, clearWarnings, getSettings, getWarnings, saveSettings } from './lib/storage.js'

const $ = (id) => document.getElementById(id)
async function load() {
  const s = await getSettings()
  $('backend').value = s.backendUrl; $('auto').checked = s.autoCheck; $('manualOnly').checked = s.manualOnly
  $('sendQuery').checked = s.sendQuery; $('sens').value = s.sensitivity; $('allow').value = s.allowlist.join('\n')
  const w = await getWarnings()
  $('hist').replaceChildren(...(w.length ? w.map((x) => { const li = document.createElement('li'); li.textContent = `${new Date(x.at).toLocaleString()} - ${x.host}: ${x.label}`; return li }) : [Object.assign(document.createElement('li'), { className: 'muted', textContent: 'No warnings recorded.' })]))
}

$('save').addEventListener('click', async () => {
  try {
    const origin = normaliseBackend($('backend').value.trim())
    if (!['http://localhost:8000', 'http://127.0.0.1:8000'].includes(origin)) {
      const ok = await chrome.permissions.request({ origins: [`${origin}/*`] })
      if (!ok) { $('saveOut').textContent = 'Permission to contact that backend was not granted - settings not saved.'; return }
    }
    await saveSettings({ ...DEFAULTS, backendUrl: origin, autoCheck: $('auto').checked, manualOnly: $('manualOnly').checked, sendQuery: $('sendQuery').checked, sensitivity: $('sens').value, allowlist: parseAllowlist($('allow').value) })
    $('saveOut').textContent = 'Saved.'; load()
  } catch (e) { $('saveOut').textContent = e.message }
})
$('test').addEventListener('click', async () => {
  $('testOut').textContent = 'Testing…'
  try { $('testOut').textContent = (await ping({ backendUrl: $('backend').value.trim() })) ? 'Backend reachable.' : 'Cannot reach the backend (check the URL, that it is running, and the permission).' } catch (e) { $('testOut').textContent = e.message }
})
$('clearHist').addEventListener('click', async () => { await clearWarnings(); load() })
$('clearAll').addEventListener('click', async () => { if (confirm('Delete all CyberShield extension data (settings and warning history)?')) { await clearAll(); await chrome.storage.session.clear(); load() } })
load()
