import { DEFAULTS } from './decision.js'

const MAX_WARNINGS = 50

export async function getSettings() {
  const { settings } = await chrome.storage.local.get('settings')
  return { ...DEFAULTS, ...(settings || {}) }
}
export const saveSettings = (settings) => chrome.storage.local.set({ settings })

// Only WARNINGS are kept (host + verdict + time). Ordinary browsing is never recorded.
export async function addWarning(entry) {
  const { warnings = [] } = await chrome.storage.local.get('warnings')
  warnings.unshift({ host: entry.host, verdict: entry.verdict, label: entry.label, reasons: (entry.reasons || []).slice(0, 3), at: new Date().toISOString() })
  await chrome.storage.local.set({ warnings: warnings.slice(0, MAX_WARNINGS) })
}
export async function getWarnings() { return (await chrome.storage.local.get('warnings')).warnings || [] }
export const clearWarnings = () => chrome.storage.local.remove('warnings')
export const clearAll = () => chrome.storage.local.clear()

// Per-tab last result lives in session storage (memory only, wiped when the browser closes). Host + verdict only.
export const setLastCheck = (tabId, data) => chrome.storage.session.set({ [`last:${tabId}`]: data })
export async function getLastCheck(tabId) { return (await chrome.storage.session.get(`last:${tabId}`))[`last:${tabId}`] || null }
export const clearLastCheck = (tabId) => chrome.storage.session.remove(`last:${tabId}`)
