// API client for the v3 modules. Own small request() so services/api.js stays untouched.
import { ApiError } from './api'

import { API_BASE } from '../config'
const BASE = API_BASE

function friendly(detail) {
  if (!detail) return null
  if (typeof detail === 'string') return detail
  if (Array.isArray(detail)) return detail.map((d) => (d.msg ? `${(d.loc || []).slice(1).join('.') || 'input'}: ${d.msg}` : String(d))).join('; ')
  return null
}

async function request(method, path, body, isForm = false) {
  let res
  try {
    res = await fetch(`${BASE}${path}`, {
      method,
      headers: body && !isForm ? { 'Content-Type': 'application/json' } : undefined,
      body: body ? (isForm ? body : JSON.stringify(body)) : undefined,
    })
  } catch {
    throw new ApiError('Cannot reach the CyberShield backend. Make sure it is running (uvicorn main:app --port 8000).', 0)
  }
  if (!res.ok) {
    let detail = null
    try { detail = friendly((await res.json()).detail) } catch { /* non-JSON error */ }
    const fallback = res.status === 429 ? 'Too many requests - please wait a moment.' : res.status >= 500 ? 'The server hit an error. Please try again.' : `Request failed (${res.status}).`
    throw new ApiError(detail || fallback, res.status)
  }
  return res.json()
}

export const moduleApi = {
  // overview + reports
  overview: (incidentId) => request('GET', `/overview${incidentId ? `?incident_id=${incidentId}` : ''}`),
  reportsHub: (kind) => request('GET', `/reports-hub/${kind}`),
  // incident
  incidentTypes: () => request('GET', '/incident/types'),
  incidentCreate: (incident_type, answers) => request('POST', '/incident', { incident_type, answers }),
  incidentList: () => request('GET', '/incident'),
  incidentGet: (id) => request('GET', `/incident/${id}`),
  incidentStep: (id, key, completed) => request('PATCH', `/incident/${id}/steps/${encodeURIComponent(key)}`, { completed }),
  incidentSummary: (id, close) => request('POST', `/incident/${id}/summary`, { close }),
  incidentDelete: (id) => request('DELETE', `/incident/${id}`),
  // network
  networkAudit: (body) => request('POST', '/network-audit', body),
  networkList: () => request('GET', '/network-audit'),
  networkGet: (id) => request('GET', `/network-audit/${id}`),
  // site
  siteAudit: (domain, authorized) => request('POST', '/site-audit', { domain, authorized }),
  siteList: () => request('GET', '/site-audit'),
  siteGet: (id) => request('GET', `/site-audit/${id}`),
  // login monitor
  loginStatus: () => request('GET', '/login-monitor/status'),
  loginPreview: (file) => { const f = new FormData(); f.append('file', file); return request('POST', '/login-monitor/preview', f, true) },
  loginAnalyzeFile: (file, mapping, useGeo, scope) => {
    const f = new FormData()
    f.append('file', file); f.append('mapping', JSON.stringify(mapping)); f.append('use_geo', String(!!useGeo)); f.append('scope', scope)
    return request('POST', '/login-monitor/analyze-file', f, true)
  },
  loginAnalyzeManual: (events, useGeo, scope) => request('POST', '/login-monitor/analyze-manual', { events, use_geo: !!useGeo, scope }),
  loginAudits: () => request('GET', '/login-monitor/audits'),
  loginAudit: (id) => request('GET', `/login-monitor/audits/${id}`),
  loginClear: () => request('DELETE', '/login-monitor/events'),
  // chatbot
  chatStatus: () => request('GET', '/chatbot/status'),
  chatSessions: () => request('GET', '/chatbot/sessions'),
  chatNew: () => request('POST', '/chatbot/sessions'),
  chatGet: (id) => request('GET', `/chatbot/sessions/${id}`),
  chatSend: (id, content, report_id) => request('POST', `/chatbot/sessions/${id}/messages`, { content, report_id: report_id || null }),
  chatClear: (id) => request('POST', `/chatbot/sessions/${id}/clear`),
  chatDelete: (id) => request('DELETE', `/chatbot/sessions/${id}`),
  history: () => request('GET', '/history?limit=30'),
}
