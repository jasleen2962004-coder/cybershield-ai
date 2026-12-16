// CyberShield AI - API service layer.
// Talks to the FastAPI backend. There is NO sample-data fallback for analyses:
// if the backend is down or a check fails, the caller gets an Error with a
// user-friendly message instead of a fabricated result.

const BASE = 'https://cybershield-ai-5uq2.onrender.com/api'

export class ApiError extends Error {
  constructor(message, status) {
    super(message)
    this.status = status
  }
}

function friendlyDetail(detail) {
  if (!detail) return null
  if (typeof detail === 'string') return detail
  if (Array.isArray(detail)) {
    return detail.map((d) => (d.msg ? `${(d.loc || []).slice(1).join('.') || 'input'}: ${d.msg}` : String(d))).join('; ')
  }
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
    try {
      detail = friendlyDetail((await res.json()).detail)
    } catch { /* non-JSON error */ }
    const fallback = res.status >= 500 ? 'The server hit an error while analysing this. Please try again.' : `Request failed (${res.status}).`
    throw new ApiError(detail || fallback, res.status)
  }
  return res.json()
}

const quiet = async (fn, fallback = null) => {
  try {
    return await fn()
  } catch (err) {
    console.warn('API unavailable:', err.message)
    return fallback
  }
}

export const api = {
  // ---- analyses (throw on failure) ----
  analyzeMessage: (text, useAi = true) => request('POST', '/analyze/message', { text, use_ai: useAi }),
  analyzeUrl: (url, active = false) => request('POST', '/analyze/url', { url, active }),
  analyzeScreenshot: (file) => {
    const form = new FormData()
    form.append('file', file)
    return request('POST', '/analyze/screenshot', form, true)
  },
  analyzeQr: (file, active = false) => {
    const form = new FormData()
    form.append('file', file)
    form.append('active', String(active))
    return request('POST', '/analyze/qr', form, true)
  },
  analyzePayment: (payload) => request('POST', '/analyze/payment', payload),
  investigate: ({ items, files, active, useAi }) => {
    const form = new FormData()
    form.append('items', JSON.stringify(items))
    form.append('active', String(!!active))
    form.append('use_ai', String(useAi !== false))
    files.forEach((f) => form.append('files', f))
    return request('POST', '/investigations', form, true)
  },
  submitReport: (id) => quiet(() => request('POST', `/report/${id}`, {}), { status: 'failed' }),

  // ---- reports ----
  downloadReport: async (analysisId) => {
    let res
    try {
      res = await fetch(`${BASE}/reports/${analysisId}/pdf`)
    } catch {
      throw new ApiError('Cannot reach the backend to download the report.', 0)
    }
    if (!res.ok) throw new ApiError('The report could not be generated. Please try again.', res.status)
    const blob = await res.blob()
    const cd = res.headers.get('content-disposition') || ''
    const name = (cd.match(/filename="?([^";]+)"?/) || [])[1] || `CyberShield-report-${analysisId}.pdf`
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = name
    document.body.appendChild(a)
    a.click()
    a.remove()
    setTimeout(() => URL.revokeObjectURL(url), 2000)
  },

  // ---- history / dashboard ----
  getHistory: () => quiet(() => request('GET', '/history'), []),
  getHistoryItem: (id) => request('GET', `/history/${id}`),
  getStats: () => quiet(() => request('GET', '/dashboard/stats')),
  getRiskOverTime: (period) => quiet(() => request('GET', `/risk-over-time?period=${period}`), { data: [] }),
  getInsight: () => quiet(() => request('GET', '/insight'), { insight: '' }),

  // ---- live threat intelligence ----
  getIntel: (f) => {
    const q = new URLSearchParams({ days: f.days, category: f.category, severity: f.severity, source: f.source, limit: f.limit || 25 })
    return request('GET', `/intel/summary?${q}`)
  },
  refreshIntel: () => request('POST', '/intel/refresh', {}),
  getSystemStatus: () => quiet(() => request('GET', '/system/status')),

  // ---- static content ----
  getTrainingQuestions: () => quiet(() => request('GET', '/training/questions')),
  getEducationLessons: () => quiet(() => request('GET', '/education/lessons')),
}
