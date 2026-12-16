import { useEffect, useRef, useState } from 'react'
import { BookOpen, Bot, ExternalLink, Eraser, FileText, MessageSquare, MessageSquarePlus, Send, Trash2, User, UserRound } from 'lucide-react'
import { moduleApi } from '../../services/moduleApi'
import { ErrorBanner, inputCls } from '../../components/Bits'
import SafeMarkdown from '../../components/SafeMarkdown'
import { PanelCard } from '../../components/viz'
import CyberRobot from '../../components/chatbot/CyberRobot'
import '../../styles/chatbot.css'

export default function SecurityChatbot() {
  const [status, setStatus] = useState(null)
  const [sessions, setSessions] = useState([])
  const [sid, setSid] = useState(null)
  const [msgs, setMsgs] = useState([])
  const [text, setText] = useState('')
  const [reports, setReports] = useState([])
  const [reportId, setReportId] = useState('')
  const [typing, setTyping] = useState(false)
  const [notice, setNotice] = useState(null)
  const [resources, setResources] = useState([])
  const [error, setError] = useState(null)
  const endRef = useRef(null)

  const loadSessions = () => moduleApi.chatSessions().then((r) => setSessions(r.items)).catch(() => {})
  useEffect(() => { moduleApi.chatStatus().then(setStatus).catch(setError); loadSessions(); moduleApi.history().then((r) => setReports(r)).catch(() => {}) }, [])
  useEffect(() => { endRef.current?.scrollIntoView({ behavior: 'smooth', block: 'end' }) }, [msgs, typing])

  const open = async (id) => { setError(null); setNotice(null); setResources([]); try { const s = await moduleApi.chatGet(id); setSid(id); setMsgs(s.messages) } catch (e) { setError(e) } }
  const create = async () => { try { const s = await moduleApi.chatNew(); setSid(s.id); setMsgs([]); setNotice(null); setResources([]); loadSessions(); return s.id } catch (e) { setError(e); return null } }
  const send = async (content) => {
    const q = (content ?? text).trim()
    if (!q || typing) return
    let id = sid
    if (!id) id = await create()
    if (!id) return
    setText(''); setNotice(null); setTyping(true)
    setMsgs((m) => [...m, { id: `tmp-${Date.now()}`, role: 'user', content: q, report_id: reportId || null }])
    try {
      const r = await moduleApi.chatSend(id, q, reportId ? Number(reportId) : null)
      if (r.status === 'ok') { setMsgs((m) => [...m, r.message]); setResources(r.resources || []) }
      else { setMsgs((m) => m.slice(0, -1)); setText(q); setNotice({ status: r.status, message: r.message }) }
      loadSessions()
    } catch (e) { setMsgs((m) => m.slice(0, -1)); setText(q); setError(e) } finally { setTyping(false) }
  }
  const clear = async () => { if (!sid) return; try { await moduleApi.chatClear(sid); setMsgs([]); setResources([]); loadSessions() } catch (e) { setError(e) } }
  const del = async () => {
    if (!sid || !window.confirm('Delete this conversation?')) return
    try { await moduleApi.chatDelete(sid); setSid(null); setMsgs([]); setResources([]); loadSessions() } catch (e) { setError(e) }
  }
  const off = status && !status.configured

  return (
    <div className="cb-page">
      <header className="cb-head">
        <ShieldLogo className="cb-logo" />
        <div>
          <h1 className="cb-title">AI Cybersecurity <span>Chatbot</span></h1>
          <p className="cb-sub">A knowledge assistant for phishing, malware, passwords, identity theft and what to do after an incident. It is not a scam detector - use AI Scam Analysis to check a specific message. Never type passwords, OTPs or card numbers.</p>
        </div>
      </header>
      <ErrorBanner error={error} onClose={() => setError(null)} />
      {off && <div className="viz-warn" role="status" style={{ marginBottom: 12 }}><Bot size={16} aria-hidden="true" /><span><strong>Chatbot not configured.</strong> {status.message}</span></div>}
      <div className="cb-layout">
        <aside className="cb-robot" aria-label="Your Digital Safety Companion">
          <CyberRobot className="cb-robot__svg" />
          <div className="cb-robot__tag">
            <ShieldMini />
            <div><p>Your Digital<br />Safety Companion.</p><i aria-hidden="true" /></div>
          </div>
        </aside>

        <div className="cb-chat">
          <PanelCard title="Chat" icon={UserRound} accent="teal" expandable actions={sid && <><button type="button" className="viz-iconbtn" onClick={clear} aria-label="Clear chat messages" title="Clear chat"><Eraser size={14} /></button><button type="button" className="viz-iconbtn" onClick={del} aria-label="Delete conversation" title="Delete conversation"><Trash2 size={14} /></button></>}>
            <div className="cb-scroll" aria-live="polite" aria-label="Conversation">
              {msgs.length === 0 && !typing && (
                <div><p className="viz-note mb-2" style={{ fontSize: '0.85rem', color: '#d6e0f8' }}>{off ? 'Suggested questions (available once the chatbot is configured):' : 'Try some of these:'}</p>
                  <div className="cb-chips">{(status?.suggested_questions || []).map((q) => <button key={q} type="button" className="cb-pill" disabled={off} onClick={() => send(q)}>{q}</button>)}</div></div>)}
              {msgs.map((m) => (
                <div key={m.id} className={`cb-msg ${m.role === 'user' ? 'cb-msg--user' : ''}`}>
                  {m.role !== 'user' && <Bot size={16} className="text-teal-400" aria-label="Assistant" />}
                  <div className="cb-bubble">
                    {m.role === 'user' ? <p className="text-sm" style={{ whiteSpace: 'pre-wrap' }}>{m.report_id && <span className="viz-chip viz-chip--info" style={{ marginRight: 6 }}><FileText size={10} aria-hidden="true" />report #{m.report_id}</span>}{m.content}</p> : <SafeMarkdown text={m.content} />}
                  </div>
                  {m.role === 'user' && <User size={16} className="text-gray-400" aria-label="You" />}
                </div>
              ))}
              {typing && <p className="viz-note" role="status">Assistant is typing…</p>}
              <div ref={endRef} />
            </div>
            {notice && <div className="viz-warn mt-2" role="alert"><span>{notice.status === 'rate_limited' ? 'Rate limit reached: ' : notice.status === 'not_configured' ? 'Not configured: ' : 'Error: '}{notice.message}</span></div>}
            {msgs.length > 0 && <p className="viz-note mt-2">{status?.disclaimer || 'AI-generated, may be inaccurate - verify with official sources.'}</p>}
            <div style={{ display: 'grid', gap: 12, marginTop: 14 }}>
              <label className="cb-label">Ask about a report (optional)
                <select className={`${inputCls} cb-input`} value={reportId} onChange={(e) => setReportId(e.target.value)} disabled={off}>
                  <option value="">None</option>{reports.map((r) => <option key={r.id} value={r.id}>#{r.id} · {r.input_type} · {r.scam_type} ({r.risk_level})</option>)}
                </select></label>
              <div className="cb-compose">
                <textarea className={`${inputCls} cb-input`} rows={2} maxLength={2000} value={text} disabled={off || typing} aria-label="Your question" placeholder="Ask a cybersecurity question…"
                  onChange={(e) => setText(e.target.value)} onKeyDown={(e) => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); send() } }} />
                <button type="button" className="cb-send" onClick={() => send()} disabled={off || typing || !text.trim()} aria-label="Send message"><Send size={22} aria-hidden="true" /></button>
              </div>
            </div>
          </PanelCard>
        </div>

        <div className="cb-side">
          <PanelCard title="Conversations" icon={MessageSquare} expandable={false}>
            <button type="button" className="cb-pill cb-pill--wide" onClick={create} disabled={off}><MessageSquarePlus size={16} aria-hidden="true" /><span>New chat</span></button>
            <ul className="cb-convs">
              {sessions.length === 0 && <li className="viz-note">No conversations yet.</li>}
              {sessions.map((s) => <li key={s.id}><button type="button" className={`cb-pill cb-pill--wide ${s.id === sid ? 'cb-pill--active' : ''}`} onClick={() => open(s.id)}><span>{s.title}</span></button></li>)}
            </ul>
          </PanelCard>
          <PanelCard title="Official resources" subtitle="Curated list, not model-generated" icon={BookOpen} accent="purple" expandable={false}>
            {resources.length === 0 ? <p className="viz-note" style={{ fontSize: '0.8rem', color: '#c4d0ee' }}>Relevant official sources appear here next to each answer.</p> : (
              <ul className="cb-res">
                {resources.map((r) => <li key={r.label} className="text-sm">{r.url ? <a className="underline" href={r.url} target="_blank" rel="noreferrer noopener">{r.label}<ExternalLink size={11} style={{ display: 'inline', marginLeft: 4 }} aria-hidden="true" /></a> : <strong>{r.label}</strong>}
                  <span className="viz-chip viz-chip--neutral" style={{ marginLeft: 6 }}>{r.region}</span>{r.verify_locally && <span className="viz-chip viz-chip--medium" style={{ marginLeft: 4 }}>verify locally</span>}</li>)}
              </ul>)}
          </PanelCard>
        </div>
      </div>
    </div>
  )
}

// Small decorative SVGs (aria-hidden) for the header logo and the tagline badge.
function ShieldLogo({ className }) {
  return (
    <svg className={className} viewBox="0 0 48 56" aria-hidden="true" focusable="false">
      <defs><linearGradient id="cb-sh" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stopColor="#38e1ff" /><stop offset="1" stopColor="#6366f1" /></linearGradient></defs>
      <path d="M24 3 L43 10 V28 Q43 44 24 53 Q5 44 5 28 V10 Z" fill="rgba(15,30,90,0.85)" stroke="url(#cb-sh)" strokeWidth="3" strokeLinejoin="round" />
      <rect x="16" y="24" width="16" height="13" rx="3" fill="#eaf2ff" />
      <path d="M19.5 24 v-4 a4.5 4.5 0 0 1 9 0 v4" fill="none" stroke="#eaf2ff" strokeWidth="3" strokeLinecap="round" />
      <circle cx="24" cy="30.5" r="2" fill="#2563eb" />
    </svg>
  )
}
function ShieldMini() {
  return (
    <svg width="34" height="38" viewBox="0 0 48 56" aria-hidden="true" focusable="false">
      <path d="M24 3 L43 10 V28 Q43 44 24 53 Q5 44 5 28 V10 Z" fill="rgba(37,99,235,0.35)" stroke="#60a5fa" strokeWidth="3.5" strokeLinejoin="round" />
      <path d="M24 17 L33 21 V28 Q33 36 24 40 Q15 36 15 28 V21 Z" fill="#93c5fd" opacity="0.9" />
    </svg>
  )
}