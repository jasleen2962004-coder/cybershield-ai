import { useEffect, useState } from 'react'
import { ArrowLeft, ExternalLink, FileCheck2, LifeBuoy, ListChecks, ShieldAlert, Sparkles, Trash2, History } from 'lucide-react'
import { moduleApi } from '../../services/moduleApi'
import { Card, ErrorBanner, PrimaryButton, inputCls } from '../../components/Bits'
import { GaugeCard, IncidentTimeline, PanelCard, ProgressRing, SeverityChip, SeverityTable, fmt } from '../../components/viz'

const PHASES = [['immediate', 'Immediate actions (first hour)'], ['protect', 'Protect your accounts'], ['report', 'Report and get support'], ['monitor', 'Monitor afterwards']]

function Question({ q, value, onChange }) {
  const id = `q-${q.key}`
  if (q.kind === 'select') {
    return <select id={id} className={inputCls} value={value || ''} onChange={(e) => onChange(e.target.value)}><option value="">Choose…</option>{q.options.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}</select>
  }
  if (q.kind === 'multi') {
    const cur = value || []
    return (
      <div role="group" aria-labelledby={`${id}-l`} style={{ display: 'grid', gap: 6 }}>
        {q.options.map((o) => (
          <label key={o.value} className="text-sm text-gray-300" style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
            <input type="checkbox" checked={cur.includes(o.value)} onChange={(e) => onChange(e.target.checked ? [...cur, o.value] : cur.filter((v) => v !== o.value))} />{o.label}
          </label>
        ))}
      </div>
    )
  }
  return q.long
    ? <textarea id={id} className={inputCls} rows={3} maxLength={q.max} value={value || ''} onChange={(e) => onChange(e.target.value)} />
    : <input id={id} className={inputCls} maxLength={q.max} value={value || ''} onChange={(e) => onChange(e.target.value)} />
}

export default function IncidentAssistant() {
  const [meta, setMeta] = useState(null)
  const [list, setList] = useState([])
  const [view, setView] = useState('home')
  const [type, setType] = useState(null)
  const [answers, setAnswers] = useState({})
  const [inc, setInc] = useState(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)

  const refreshList = () => moduleApi.incidentList().then((r) => setList(r.items)).catch(() => {})
  useEffect(() => { moduleApi.incidentTypes().then(setMeta).catch(setError); refreshList() }, [])

  const submit = async () => {
    setBusy(true); setError(null)
    try { const r = await moduleApi.incidentCreate(type.key, answers); setInc(r); setView('detail'); refreshList() } catch (e) { setError(e) } finally { setBusy(false) }
  }
  const open = async (id) => { setError(null); try { setInc(await moduleApi.incidentGet(id)); setView('detail') } catch (e) { setError(e) } }
  const toggle = async (key, completed) => { try { setInc(await moduleApi.incidentStep(inc.id, key, completed)); refreshList() } catch (e) { setError(e) } }
  const summarize = async (close) => { try { setInc(await moduleApi.incidentSummary(inc.id, close)); refreshList() } catch (e) { setError(e) } }
  const remove = async (id) => { if (!window.confirm('Delete this incident record?')) return; try { await moduleApi.incidentDelete(id); setInc(null); setView('home'); refreshList() } catch (e) { setError(e) } }

  const warning = meta && <div className="viz-warn" role="note"><ShieldAlert size={16} aria-hidden="true" /><span><strong>Never enter secrets here.</strong> {meta.warning}</span></div>

  return (
    <div className="viz-page">
      <h1 style={{ fontSize: '1.4rem', fontWeight: 800 }}>Incident Response & Recovery Assistant</h1>
      <p className="viz-note" style={{ marginBottom: 12 }}>Tell us what happened and get a step-by-step recovery plan. The plan comes from curated playbooks; it is guidance, not legal or financial advice. This tool does not detect scams - use AI Scam Analysis for that.</p>
      <ErrorBanner error={error} onClose={() => setError(null)} />

      {view === 'home' && meta && (
        <div className="viz-grid">
          <div className="viz-span-8" style={{ display: 'grid', gap: 12 }}>
            {warning}
            <PanelCard title="What happened?" icon={LifeBuoy} expandable={false}>
              <div style={{ display: 'grid', gap: 10, gridTemplateColumns: 'repeat(auto-fill,minmax(15rem,1fr))' }}>
                {meta.types.map((t) => (
                  <button key={t.key} type="button" className="viz-kpi" style={{ textAlign: 'left', '--accent': '#3b82f6' }} onClick={() => { setType(t); setAnswers({}); setView('form') }}>
                    <strong style={{ fontSize: '0.85rem' }}>{t.label}</strong><div className="viz-kpi__sub">{t.description}</div>
                  </button>
                ))}
              </div>
            </PanelCard>
          </div>
          <div className="viz-span-4">
            <PanelCard title="Incident history" icon={History} expandable={false}>
              <SeverityTable caption="Past incidents" empty="No incidents yet." rows={list} columns={[
                { key: 'type_label', label: 'Incident', render: (r) => <button type="button" className="text-electric-400 underline" onClick={() => open(r.id)}>{r.type_label}</button> },
                { key: 'progress', label: 'Done', render: (r) => `${r.progress.pct}%` }, { key: 'status', label: 'Status' }]} />
            </PanelCard>
          </div>
        </div>
      )}

      {view === 'form' && type && (
        <Card className="max-w-3xl">
          <button type="button" className="viz-btn" onClick={() => setView('home')}><ArrowLeft size={14} aria-hidden="true" />Back</button>
          <h2 className="text-lg font-semibold mt-3 mb-1">{type.label}</h2>
          <div style={{ marginBottom: 12 }}>{warning}</div>
          <div style={{ display: 'grid', gap: 14 }}>
            {type.questions.map((q) => (
              <div key={q.key}>
                <label id={`q-${q.key}-l`} htmlFor={`q-${q.key}`} className="block text-sm font-medium text-gray-200 mb-1.5">{q.label}</label>
                <Question q={q} value={answers[q.key]} onChange={(v) => setAnswers((a) => ({ ...a, [q.key]: v }))} />
              </div>
            ))}
            <PrimaryButton onClick={submit} loading={busy} loadingLabel="Building your plan…">Build my recovery plan</PrimaryButton>
            <p className="viz-note">{meta.ai_available ? 'If an AI model is configured it may reorder and annotate the plan; the steps themselves always come from the curated playbook.' : 'AI personalisation is not configured - you will get the standard playbook, which is complete on its own.'}</p>
          </div>
        </Card>
      )}

      {view === 'detail' && inc && (
        <div style={{ display: 'grid', gap: 14 }}>
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            <button type="button" className="viz-btn" onClick={() => { setView('home'); refreshList() }}><ArrowLeft size={14} aria-hidden="true" />All incidents</button>
            <button type="button" className="viz-btn" onClick={() => remove(inc.id)}><Trash2 size={14} aria-hidden="true" />Delete</button>
          </div>
          <div className="viz-grid">
            <div className="viz-span-4"><GaugeCard title={inc.type_label} icon={ShieldAlert} value={inc.risk_score} label="Rule-based incident risk estimate" sub="Calculated from your answers - not a verified finding." /></div>
            <div className="viz-span-4">
              <PanelCard title="Recovery progress" icon={ListChecks} accent="green" expandable={false}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 16 }}><ProgressRing pct={inc.progress.pct} size={84} label="Recovery progress" />
                  <div><strong>{inc.progress.done} of {inc.progress.total} steps</strong><div className="viz-note">Status: {inc.status}</div><div className="viz-note">Reported {fmt(inc.created_at)}</div></div></div>
              </PanelCard>
            </div>
            <div className="viz-span-4">
              <PanelCard title="Identified risks" icon={ShieldAlert} accent="red" expandable={false}>
                <SeverityTable caption="Identified risks" rows={inc.risks} columns={[{ key: 'severity', label: 'Severity', severity: true }, { key: 'title', label: 'Risk', render: (r) => <span title={r.detail}>{r.title}{r.source === 'ai' ? ' (AI, unverified)' : ''}</span> }]} />
              </PanelCard>
            </div>
          </div>
          <div className="viz-note" role="status" style={{ display: 'flex', gap: 6, alignItems: 'center' }}><Sparkles size={13} aria-hidden="true" />{inc.ai_note}</div>
          {inc.ai_summary && <Card><p className="text-sm text-gray-200">{inc.ai_summary}</p><p className="viz-note mt-1">AI-generated, unverified.</p></Card>}
          <div className="viz-grid">
            <div className="viz-span-7" style={{ display: 'grid', gap: 12 }}>
              {PHASES.map(([ph, label]) => {
                const steps = inc.steps.filter((s) => s.phase === ph)
                if (!steps.length) return null
                return (
                  <PanelCard key={ph} title={label} icon={ListChecks} accent={ph === 'immediate' ? 'red' : ph === 'report' ? 'teal' : 'blue'} expandable={false}>
                    <ul style={{ listStyle: 'none', margin: 0, padding: 0, display: 'grid', gap: 10 }}>
                      {steps.map((s) => (
                        <li key={s.step_key}>
                          <label style={{ display: 'flex', gap: 10, alignItems: 'flex-start', cursor: 'pointer' }}>
                            <input type="checkbox" style={{ marginTop: 4 }} checked={s.completed} onChange={(e) => toggle(s.step_key, e.target.checked)} />
                            <span><strong className="text-sm" style={{ textDecoration: s.completed ? 'line-through' : 'none', color: s.completed ? '#8b97ad' : '#f1f5f9' }}>{s.title}</strong>
                              <span className="block text-sm text-gray-400">{s.detail}</span>
                              {s.ai_note && <span className="block text-xs text-amber-300 mt-0.5">AI note (unverified): {s.ai_note}</span>}</span>
                          </label>
                        </li>
                      ))}
                    </ul>
                  </PanelCard>
                )
              })}
            </div>
            <div className="viz-span-5" style={{ display: 'grid', gap: 12, alignContent: 'start' }}>
              <PanelCard title="Incident timeline" subtitle="Completion times you recorded" accent="purple" expandable><IncidentTimeline steps={inc.steps} started={inc.created_at} /></PanelCard>
              <PanelCard title="Official reporting & support" accent="teal" expandable={false}>
                <ul style={{ listStyle: 'none', margin: 0, padding: 0, display: 'grid', gap: 8 }}>
                  {inc.resources.map((r) => (
                    <li key={r.key} className="text-sm">
                      {r.url ? <a className="text-electric-400 underline" href={r.url} target="_blank" rel="noreferrer noopener">{r.label}<ExternalLink size={11} style={{ display: 'inline', marginLeft: 4 }} aria-hidden="true" /></a> : <strong>{r.label}</strong>}
                      <span className="viz-chip viz-chip--neutral" style={{ marginLeft: 6 }}>{r.region}</span>{r.verify_locally && <span className="viz-chip viz-chip--medium" style={{ marginLeft: 4 }}>verify locally</span>}
                      <div className="viz-note">{r.note}</div>
                    </li>
                  ))}
                </ul>
                <p className="viz-note" style={{ marginTop: 8 }}>A fixed, hand-checked list - never model-generated. Always confirm contact details on the organisation’s own official website.</p>
              </PanelCard>
            </div>
          </div>
          <PanelCard title="Final incident summary" icon={FileCheck2} expandable={false} accent="green"
            actions={<><button type="button" className="viz-btn" onClick={() => summarize(false)}>Generate &amp; save</button><button type="button" className="viz-btn" onClick={() => summarize(true)}>Save &amp; close incident</button></>}>
            {inc.final_summary ? <pre className="viz-code" style={{ whiteSpace: 'pre-wrap' }}>{inc.final_summary}</pre> : <p className="viz-note">No summary saved yet. Generate one when you have worked through the steps - it is saved with the incident.</p>}
          </PanelCard>
        </div>
      )}
    </div>
  )
}
