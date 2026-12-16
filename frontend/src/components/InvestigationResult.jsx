import { useState } from 'react'
import { Network, FileSearch, GitMerge, ShieldCheck, Info } from 'lucide-react'
import RiskMeter from './RiskMeter'
import { Card, SectionTitle, Badge, RiskBadge, IndicatorRow } from './Bits'
import InvestigationGraph from './InvestigationGraph'
import HighlightedMessage from './analysis/HighlightedMessage'
import AiAnalysisPanel from './analysis/AiAnalysisPanel'
import UrlReportPanel from './analysis/UrlReportPanel'
import ReportButton from './analysis/ReportButton'
import { EntityChips } from './AnalysisResult'

export default function InvestigationResult({ result, onReset }) {
  const inv = result.investigation
  const [selected, setSelected] = useState(inv.evidence[0]?.id)
  const [entity, setEntity] = useState(null)
  const ev = inv.evidence.find((e) => e.id === selected)
  const ent = entity && inv.graph.nodes.find((n) => n.id === entity)
  const sevTone = { low: 'low', medium: 'medium', high: 'high', critical: 'critical' }

  return (
    <div className="space-y-4 animate-fade-in">
      <Card>
        <h2 className="text-lg font-bold text-white mb-2">Investigation Summary</h2>
        <div className="grid sm:grid-cols-[auto_1fr] gap-6 items-center">
          <div className="flex justify-center"><RiskMeter score={result.risk_score} level={result.risk_level} size={170} /></div>
          <div>
            <p className="text-white font-semibold">{result.scam_type}</p>
            <p className="text-sm text-gray-300 mt-1">{result.explanation}</p>
            <p className="text-[11px] text-gray-500 mt-2">{inv.overall.method}</p>
            <p className="text-[11px] text-gray-500">Highest individual score {inv.overall.base} + corroboration bonus {inv.overall.corroboration_bonus}.</p>
          </div>
        </div>
      </Card>

      <Card>
        <SectionTitle icon={Network}>Evidence graph</SectionTitle>
        <InvestigationGraph graph={inv.graph} selectedId={selected} onSelectEvidence={(id) => { setSelected(id); setEntity(null) }} onSelectEntity={setEntity} />
        <div className="flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-gray-500 mt-2">
          <span><b className="text-red-300">Red outline</b> = indicator appearing in 2+ items</span>
          <span><b className="text-amber-300">Dashed amber</b> = similar wording</span>
          <span>Click an item to open its analysis</span>
        </div>
        <p className="text-xs text-amber-200/90 bg-amber-500/10 border border-amber-500/30 rounded-lg px-3 py-2 mt-3 flex gap-2"><Info size={14} className="shrink-0 mt-0.5" />{inv.relationship_caveat}</p>
        {ent && (
          <div className="mt-3 p-3 rounded-xl bg-navy-900 border border-navy-600 text-sm">
            <p className="text-gray-200 break-all"><b>{ent.type.replace('_', ' ')}:</b> {ent.value}</p>
            <p className="text-xs text-gray-400 mt-1">Appears in: {ent.evidence_ids.join(', ') || '—'}</p>
          </div>
        )}
      </Card>

      <Card>
        <SectionTitle icon={GitMerge}>Detected patterns &amp; relationships</SectionTitle>
        {inv.patterns.length === 0 ? <p className="text-sm text-gray-400">No indicators were shared between the items you submitted.</p> : (
          <div className="space-y-2">
            {inv.patterns.map((p, i) => (
              <div key={i} className="p-2.5 rounded-lg bg-navy-900 border border-navy-700">
                <div className="flex items-start justify-between gap-2"><p className="text-sm text-gray-200">{p.label}</p><Badge tone={sevTone[p.severity]}>{p.severity}</Badge></div>
                <p className="text-xs text-gray-400 mt-1">{p.explanation}</p>
                <p className="text-[11px] text-gray-500 mt-1">Evidence: {p.evidence_ids.join(', ')}</p>
              </div>
            ))}
          </div>
        )}
      </Card>

      <Card>
        <SectionTitle icon={FileSearch}>Evidence items</SectionTitle>
        <div className="flex flex-wrap gap-2 mb-3">
          {inv.evidence.map((e) => (
            <button key={e.id} onClick={() => setSelected(e.id)}
              className={`px-3 py-1.5 rounded-lg text-xs border transition-colors ${selected === e.id ? 'bg-electric-600 border-electric-500 text-white' : 'bg-navy-900 border-navy-600 text-gray-300 hover:border-electric-500/50'}`}>
              {e.label} · {e.analysis.risk_score}%
            </button>
          ))}
        </div>
        {ev && <EvidenceDetail ev={ev} />}
      </Card>

      <Card>
        <SectionTitle>Extracted entities</SectionTitle>
        <EntityChips entities={result.extracted_entities} />
        {!Object.values(result.extracted_entities || {}).some((v) => v?.length) && <p className="text-sm text-gray-400">None found.</p>}
      </Card>

      <Card>
        <SectionTitle icon={ShieldCheck}>Recommended safety actions</SectionTitle>
        <ol className="space-y-1.5">{result.recommended_action.map((a, i) => <li key={i} className="text-sm text-gray-300 flex gap-2"><span className="text-electric-400 font-semibold">{i + 1}.</span>{a}</li>)}</ol>
        <details className="mt-4 text-xs text-gray-400">
          <summary className="cursor-pointer text-gray-300 font-medium">Limitations</summary>
          <ul className="mt-2 list-disc pl-5 space-y-1">{result.limitations.map((l, i) => <li key={i}>{l}</li>)}</ul>
        </details>
        <ReportButton result={result} className="mt-5" />
        {onReset && <button onClick={onReset} className="mt-3 w-full py-2.5 rounded-xl bg-navy-700 hover:bg-navy-600 text-sm font-semibold text-gray-200">Start a new investigation</button>}
      </Card>
    </div>
  )
}

function EvidenceDetail({ ev }) {
  const a = ev.analysis
  const text = a.extracted_text || (ev.type === 'message' ? ev.value : null)
  return (
    <div className="p-3 rounded-xl bg-navy-900 border border-navy-600">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-sm text-white font-semibold">{ev.label}</p>
        <RiskBadge level={a.risk_level} score={a.risk_score} />
      </div>
      <p className="text-xs text-gray-400 break-all mt-1">{ev.type === 'screenshot' ? `File: ${ev.value}` : ev.value.replace(/^http/i, 'hxxp').slice(0, 300)}</p>
      <p className="text-sm text-gray-300 mt-2">{a.summary}</p>
      {a.scam_type && <p className="text-xs text-gray-400 mt-1">Classification: <b className="text-gray-200">{a.scam_type}</b></p>}
      {a.qr_codes?.length > 0 && <p className="text-xs text-teal-400 mt-1">Contains {a.qr_codes.length} QR code(s): {a.qr_codes.map((q) => q.kind).join(', ')}</p>}
      {a.highlights?.length > 0 && text && <HighlightedMessage text={text} highlights={a.highlights} />}
      <AiAnalysisPanel ai={a.ai_analysis} ml={a.ml_prediction} />
      <UrlReportPanel report={a.url_report} />
      {!a.url_report && a.findings?.length > 0 && (
        <div className="mt-3">{a.findings.map((f, i) => <IndicatorRow key={i} label={f.label} explanation={f.explanation} />)}</div>
      )}
      <EntityChips entities={a.entities} />
    </div>
  )
}
