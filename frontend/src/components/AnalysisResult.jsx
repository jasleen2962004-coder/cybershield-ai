import { ShieldAlert, RotateCcw, Flag, Info, ScanSearch } from 'lucide-react'
import RiskMeter from './RiskMeter'
import { Card, SectionTitle, Badge } from './Bits'
import { api } from '../services/api'
import ReportButton from './analysis/ReportButton'
import { DetectionSummaryCard, WhatToDoCard } from './analysis/ResultPanels'

const ENTITY_TONES = { urls: 'high', phone_numbers: 'medium', emails: 'medium', upi_ids: 'high', bank_accounts: 'high', ifsc_codes: 'medium', amounts: 'neutral' }
const ENTITY_LABELS = { urls: 'Link', phone_numbers: 'Phone', emails: 'E-mail', upi_ids: 'UPI', bank_accounts: 'Account', ifsc_codes: 'IFSC', amounts: 'Amount' }

// Still exported: InvestigationResult.jsx imports it.
export function EntityChips({ entities }) {
  const rows = Object.entries(entities || {}).filter(([k, v]) => ENTITY_LABELS[k] && Array.isArray(v) && v.length)
  if (!rows.length) return null
  return (
    <div className="flex flex-wrap gap-2 mt-2">
      {rows.flatMap(([k, v]) => v.map((x) => (
        <Badge key={`${k}${x}`} tone={ENTITY_TONES[k]}>{ENTITY_LABELS[k]}: {k === 'urls' ? x.replace(/^http/i, 'hxxp') : x}</Badge>
      )))}
    </div>
  )
}

// ONE result layout for Message, URL, Screenshot and UPI / QR / Payment results.
// Left column = Scam Analysis, Detection Summary, What Should You Do?
// (the right column is added by <ResultPage />).
export default function AnalysisResult({ result, onReset, hideReset = false }) {
  if (!result) return null
  const { risk_score, risk_level, scam_type, confidence, explanation, id, recommended_action = [] } = result
  const showConfidence = Number.isFinite(confidence) && scam_type !== 'No text detected'

  return (
    <div className="animate-fade-in space-y-4 min-w-0">
      {/* A. Scam Analysis */}
      <Card glow>
        <div className="flex items-center justify-between mb-4">
          <h2 className="cs-card-title"><ScanSearch size={22} className="text-electric-400" aria-hidden="true" />Scam Analysis</h2>
          {id != null && (
            <button
              onClick={() => api.submitReport(id)}
              className="flex items-center gap-1.5 text-xs text-gray-400 hover:text-red-300 transition-colors"
            >
              <Flag size={13} /> Report this
            </button>
          )}
        </div>
        <div className="flex flex-col items-center py-4">
          <RiskMeter score={risk_score} level={risk_level} size={210} glow />
        </div>
        <div className="grid sm:grid-cols-2 gap-6 mt-2">
          <div>
            <SectionTitle icon={ShieldAlert}>Scam Type</SectionTitle>
            <p className="text-white text-lg font-bold">{scam_type}</p>
            {showConfidence && <p className="text-xs text-gray-400 mt-1">Confidence: {confidence}%</p>}
          </div>
          <div>
            <SectionTitle icon={Info}>Why is this suspicious?</SectionTitle>
            <p className="text-sm text-gray-300 leading-relaxed">{explanation}</p>
          </div>
        </div>
      </Card>

      {/* D. Detection Summary */}
      <DetectionSummaryCard result={result} />

      {/* E. What Should You Do? */}
      <WhatToDoCard actions={recommended_action} result={result} />

      {/* Existing controls (PDF download / analyze another) - buttons only, not result sections */}
      <ReportButton result={result} />
      {!hideReset && onReset && (
        <button
          onClick={onReset}
          className="w-full py-2.5 rounded-xl bg-electric-600 hover:bg-electric-500 text-sm font-semibold text-white flex items-center justify-center gap-1.5 transition-colors"
        >
          <RotateCcw size={14} /> Analyze Another
        </button>
      )}
    </div>
  )
}