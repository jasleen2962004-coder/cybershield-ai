import { Sparkles, Info } from 'lucide-react'
import { SectionTitle, DataBadge, Badge, ProgressBar } from '../Bits'

export default function AiAnalysisPanel({ ai, ml, breakdown }) {
  if (!ai && !ml) return null
  return (
    <div className="mt-5 space-y-4">
      {ml && (
        <div className="p-3 rounded-xl bg-navy-900 border border-navy-600">
          <div className="flex items-center justify-between mb-1.5">
            <SectionTitle>ML model (first layer)</SectionTitle>
            <DataBadge kind="model" />
          </div>
          {ml.model_available ? (
            <p className="text-sm text-gray-300">
              Scam probability <b className="text-white">{ml.ml_probability}%</b>
              {ml.ml_category && <> · category <b className="text-white">{ml.ml_category}</b></>} · {ml.rule_signals} rule signal(s)
            </p>
          ) : (
            <p className="text-sm text-amber-300">Trained model not loaded — rule-based fallback was used. Run <code>python ml/train_model.py</code>.</p>
          )}
          <p className="text-[11px] text-gray-500 mt-1">{ml.method}</p>
        </div>
      )}

      {ai && (
        <div className="p-3 rounded-xl bg-navy-900 border border-navy-600">
          <div className="flex items-center justify-between mb-1.5">
            <SectionTitle icon={Sparkles}>AI contextual analysis (Gemini)</SectionTitle>
            <DataBadge kind="ai" />
          </div>
          {ai.status === 'ok' ? (
            <>
              <div className="flex items-center gap-3 mb-2">
                <div className="flex-1"><ProgressBar value={ai.scam_likelihood} colorClass="bg-amber-500" /></div>
                <span className="text-sm text-white font-semibold">{ai.scam_likelihood}%</span>
                <Badge tone="neutral">confidence: {ai.confidence}</Badge>
              </div>
              {ai.summary && <p className="text-sm text-gray-300 mb-2">{ai.summary}</p>}
              {ai.categories?.length > 0 && (
                <div className="flex flex-wrap gap-1.5 mb-2">
                  {ai.categories.map((c) => <Badge key={c} tone="neutral">{c.replace(/_/g, ' ')}</Badge>)}
                </div>
              )}
              {ai.manipulation?.length > 0 && (
                <ul className="text-xs text-gray-400 space-y-0.5 mb-2">
                  {ai.manipulation.map((m, i) => (
                    <li key={i}><b className="text-gray-300">{m.tactic.replace(/_/g, ' ')}</b>{m.evidence && <> — “{m.evidence}”</>}</li>
                  ))}
                </ul>
              )}
            </>
          ) : (
            <p className="text-sm text-gray-400 flex gap-2"><Info size={15} className="shrink-0 mt-0.5 text-amber-300" />{ai.message}</p>
          )}
          <p className="text-[11px] text-gray-500 mt-1">{ai.label}</p>
        </div>
      )}

      {breakdown && (
        <p className="text-[11px] text-gray-500">
          Score = ML + rules {breakdown.ml_and_rules}
          {breakdown.ai_likelihood != null && <> · AI {breakdown.ai_likelihood} (weight {Math.round(breakdown.ai_weight * 100)}%)</>}
          {breakdown.adjustments?.map((a, i) => <span key={i}> · {a}</span>)} → <b className="text-gray-300">{breakdown.final}</b>
        </p>
      )}
    </div>
  )
}
