import { useState } from 'react'
import { Brain, Loader2 } from 'lucide-react'
import { Card, SectionTitle, TacticChip, ErrorBanner } from '../../components/Bits'
import { api } from '../../services/api'

const ALL_TACTICS = ['Urgency', 'Fear', 'Authority impersonation', 'Reward / greed', 'Payment pressure', 'Suspicious link', 'Social pressure']

export default function TacticDetection() {
  const [text, setText] = useState('')
  const [result, setResult] = useState(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState(null)

  const run = async () => {
    setLoading(true)
    setError(null)
    try {
      setResult(await api.analyzeMessage(text, false))
    } catch (e) {
      setError(e)
    } finally {
      setLoading(false)
    }
  }

  const detectedLabels = new Set((result?.detected_tactics || []).map((t) => t.label))

  return (
    <div className="max-w-3xl mx-auto px-4 sm:px-6 py-10">
      <h1 className="text-2xl font-bold text-white mb-1 flex items-center gap-2"><Brain className="text-electric-400" /> Scam Tactic Detection</h1>
      <p className="text-sm text-gray-400 mb-6">Paste any text to see which manipulation tactics it uses.</p>

      <Card>
        <textarea value={text} onChange={(e) => setText(e.target.value)} rows={4} placeholder="Paste a message..."
          className="w-full rounded-xl bg-navy-900 border border-navy-600 focus:border-electric-500 outline-none p-3 text-sm text-gray-100" />
        <button onClick={run} disabled={!text || loading} className="mt-3 w-full py-2.5 rounded-xl bg-electric-600 hover:bg-electric-500 disabled:opacity-40 text-white text-sm font-semibold flex items-center justify-center gap-2">
          {loading && <Loader2 size={14} className="animate-spin" />} Detect Tactics
        </button>
        <div className="mt-3"><ErrorBanner error={error} onClose={() => setError(null)} /></div>
      </Card>

      <Card className="mt-4">
        <SectionTitle>All Tracked Tactics</SectionTitle>
        <div className="flex flex-wrap gap-2 mb-4">
          {ALL_TACTICS.map((t) => <TacticChip key={t} label={t} detected={detectedLabels.has(t)} />)}
        </div>
        {result && (
          <div className="space-y-1.5">
            {(result.detected_tactics || []).map((t) => (
              <p key={t.key} className="text-xs text-gray-400"><span className="font-semibold text-gray-300">{t.label} — Detected.</span> {t.explanation}</p>
            ))}
            {(result.detected_tactics || []).length === 0 && <p className="text-xs text-gray-500">No known tactics detected in this text.</p>}
          </div>
        )}
      </Card>
    </div>
  )
}
