import { useEffect, useState } from 'react'
import { Clock, MessageSquare, Link2, ImageIcon, Wallet, QrCode, Search, FileDown } from 'lucide-react'
import { Card, Badge, ErrorBanner, RiskBadge } from '../components/Bits'
import ResultPage from '../components/analysis/ResultPage'
import InvestigationResult from '../components/InvestigationResult'
import { api } from '../services/api'

const ICONS = { message: MessageSquare, url: Link2, screenshot: ImageIcon, payment: Wallet, qr: QrCode, investigation: Search }

export default function History() {
  const [rows, setRows] = useState([])
  const [selected, setSelected] = useState(null)
  const [error, setError] = useState(null)

  useEffect(() => {
    api.getHistory().then(setRows)
  }, [])

  const openItem = async (id) => {
    setError(null)
    try {
      const res = await api.getHistoryItem(id)
      setSelected({ ...res.result, id })
    } catch (e) {
      setError(e)
    }
  }

  if (selected) {
    return (
      <div className={`${selected.investigation ? 'max-w-4xl' : 'max-w-7xl'} mx-auto px-4 sm:px-6 py-10`}>
        <button onClick={() => setSelected(null)} className="text-sm text-electric-400 mb-4">← Back to history</button>
        {selected.investigation
          ? <InvestigationResult result={selected} />
          : <ResultPage result={selected} hideReset />}
      </div>
    )
  }

  return (
    <div className="max-w-5xl mx-auto px-4 sm:px-6 py-10">
      <h1 className="text-2xl font-bold text-white mb-1">Analysis History</h1>
      <p className="text-sm text-gray-400 mb-6">Everything you've checked, in one place. Open any item to view its analysis and download its PDF report.</p>

      <div className="mb-3"><ErrorBanner error={error} onClose={() => setError(null)} /></div>
      <Card className="!p-0 overflow-hidden">
        <div className="hidden sm:grid grid-cols-[1fr_1fr_1fr_0.6fr_1fr] gap-2 px-5 py-3 text-xs uppercase tracking-wide text-gray-500 border-b border-navy-700">
          <span>Date</span><span>Input</span><span>Scam Type</span><span>Risk</span><span>Result</span>
        </div>
        {rows.map((r) => {
          const Icon = ICONS[r.input_type] || MessageSquare
          return (
            <button
              key={r.id}
              onClick={() => openItem(r.id)}
              className="w-full grid sm:grid-cols-[1fr_1fr_1fr_0.6fr_1fr] gap-2 px-5 py-3.5 text-left border-b border-navy-700/60 hover:bg-navy-700/40 transition-colors items-center"
            >
              <span className="flex items-center gap-1.5 text-xs text-gray-400"><Clock size={12} /> {new Date(r.created_at).toLocaleDateString()}</span>
              <span className="flex items-center gap-1.5 text-sm text-gray-200"><Icon size={14} className="text-teal-400" /> {r.input_summary?.slice(0, 40) || r.input_type}</span>
              <span className="text-sm text-gray-300">{r.scam_type}</span>
              <span className="text-sm font-semibold text-white">{r.risk_score}%</span>
              <span><RiskBadge level={r.risk_level} /></span>
            </button>
          )
        })}
        {rows.length === 0 && <p className="text-sm text-gray-500 px-5 py-8 text-center">No analyses yet. Go check something suspicious!</p>}
      </Card>
    </div>
  )
}