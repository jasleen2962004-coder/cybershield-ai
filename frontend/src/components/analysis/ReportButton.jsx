import { useState } from 'react'
import { FileDown, Loader2 } from 'lucide-react'
import { api } from '../../services/api'
import { ErrorBanner } from '../Bits'

export default function ReportButton({ result, className = '' }) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)
  if (!result || result.id == null) return null
  const rid = result.report?.report_id
  const download = async () => {
    setBusy(true)
    setError(null)
    try {
      await api.downloadReport(result.id)
    } catch (e) {
      setError(e)
    } finally {
      setBusy(false)
    }
  }
  return (
    <div className={className}>
      <button
        onClick={download}
        disabled={busy}
        className="w-full flex items-center justify-center gap-2 py-2.5 rounded-xl border border-electric-500/50 bg-electric-500/10 hover:bg-electric-500/20 text-sm font-semibold text-electric-400 disabled:opacity-50 transition-colors"
      >
        {busy ? <Loader2 size={15} className="animate-spin" /> : <FileDown size={15} />}
        Download PDF security report{rid ? ` (${rid})` : ''}
      </button>
      <div className="mt-2"><ErrorBanner error={error} onClose={() => setError(null)} /></div>
    </div>
  )
}
