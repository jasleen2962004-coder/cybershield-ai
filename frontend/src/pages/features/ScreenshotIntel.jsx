import { useRef, useState } from 'react'
import { ImageIcon, UploadCloud, ArrowRight } from 'lucide-react'
import { Card, ErrorBanner, PrimaryButton } from '../../components/Bits'
import ResultPage from '../../components/analysis/ResultPage'
import useAnalysis from '../../hooks/useAnalysis'
import { api } from '../../services/api'

const PIPELINE = ['Screenshot', 'OCR', 'Text Extraction', 'Entity Extraction', 'ML + Rules', 'AI Analysis', 'Risk Report']

export default function ScreenshotIntel() {
  const [file, setFile] = useState(null)
  const inputRef = useRef(null)
  const { result, loading, error, run, setError } = useAnalysis()

  return (
    <div className="max-w-7xl mx-auto px-4 sm:px-6 py-10">
      <div className="max-w-3xl mx-auto">
        <h1 className="text-2xl font-bold text-white mb-1 flex items-center gap-2"><ImageIcon className="text-electric-400" /> Screenshot Intelligence</h1>
        <p className="text-sm text-gray-400 mb-4">Extracts text, links, phone numbers and UPI IDs from a screenshot, then runs the full scam analysis.</p>

        <div className="flex flex-wrap items-center gap-1.5 mb-6 text-xs text-gray-500">
          {PIPELINE.map((step, i) => (
            <span key={step} className="flex items-center gap-1.5">
              <span className="px-2 py-1 rounded-full bg-navy-800 border border-navy-600">{step}</span>
              {i < PIPELINE.length - 1 && <ArrowRight size={12} />}
            </span>
          ))}
        </div>

        <Card>
          <div onClick={() => inputRef.current?.click()} className="flex flex-col items-center justify-center gap-2 rounded-xl border-2 border-dashed border-navy-600 hover:border-electric-500/60 p-10 cursor-pointer text-center">
            <UploadCloud className="text-teal-400" size={28} />
            <p className="text-sm text-gray-300">{file ? file.name : 'Drop screenshot here or click to upload'}</p>
            <input ref={inputRef} type="file" accept="image/*" className="hidden" onChange={(e) => setFile(e.target.files?.[0] || null)} />
          </div>
          <PrimaryButton className="mt-3 w-full" disabled={!file} loading={loading} loadingLabel="Reading screenshot and analyzing..." onClick={() => run(() => api.analyzeScreenshot(file))}>
            Analyze Screenshot
          </PrimaryButton>
          <div className="mt-3"><ErrorBanner error={error} onClose={() => setError(null)} /></div>
        </Card>
      </div>

      {result && <div className="mt-6"><ResultPage result={result} hideReset /></div>}
    </div>
  )
}