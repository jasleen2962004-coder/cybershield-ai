import { useEffect, useRef, useState } from 'react'
import { QrCode, UploadCloud, ShieldCheck } from 'lucide-react'
import { Card, ErrorBanner, PrimaryButton } from '../../components/Bits'
import ResultPage from '../../components/analysis/ResultPage'
import useAnalysis from '../../hooks/useAnalysis'
import { api } from '../../services/api'

export default function QrScanner() {
  const [file, setFile] = useState(null)
  const [preview, setPreview] = useState(null)
  const [active, setActive] = useState(false)
  const [drag, setDrag] = useState(false)
  const inputRef = useRef(null)
  const { result, loading, error, run, setError, reset } = useAnalysis()

  useEffect(() => {
    if (!file) return setPreview(null)
    const url = URL.createObjectURL(file)
    setPreview(url)
    return () => URL.revokeObjectURL(url)
  }, [file])

  const pick = (f) => {
    reset()
    if (f && !f.type.startsWith('image/')) {
      setError(new Error('Please choose an image file (PNG, JPG, WEBP).'))
      return
    }
    setFile(f || null)
  }

  return (
    <div className="max-w-7xl mx-auto px-4 sm:px-6 py-10">
      <div className="max-w-3xl mx-auto">
        <h1 className="text-2xl font-bold text-white mb-1 flex items-center gap-2"><QrCode className="text-electric-400" /> QR Code Security Scanner</h1>
        <p className="text-sm text-gray-400 mb-4">Upload a photo or screenshot of a QR code. We decode it and check where it leads or what it asks you to pay.</p>
        <p className="text-xs text-teal-400 flex gap-1.5 items-start mb-5"><ShieldCheck size={14} className="shrink-0 mt-0.5" />
          The code is only decoded and analysed. Nothing is opened, dialled, joined or paid.</p>

        <Card>
          <div
            onClick={() => inputRef.current?.click()}
            onDragOver={(e) => { e.preventDefault(); setDrag(true) }}
            onDragLeave={() => setDrag(false)}
            onDrop={(e) => { e.preventDefault(); setDrag(false); pick(e.dataTransfer.files?.[0]) }}
            className={`flex flex-col items-center justify-center gap-2 rounded-xl border-2 border-dashed p-8 cursor-pointer text-center transition-colors ${drag ? 'border-electric-500 bg-electric-500/5' : 'border-navy-600 hover:border-electric-500/60'}`}
          >
            {preview ? <img src={preview} alt="QR code to scan" className="max-h-52 rounded-lg bg-white p-2" /> : <UploadCloud className="text-teal-400" size={30} />}
            <p className="text-sm text-gray-300">{file ? file.name : 'Drop a QR code image here, or click to upload'}</p>
            <input ref={inputRef} type="file" accept="image/*" className="hidden" onChange={(e) => pick(e.target.files?.[0])} />
          </div>
          <label className="flex items-start gap-2 mt-3 text-xs text-gray-400 cursor-pointer">
            <input type="checkbox" checked={active} onChange={(e) => setActive(e.target.checked)} className="mt-0.5 accent-electric-500" />
            <span>If the QR code holds a link, also let CyberShield read its redirect headers and TLS certificate (nothing is downloaded or opened).</span>
          </label>
          <PrimaryButton className="mt-3 w-full" disabled={!file} loading={loading} loadingLabel="Decoding and checking the QR code..."
            onClick={() => run(() => api.analyzeQr(file, active))}>
            Scan &amp; Analyze
          </PrimaryButton>
          <div className="mt-3"><ErrorBanner error={error} onClose={() => setError(null)} /></div>
        </Card>
      </div>

      {result && <div className="mt-6"><ResultPage result={result} hideReset /></div>}
    </div>
  )
}