import { useState } from 'react'
import { Globe } from 'lucide-react'
import { Card, ErrorBanner, PrimaryButton, inputCls } from '../../components/Bits'
import ResultPage from '../../components/analysis/ResultPage'
import useAnalysis from '../../hooks/useAnalysis'
import { api } from '../../services/api'

export default function WebsiteSafety() {
  const [url, setUrl] = useState('')
  const [active, setActive] = useState(false)
  const { result, loading, error, run, setError } = useAnalysis()

  return (
    <div className="max-w-7xl mx-auto px-4 sm:px-6 py-10">
      <div className="max-w-3xl mx-auto">
        <h1 className="text-2xl font-bold text-white mb-1 flex items-center gap-2"><Globe className="text-electric-400" /> Website Intelligence</h1>
        <p className="text-sm text-gray-400 mb-6">
          Checks VirusTotal, Google Safe Browsing, URLhaus and OpenPhish, domain age, brand impersonation, redirects and HTTPS. The site is never opened or rendered.
        </p>

        <Card>
          <div className="flex flex-col sm:flex-row gap-2">
            <input value={url} onChange={(e) => setUrl(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && url && run(() => api.analyzeUrl(url, active))}
              placeholder="Enter a website URL..." className={`flex-1 ${inputCls}`} />
            <PrimaryButton disabled={!url} loading={loading} loadingLabel="Checking..." onClick={() => run(() => api.analyzeUrl(url, active))}>Analyze</PrimaryButton>
          </div>
          <label className="flex items-start gap-2 mt-3 text-xs text-gray-400 cursor-pointer">
            <input type="checkbox" checked={active} onChange={(e) => setActive(e.target.checked)} className="mt-0.5 accent-electric-500" />
            <span>
              Allow CyberShield to contact the site to trace redirects and inspect its TLS certificate. Only headers are read — no page content is downloaded or executed.
              Shortened links (bit.ly etc.) are always traced so their real destination can be checked.
            </span>
          </label>
          <div className="mt-3"><ErrorBanner error={error} onClose={() => setError(null)} /></div>
        </Card>
      </div>

      {result && <div className="mt-6"><ResultPage result={result} hideReset /></div>}
    </div>
  )
}