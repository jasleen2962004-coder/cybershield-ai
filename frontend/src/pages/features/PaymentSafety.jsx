import { useState } from 'react'
import { Wallet } from 'lucide-react'
import { Card, ErrorBanner, PrimaryButton, inputCls } from '../../components/Bits'
import ResultPage from '../../components/analysis/ResultPage'
import useAnalysis from '../../hooks/useAnalysis'
import { api } from '../../services/api'

export default function PaymentSafety() {
  const [upi, setUpi] = useState('')
  const [link, setLink] = useState('')
  const [note, setNote] = useState('')
  const { result, loading, error, run, setError } = useAnalysis()

  return (
    <div className="max-w-7xl mx-auto px-4 sm:px-6 py-10">
      <div className="max-w-3xl mx-auto">
        <h1 className="text-2xl font-bold text-white mb-1 flex items-center gap-2"><Wallet className="text-electric-400" /> Payment Safety Check</h1>
        <p className="text-sm text-gray-400 mb-6">Check a UPI ID or payment link for structural red flags. To check a QR code, use the QR Code Scanner.</p>

        <Card className="space-y-3">
          <input value={upi} onChange={(e) => setUpi(e.target.value)} placeholder="UPI ID (name@bank)" className={inputCls} />
          <input value={link} onChange={(e) => setLink(e.target.value)} placeholder="Payment link" className={inputCls} />
          <input value={note} onChange={(e) => setNote(e.target.value)} placeholder="Any context (e.g. why you're being asked to pay)" className={inputCls} />
          <PrimaryButton className="w-full" disabled={!upi && !link} loading={loading} loadingLabel="Checking payment risk..."
            onClick={() => run(() => api.analyzePayment({ upi_id: upi || null, payment_link: link || null, note: note || null }))}>
            Check Payment Risk
          </PrimaryButton>
          <ErrorBanner error={error} onClose={() => setError(null)} />
        </Card>
      </div>

      {result && <div className="mt-6"><ResultPage result={result} hideReset /></div>}
    </div>
  )
}