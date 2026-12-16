import { useState, useRef } from 'react'
import { Search, MessageSquare, Link2, ImageIcon, Mic, Wallet, X, UploadCloud, Loader2, QrCode } from 'lucide-react'
import { Card, ErrorBanner } from './Bits'
import { api } from '../services/api'

const TYPES = [
  { key: 'message', icon: MessageSquare, title: 'Message', desc: 'Paste a suspicious SMS, WhatsApp message, email or other text.' },
  { key: 'url', icon: Link2, title: 'URL / Website', desc: 'Check a suspicious website or link.' },
  { key: 'screenshot', icon: ImageIcon, title: 'Screenshot', desc: 'Upload a screenshot of a suspicious message, website or conversation.' },
  { key: 'qr', icon: QrCode, title: 'QR Code', desc: 'Upload a QR code image. We decode it and check the link or payment request — without opening it.' },
  { key: 'audio', icon: Mic, title: 'Audio', desc: 'Not available yet — audio analysis has not been built.', disabled: true },
  { key: 'payment', icon: Wallet, title: 'Payment / UPI', desc: 'Check a UPI ID or payment link.' },
]

export default function InputBar({ onResult, initialType = null }) {
  const [modalOpen, setModalOpen] = useState(false)
  const [activeType, setActiveType] = useState(initialType)
  const [text, setText] = useState('')
  const [url, setUrl] = useState('')
  const [upi, setUpi] = useState('')
  const [payLink, setPayLink] = useState('')
  const [file, setFile] = useState(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState(null)
  const [active, setActive] = useState(false)
  const fileInputRef = useRef(null)

  const selectType = (key) => {
    setError(null)
    setFile(null)
    setActiveType(key)
    setModalOpen(false)
  }

  const analyzing = (label) => (
    <div className="flex items-center gap-2 text-sm text-electric-400">
      <Loader2 size={16} className="animate-spin" /> {label}
    </div>
  )

  const runAnalysis = async () => {
    setLoading(true)
    setError(null)
    try {
      let result
      if (activeType === 'message') result = await api.analyzeMessage(text)
      else if (activeType === 'url') result = await api.analyzeUrl(url, active)
      else if (activeType === 'screenshot') result = await api.analyzeScreenshot(file)
      else if (activeType === 'qr') result = await api.analyzeQr(file)
      else if (activeType === 'payment') result = await api.analyzePayment({ upi_id: upi || null, payment_link: payLink || null })
      onResult(result)
    } catch (err) {
      setError(err)
    } finally {
      setLoading(false)
    }
  }

  return (
    <Card className="animate-fade-in">
      <button
        onClick={() => setModalOpen(true)}
        className="w-full flex items-center gap-3 text-left px-4 py-4 rounded-xl border border-navy-600 hover:border-electric-500/60 transition-colors bg-navy-900/60"
      >
        <Search className="text-electric-400" size={20} />
        <span className="text-gray-400 text-sm">
          {activeType ? `Selected: ${TYPES.find((t) => t.key === activeType)?.title}` : 'Click here to choose what you want to check...'}
        </span>
      </button>

      {modalOpen && (
        <div className="mt-4 grid sm:grid-cols-2 gap-3 animate-fade-in">
          {TYPES.map((t) => (
            <button
              key={t.key}
              disabled={t.disabled}
              onClick={() => selectType(t.key)}
              className="flex items-start gap-3 p-4 rounded-xl border border-navy-600 hover:border-electric-500/60 bg-navy-900/60 hover:bg-navy-700/60 transition-colors text-left disabled:opacity-40 disabled:cursor-not-allowed disabled:hover:border-navy-600"
            >
              <t.icon size={20} className="text-teal-400 mt-0.5 shrink-0" />
              <div>
                <p className="text-sm font-semibold text-white">{t.title}</p>
                <p className="text-xs text-gray-400 mt-0.5">{t.desc}</p>
              </div>
            </button>
          ))}
        </div>
      )}

      {activeType && !modalOpen && (
        <div className="mt-4 animate-fade-in">
          <div className="flex items-center justify-between mb-2">
            <span className="text-xs text-gray-400">Checking: {TYPES.find((t) => t.key === activeType)?.title}</span>
            <button onClick={() => setActiveType(null)} className="text-gray-500 hover:text-gray-300">
              <X size={16} />
            </button>
          </div>

          {activeType === 'message' && (
            <>
              <textarea
                value={text}
                onChange={(e) => setText(e.target.value)}
                rows={4}
                placeholder="Paste the suspicious message here..."
                className="w-full rounded-xl bg-navy-900 border border-navy-600 focus:border-electric-500 outline-none p-3 text-sm text-gray-100 placeholder:text-gray-500"
              />
              <button
                disabled={!text || loading}
                onClick={runAnalysis}
                className="mt-3 w-full py-2.5 rounded-xl bg-electric-600 hover:bg-electric-500 disabled:opacity-40 text-white text-sm font-semibold transition-colors"
              >
                {loading ? analyzing('Analyzing message...') : 'Analyze Message'}
              </button>
            </>
          )}

          {activeType === 'url' && (
            <>
              <input
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="Enter suspicious URL..."
                className="w-full rounded-xl bg-navy-900 border border-navy-600 focus:border-electric-500 outline-none p-3 text-sm text-gray-100 placeholder:text-gray-500"
              />
              <label className="flex items-start gap-2 mt-3 text-xs text-gray-400 cursor-pointer">
                <input type="checkbox" checked={active} onChange={(e) => setActive(e.target.checked)} className="mt-0.5 accent-electric-500" />
                <span>Also let CyberShield read the site's redirect headers and TLS certificate (nothing is downloaded or opened). Shortened links are always traced.</span>
              </label>
              <button
                disabled={!url || loading}
                onClick={runAnalysis}
                className="mt-3 w-full py-2.5 rounded-xl bg-electric-600 hover:bg-electric-500 disabled:opacity-40 text-white text-sm font-semibold transition-colors"
              >
                {loading ? analyzing('Checking website...') : 'Check Website'}
              </button>
            </>
          )}

          {(activeType === 'screenshot' || activeType === 'qr') && (
            <>
              <div
                onClick={() => fileInputRef.current?.click()}
                className="w-full flex flex-col items-center justify-center gap-2 rounded-xl border-2 border-dashed border-navy-600 hover:border-electric-500/60 p-8 cursor-pointer text-center transition-colors"
              >
                <UploadCloud className="text-teal-400" size={28} />
                <p className="text-sm text-gray-300">
                  {file ? file.name : activeType === 'screenshot' ? 'Drop screenshot here or click to upload' : 'Click to upload a QR code image'}
                </p>
                <input
                  ref={fileInputRef}
                  type="file"
                  accept="image/*"
                  className="hidden"
                  onChange={(e) => setFile(e.target.files?.[0] || null)}
                />
              </div>
              <button
                disabled={!file || loading}
                onClick={runAnalysis}
                className="mt-3 w-full py-2.5 rounded-xl bg-electric-600 hover:bg-electric-500 disabled:opacity-40 text-white text-sm font-semibold transition-colors"
              >
                {loading ? analyzing(activeType === 'qr' ? 'Decoding and checking QR code...' : 'Reading screenshot and analyzing...') : activeType === 'screenshot' ? 'Analyze Screenshot' : 'Scan QR Code'}
              </button>
            </>
          )}

          {error && <div className="mt-3"><ErrorBanner error={error} onClose={() => setError(null)} /></div>}

          {activeType === 'payment' && (
            <div className="space-y-3">
              <input
                value={upi}
                onChange={(e) => setUpi(e.target.value)}
                placeholder="UPI ID / payment identifier"
                className="w-full rounded-xl bg-navy-900 border border-navy-600 focus:border-electric-500 outline-none p-3 text-sm text-gray-100 placeholder:text-gray-500"
              />
              <input
                value={payLink}
                onChange={(e) => setPayLink(e.target.value)}
                placeholder="Payment link"
                className="w-full rounded-xl bg-navy-900 border border-navy-600 focus:border-electric-500 outline-none p-3 text-sm text-gray-100 placeholder:text-gray-500"
              />
              <button
                disabled={(!upi && !payLink) || loading}
                onClick={runAnalysis}
                className="w-full py-2.5 rounded-xl bg-electric-600 hover:bg-electric-500 disabled:opacity-40 text-white text-sm font-semibold transition-colors"
              >
                {loading ? analyzing('Checking payment risk...') : 'Check Payment Risk'}
              </button>
            </div>
          )}
        </div>
      )}
    </Card>
  )
}
