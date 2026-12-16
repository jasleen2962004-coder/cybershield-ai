import { useRef, useState } from 'react'
import { Search, Plus, Trash2, UploadCloud, X } from 'lucide-react'
import { Card, ErrorBanner, PrimaryButton, inputCls } from '../../components/Bits'
import InvestigationResult from '../../components/InvestigationResult'
import useAnalysis from '../../hooks/useAnalysis'
import { api } from '../../services/api'

const TYPES = [
  { key: 'message', label: 'Message', placeholder: 'Paste a suspicious message...' },
  { key: 'url', label: 'URL', placeholder: 'https://...' },
  { key: 'phone', label: 'Phone number', placeholder: '+91...' },
  { key: 'email', label: 'E-mail', placeholder: 'sender@example.com' },
  { key: 'upi', label: 'UPI ID', placeholder: 'name@bank' },
  { key: 'social', label: 'Social profile', placeholder: 'Profile link or @handle' },
]
let uid = 1

export default function Investigation() {
  const [items, setItems] = useState([{ id: uid++, type: 'message', value: '' }])
  const [files, setFiles] = useState([])
  const [active, setActive] = useState(false)
  const inputRef = useRef(null)
  const { result, loading, error, run, setError, reset } = useAnalysis()

  const update = (id, patch) => setItems((l) => l.map((i) => (i.id === id ? { ...i, ...patch } : i)))
  const filled = items.filter((i) => i.value.trim())
  const total = filled.length + files.length

  const go = () => run(() => api.investigate({ items: filled.map(({ type, value }) => ({ type, value })), files, active }))

  if (result) {
    return (
      <div className="max-w-4xl mx-auto px-4 sm:px-6 py-10">
        <h1 className="text-2xl font-bold text-white mb-5 flex items-center gap-2"><Search className="text-electric-400" /> Scam Investigation</h1>
        <InvestigationResult result={result} onReset={reset} />
      </div>
    )
  }

  return (
    <div className="max-w-3xl mx-auto px-4 sm:px-6 py-10">
      <h1 className="text-2xl font-bold text-white mb-1 flex items-center gap-2"><Search className="text-electric-400" /> Scam Investigation</h1>
      <p className="text-sm text-gray-400 mb-6">
        Add every piece of evidence you have — messages, screenshots, links, phone numbers, e-mails, UPI IDs. CyberShield analyses each one, finds
        indicators that repeat across them and draws the connections.
      </p>

      <Card className="space-y-3">
        {items.map((it) => {
          const t = TYPES.find((x) => x.key === it.type)
          return (
            <div key={it.id} className="flex flex-col sm:flex-row gap-2 items-start">
              <select value={it.type} onChange={(e) => update(it.id, { type: e.target.value })} className="rounded-xl bg-navy-900 border border-navy-600 p-3 text-sm text-gray-100 sm:w-40">
                {TYPES.map((x) => <option key={x.key} value={x.key}>{x.label}</option>)}
              </select>
              {it.type === 'message'
                ? <textarea rows={3} value={it.value} onChange={(e) => update(it.id, { value: e.target.value })} placeholder={t.placeholder} className={`flex-1 ${inputCls}`} />
                : <input value={it.value} onChange={(e) => update(it.id, { value: e.target.value })} placeholder={t.placeholder} className={`flex-1 ${inputCls}`} />}
              <button onClick={() => setItems((l) => (l.length > 1 ? l.filter((i) => i.id !== it.id) : [{ ...it, value: '' }]))} aria-label="Remove" className="p-3 text-gray-500 hover:text-red-300"><Trash2 size={16} /></button>
            </div>
          )
        })}
        <button onClick={() => setItems((l) => [...l, { id: uid++, type: 'message', value: '' }])} disabled={items.length >= 15}
          className="flex items-center gap-1.5 text-sm text-electric-400 hover:text-electric-500 disabled:opacity-40"><Plus size={15} /> Add another item</button>

        <div onClick={() => inputRef.current?.click()} className="flex items-center justify-center gap-2 rounded-xl border-2 border-dashed border-navy-600 hover:border-electric-500/60 p-5 cursor-pointer text-sm text-gray-300">
          <UploadCloud className="text-teal-400" size={20} /> Attach screenshots (up to 6)
          <input ref={inputRef} type="file" accept="image/*" multiple className="hidden"
            onChange={(e) => { setFiles((f) => [...f, ...Array.from(e.target.files || [])].slice(0, 6)); e.target.value = '' }} />
        </div>
        {files.length > 0 && (
          <div className="flex flex-wrap gap-2">
            {files.map((f, i) => (
              <span key={i} className="flex items-center gap-1.5 text-xs bg-navy-900 border border-navy-600 rounded-full px-3 py-1 text-gray-300">
                {f.name}<button onClick={() => setFiles((l) => l.filter((_, j) => j !== i))} aria-label="Remove file"><X size={12} /></button>
              </span>
            ))}
          </div>
        )}

        <label className="flex items-start gap-2 text-xs text-gray-400 cursor-pointer">
          <input type="checkbox" checked={active} onChange={(e) => setActive(e.target.checked)} className="mt-0.5 accent-electric-500" />
          <span>Allow CyberShield to read redirect headers and TLS certificates for URLs (nothing is downloaded or opened).</span>
        </label>

        <PrimaryButton className="w-full" disabled={total === 0} loading={loading} loadingLabel={`Analysing ${total} item(s), extracting entities, building graph...`} onClick={go}>
          Investigate {total > 0 && `(${total} item${total > 1 ? 's' : ''})`}
        </PrimaryButton>
        <ErrorBanner error={error} onClose={() => setError(null)} />
      </Card>
    </div>
  )
}
