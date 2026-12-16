import { QrCode, ShieldCheck } from 'lucide-react'
import { SectionTitle, Badge, RiskBadge } from '../Bits'

export default function QrPanel({ qr }) {
  if (!qr) return null
  return (
    <div className="mt-5">
      <SectionTitle icon={QrCode}>QR code content</SectionTitle>
      <div className="space-y-3">
        {qr.codes.map((c) => (
          <div key={c.index} className={`p-3 rounded-xl bg-navy-900 border ${c.index === qr.primary_index ? 'border-electric-500/50' : 'border-navy-600'}`}>
            <div className="flex flex-wrap items-center justify-between gap-2 mb-1.5">
              <Badge tone="info">{c.label}</Badge>
              <RiskBadge level={c.risk_level} score={c.risk_score} />
            </div>
            <p className="text-xs text-gray-200 break-all font-mono bg-navy-800 rounded-lg p-2">{c.raw.replace(/^http/i, 'hxxp')}</p>
            {c.kind === 'upi' && (
              <dl className="grid sm:grid-cols-2 gap-x-6 gap-y-1 mt-2 text-xs">
                {Object.entries(c.fields).filter(([, v]) => v).map(([k, v]) => (
                  <div key={k} className="flex gap-2"><dt className="text-gray-500 w-28 shrink-0">{k.replace(/_/g, ' ')}</dt><dd className="text-gray-200 break-all">{v}</dd></div>
                ))}
              </dl>
            )}
          </div>
        ))}
      </div>
      <p className="mt-2 text-xs text-teal-400 flex gap-1.5 items-start"><ShieldCheck size={14} className="shrink-0 mt-0.5" />{qr.safety_note}</p>
    </div>
  )
}
