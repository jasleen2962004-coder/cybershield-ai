import { Fingerprint } from 'lucide-react'
import { Card, SectionTitle, Badge } from '../../components/Bits'

const DNA = {
  theme: 'Financial urgency',
  type: 'Banking / KYC Phishing',
  tactics: ['Urgency', 'Fear', 'Authority impersonation'],
  distribution: 'SMS + WhatsApp',
  region: 'Pan-India',
  similarity: 87,
}

export default function ScamDNA() {
  return (
    <div className="max-w-2xl mx-auto px-4 sm:px-6 py-10">
      <h1 className="text-2xl font-bold text-white mb-1 flex items-center gap-2"><Fingerprint className="text-electric-400" /> Scam DNA</h1>
      <p className="text-sm text-gray-400 mb-6">A visual fingerprint of a scam's theme, type, tactics, distribution, and region — shown here for a sample banking phishing case.</p>

      <Card>
        <SectionTitle>Fingerprint (sample)</SectionTitle>
        <div className="grid grid-cols-2 gap-4 text-sm">
          <DnaRow label="Theme" value={DNA.theme} />
          <DnaRow label="Scam Type" value={DNA.type} />
          <DnaRow label="Distribution" value={DNA.distribution} />
          <DnaRow label="Region" value={DNA.region} />
        </div>
        <div className="mt-4">
          <p className="text-xs text-gray-400 mb-2">Tactics</p>
          <div className="flex flex-wrap gap-2">
            {DNA.tactics.map((t) => <Badge key={t} tone="high">{t}</Badge>)}
          </div>
        </div>
        <div className="mt-5 p-3 rounded-xl bg-navy-900 border border-navy-600">
          <p className="text-xs text-gray-400">Similarity to previously analyzed scam patterns</p>
          <p className="text-2xl font-bold text-electric-400 mt-1">{DNA.similarity}%</p>
        </div>
      </Card>
    </div>
  )
}

function DnaRow({ label, value }) {
  return (
    <div>
      <p className="text-xs text-gray-400">{label}</p>
      <p className="text-gray-100 font-medium">{value}</p>
    </div>
  )
}
