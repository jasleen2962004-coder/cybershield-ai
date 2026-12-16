import { Link2, MessageSquare, Globe, Phone, Wallet, ArrowDown } from 'lucide-react'
import { Card, SectionTitle } from '../../components/Bits'

const CHAIN = [
  { icon: MessageSquare, label: 'SMS', detail: '"Your KYC is pending..." received from an unknown number' },
  { icon: Link2, label: 'URL', detail: 'bit.ly/kyc-verify — shortened link embedded in the SMS' },
  { icon: Globe, label: 'Website', detail: 'sbi-verify.xyz — a look-alike domain hosting a fake login page' },
  { icon: Phone, label: 'Phone Number', detail: 'A number listed as "customer care" on the fake page' },
  { icon: Wallet, label: 'UPI ID', detail: 'A UPI ID used to collect a fraudulent "verification fee"' },
]

export default function ScamChain() {
  return (
    <div className="max-w-2xl mx-auto px-4 sm:px-6 py-10">
      <h1 className="text-2xl font-bold text-white mb-1 flex items-center gap-2"><Link2 className="text-electric-400" /> Scam Chain Detection</h1>
      <p className="text-sm text-gray-400 mb-6">
        Shows whether multiple pieces of evidence you've submitted (message, link, website, number, UPI ID) appear connected as one scam chain. Example below uses sample data.
      </p>

      <Card>
        <SectionTitle>Sample Connected Chain</SectionTitle>
        <div className="flex flex-col items-center">
          {CHAIN.map((step, i) => (
            <div key={step.label} className="w-full">
              <div className="flex items-center gap-3 p-3 rounded-xl bg-navy-900 border border-navy-600">
                <step.icon size={18} className="text-teal-400 shrink-0" />
                <div>
                  <p className="text-sm font-semibold text-white">{step.label}</p>
                  <p className="text-xs text-gray-400">{step.detail}</p>
                </div>
              </div>
              {i < CHAIN.length - 1 && <div className="flex justify-center py-1"><ArrowDown size={16} className="text-gray-600" /></div>}
            </div>
          ))}
        </div>
        <p className="text-xs text-amber-300 bg-amber-500/10 border border-amber-500/30 rounded-lg px-3 py-2 mt-4">
          This is sample/demo data. In Scam Investigation Mode, submit your own evidence pieces to check for real connections.
        </p>
      </Card>
    </div>
  )
}
