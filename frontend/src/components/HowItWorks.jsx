import { useState } from 'react'
import { HelpCircle, ChevronDown, UploadCloud, Cpu, Brain, ShieldCheck } from 'lucide-react'
import { Card } from './Bits'

const STEPS = [
  { icon: UploadCloud, title: '1. Submit', desc: 'Provide a message, URL, screenshot, audio or payment information.' },
  { icon: Cpu, title: '2. Analyze', desc: 'The AI examines suspicious patterns and indicators.' },
  { icon: Brain, title: '3. Understand', desc: 'The system identifies the possible scam type and explains the reasons.' },
  { icon: ShieldCheck, title: '4. Protect', desc: 'The system provides a risk score, warning and recommended action.' },
]

export default function HowItWorks() {
  const [open, setOpen] = useState(false)
  return (
    <Card>
      <button onClick={() => setOpen((o) => !o)} className="w-full flex items-center justify-between text-left">
        <span className="flex items-center gap-2 text-sm font-semibold text-gray-200">
          <HelpCircle size={18} className="text-teal-400" /> How does CyberShield AI work?
        </span>
        <ChevronDown size={18} className={`text-gray-400 transition-transform ${open ? 'rotate-180' : ''}`} />
      </button>
      {open && (
        <div className="mt-5 grid sm:grid-cols-4 gap-4 animate-fade-in">
          {STEPS.map((s, i) => (
            <div key={s.title} className="flex flex-col items-center text-center gap-2">
              <div className="w-11 h-11 rounded-full bg-navy-900 border border-electric-500/40 flex items-center justify-center">
                <s.icon size={18} className="text-electric-400" />
              </div>
              <p className="text-xs font-semibold text-gray-200">{s.title}</p>
              <p className="text-xs text-gray-400">{s.desc}</p>
            </div>
          ))}
        </div>
      )}
    </Card>
  )
}
