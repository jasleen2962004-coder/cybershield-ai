import { Link } from 'react-router-dom'
import { ShieldCheck } from 'lucide-react'

export default function Navbar() {
  return (
    <nav className="sticky top-0 z-40 border-b border-navy-700/60 glass">
      <div className="w-full px-4 flex items-center justify-center gap-5 h-16">
        <Link to="/" className="flex items-center gap-2 font-bold text-lg text-white">
          <ShieldCheck className="text-electric-400" size={24} />
          <span>
            CyberShield <span className="text-electric-400">AI</span>
          </span>
        </Link>

        <Link
          to="/"
          className="px-4 py-1.5 rounded-lg text-sm font-semibold text-white border border-electric-400/70 bg-electric-500/15 shadow-[0_0_14px_rgba(59,130,246,0.55),inset_0_0_10px_rgba(59,130,246,0.25)] hover:bg-electric-500/25 hover:shadow-[0_0_22px_rgba(59,130,246,0.8),inset_0_0_12px_rgba(59,130,246,0.35)] transition-all"
        >
          Home
        </Link>
      </div>
    </nav>
  )
}