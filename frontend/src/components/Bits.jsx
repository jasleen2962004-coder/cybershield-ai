import { CheckCircle2, AlertTriangle, XCircle, Loader2 } from 'lucide-react'

export function Card({ children, className = '', glow = false }) {
  return (
    <div className={`cs-shimmer rounded-2xl border border-navy-600 bg-navy-800/80 shadow-sm p-5 ${glow ? 'cs-glow-card' : ''} ${className}`}>
      {children}
    </div>
  )
}

export function SectionTitle({ icon: Icon, children }) {
  return (
    <h3 className="flex items-center gap-2 text-sm font-semibold text-gray-200 uppercase tracking-wide mb-3">
      {Icon && <Icon size={16} className="text-electric-400" />}
      {children}
    </h3>
  )
}

export function TacticChip({ label, detected = true }) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full text-xs font-medium border ${
        detected
          ? 'bg-danger/10 text-red-300 border-danger/40'
          : 'bg-navy-700 text-gray-400 border-navy-600'
      }`}
    >
      <AlertTriangle size={12} />
      {label}
    </span>
  )
}

export function IndicatorRow({ label, explanation }) {
  return (
    <div className="flex items-start gap-2 py-1.5">
      <CheckCircle2 size={16} className="text-electric-400 mt-0.5 shrink-0" />
      <div>
        <p className="text-sm text-gray-200 font-medium">{label}</p>
        {explanation && <p className="text-xs text-gray-400">{explanation}</p>}
      </div>
    </div>
  )
}

export function ProgressBar({ value, colorClass = 'bg-electric-500' }) {
  return (
    <div className="w-full h-2 rounded-full bg-navy-700 overflow-hidden">
      <div className={`h-full rounded-full ${colorClass} transition-all duration-700`} style={{ width: `${Math.min(100, value)}%` }} />
    </div>
  )
}

export function Badge({ children, tone = 'medium' }) {
  const tones = {
    low: 'bg-safe/10 text-green-300 border-safe/40',
    medium: 'bg-medium/10 text-amber-300 border-medium/40',
    high: 'bg-danger/10 text-red-300 border-danger/40',
    critical: 'bg-red-900/40 text-red-200 border-red-500/70',
    info: 'bg-electric-500/10 text-electric-400 border-electric-500/40',
    neutral: 'bg-navy-700 text-gray-300 border-navy-600',
  }
  return <span className={`px-2.5 py-1 rounded-full text-xs font-semibold border ${tones[tone] || tones.medium}`}>{children}</span>
}

export const LEVEL_LABEL = { low: 'Low', medium: 'Medium', high: 'High', critical: 'Critical' }

export function RiskBadge({ level = 'low', score }) {
  return (
    <Badge tone={level}>
      {score != null && `${Math.round(score)}% · `}{LEVEL_LABEL[level] || level} risk
    </Badge>
  )
}

const DATA_KINDS = {
  live: { text: 'LIVE', tone: 'low', hint: 'Fetched from the provider' },
  estimated: { text: 'ESTIMATED', tone: 'medium', hint: 'Derived by CyberShield rules' },
  local: { text: 'LOCAL', tone: 'info', hint: 'From your own analyses on this installation' },
  demo: { text: 'DEMO', tone: 'neutral', hint: 'Illustrative sample, not real data' },
  model: { text: 'MODEL PREDICTION', tone: 'info', hint: 'Output of the trained ML model' },
  ai: { text: 'AI · UNVERIFIED', tone: 'medium', hint: 'LLM opinion, not verified fact' },
  confirmed: { text: 'CONFIRMED INTEL', tone: 'high', hint: 'Listed by an external threat-intelligence source' },
}

export function DataBadge({ kind }) {
  const k = DATA_KINDS[kind]
  if (!k) return null
  return <span title={k.hint} className="inline-block align-middle"><Badge tone={k.tone}>{k.text}</Badge></span>
}

export function ErrorBanner({ error, onClose }) {
  if (!error) return null
  return (
    <div role="alert" className="flex items-start gap-2 text-sm text-red-200 bg-danger/10 border border-danger/40 rounded-xl px-3 py-2.5 animate-fade-in">
      <XCircle size={16} className="mt-0.5 shrink-0" />
      <span className="flex-1">{error.message || String(error)}</span>
      {onClose && <button onClick={onClose} className="text-red-300 hover:text-white text-xs">Dismiss</button>}
    </div>
  )
}

export function Spinner({ label }) {
  return (
    <span className="inline-flex items-center gap-2 text-sm text-electric-400">
      <Loader2 size={16} className="animate-spin" /> {label}
    </span>
  )
}

export function PrimaryButton({ children, loading, loadingLabel, className = '', ...props }) {
  return (
    <button
      {...props}
      disabled={props.disabled || loading}
      className={`py-2.5 px-4 rounded-xl bg-electric-600 hover:bg-electric-500 disabled:opacity-40 text-white text-sm font-semibold transition-colors flex items-center justify-center gap-2 ${className}`}
    >
      {loading ? <Spinner label={loadingLabel || 'Working...'} /> : children}
    </button>
  )
}

export const inputCls = 'w-full rounded-xl bg-navy-900 border border-navy-600 focus:border-electric-500 outline-none p-3 text-sm text-gray-100 placeholder:text-gray-500'
