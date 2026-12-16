import { Check, Circle } from 'lucide-react'
import EmptyState from './EmptyState'

export function fmt(ts) {
  if (!ts) return null
  const d = new Date(ts)
  return Number.isNaN(d.getTime()) ? ts : d.toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' })
}

export default function IncidentTimeline({ steps, started }) {
  if (!steps?.length) return <EmptyState title="No incident selected" hint="Start an incident in the Incident Assistant to see its timeline." />
  return (
    <ol className="viz-tl">
      {started && <li className="viz-tl__item viz-tl__item--done"><span className="viz-tl__node"><Check size={10} aria-hidden="true" /></span><strong>Incident reported</strong><div className="viz-tl__time">{fmt(started)}</div></li>}
      {steps.map((s, i) => (
        <li key={s.step_key || i} className={`viz-tl__item ${s.completed ? 'viz-tl__item--done' : ''}`}>
          <span className="viz-tl__node">{s.completed ? <Check size={10} aria-hidden="true" /> : <Circle size={6} aria-hidden="true" />}</span>
          <span style={{ color: s.completed ? '#e5e7eb' : '#94a3b8' }}>{s.title}</span>
          <div className="viz-tl__time">{s.completed ? `Done ${fmt(s.completed_at) || ''}` : 'Not done yet'} · {s.phase}</div>
        </li>
      ))}
    </ol>
  )
}

export function ProgressRing({ pct = 0, size = 72, label }) {
  const r = (size - 10) / 2
  const c = 2 * Math.PI * r
  return (
    <div style={{ position: 'relative', width: size, height: size }} role="img" aria-label={`${label || 'Progress'}: ${pct}%`}>
      <svg width={size} height={size} style={{ transform: 'rotate(-90deg)' }} aria-hidden="true">
        <circle cx={size / 2} cy={size / 2} r={r} stroke="#182338" strokeWidth="7" fill="none" />
        <circle cx={size / 2} cy={size / 2} r={r} stroke="#22c55e" strokeWidth="7" fill="none" strokeLinecap="round" strokeDasharray={c} strokeDashoffset={c * (1 - pct / 100)} style={{ filter: 'drop-shadow(0 0 4px #22c55e)', transition: 'stroke-dashoffset .5s' }} />
      </svg>
      <div style={{ position: 'absolute', inset: 0, display: 'flex', alignItems: 'center', justifyContent: 'center', fontWeight: 800, fontSize: size / 4.5 }}>{pct}%</div>
    </div>
  )
}
