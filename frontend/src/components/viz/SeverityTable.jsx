import { AlertOctagon, AlertTriangle, CheckCircle2, Info, ShieldAlert, MinusCircle } from 'lucide-react'

const ICON = { critical: AlertOctagon, high: ShieldAlert, medium: AlertTriangle, low: CheckCircle2, info: Info, neutral: MinusCircle }

// Never colour-only: every chip carries an icon and a text label.
export function SeverityChip({ level = 'info', text }) {
  const l = ICON[level] ? level : 'neutral'
  const I = ICON[l]
  return <span className={`viz-chip viz-chip--${l}`}><I size={11} aria-hidden="true" />{text || l}</span>
}

export default function SeverityTable({ columns, rows, empty = 'No rows.', caption }) {
  if (!rows || rows.length === 0) return <p className="viz-note" role="status">{empty}</p>
  return (
    <div className="viz-table-wrap">
      <table className="viz-table">
        {caption && <caption className="sr-only">{caption}</caption>}
        <thead><tr>{columns.map((c) => <th key={c.key} scope="col">{c.label}</th>)}</tr></thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={r.id ?? i}>
              {columns.map((c) => <td key={c.key}>{c.render ? c.render(r) : c.severity ? <SeverityChip level={r[c.key]} /> : (r[c.key] ?? '—')}</td>)}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
