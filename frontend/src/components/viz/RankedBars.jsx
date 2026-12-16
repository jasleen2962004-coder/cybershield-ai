import PanelCard, { accentColor } from './PanelCard'
import EmptyState from './EmptyState'

export default function RankedBars({ title, subtitle, icon, accent = 'purple', items, emptyHint }) {
  const max = Math.max(1, ...(items || []).map((i) => i.value))
  return (
    <PanelCard title={title} subtitle={subtitle} icon={icon} accent={accent}>
      {!items?.length ? <EmptyState hint={emptyHint || 'No data yet - run an analysis.'} /> : (
        <ol className="viz-rank" style={{ '--accent': accentColor(accent), listStyle: 'none', margin: 0, padding: 0 }}>
          {items.map((i) => (
            <li key={i.label} className="viz-rank__row">
              <span title={i.label} style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{i.label}</span>
              <span className="viz-rank__track" aria-hidden="true"><span className="viz-rank__fill" style={{ display: 'block', width: `${(100 * i.value) / max}%` }} /></span>
              <span style={{ textAlign: 'right', fontWeight: 700, fontVariantNumeric: 'tabular-nums' }}>{i.value}</span>
            </li>
          ))}
        </ol>
      )}
    </PanelCard>
  )
}
