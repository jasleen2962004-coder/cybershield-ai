import PanelCard from './PanelCard'
import EmptyState from './EmptyState'

// rows/cols are label arrays, values[r][c] real counts. Colour scale = alpha of `rgb`; the number is always printed.
export default function HeatmapGrid({ title, subtitle, icon, accent = 'blue', rows, cols, values, rgb = '59,130,246', emptyHint, unit = 'events', colLabelEvery = 1 }) {
  const max = Math.max(0, ...(values || []).flat())
  return (
    <PanelCard title={title} subtitle={subtitle} icon={icon} accent={accent}>
      {!rows?.length || max === 0 ? <EmptyState hint={emptyHint || 'No data yet - run an analysis.'} /> : (
        <div className="viz-table-wrap">
          <div className="viz-heat" style={{ gridTemplateColumns: `minmax(4.5rem,auto) repeat(${cols.length}, minmax(1.5rem, 1fr))`, minWidth: cols.length > 8 ? '40rem' : undefined }} role="table" aria-label={title}>
            <div />
            {cols.map((c, i) => <div key={c} className="viz-heat__label" role="columnheader">{i % colLabelEvery === 0 ? c : ''}</div>)}
            {rows.map((r, ri) => (
              <div key={r} style={{ display: 'contents' }} role="row">
                <div className="viz-heat__label viz-heat__label--row" role="rowheader">{r}</div>
                {cols.map((c, ci) => {
                  const v = values[ri][ci]
                  const a = v === 0 ? 0.04 : 0.18 + 0.72 * (v / max)
                  return <div key={c} role="cell" className="viz-heat__cell" title={`${r} / ${c}: ${v} ${unit}`} style={{ background: `rgba(${rgb},${a})` }}>{v > 0 ? v : ''}</div>
                })}
              </div>
            ))}
          </div>
        </div>
      )}
    </PanelCard>
  )
}
