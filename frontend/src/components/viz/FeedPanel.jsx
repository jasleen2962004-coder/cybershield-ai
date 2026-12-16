import PanelCard from './PanelCard'
import EmptyState from './EmptyState'

export default function FeedPanel({ title, icon, lines, live, statusText, accent = 'teal', emptyHint }) {
  return (
    <PanelCard title={title} icon={icon} accent={accent} actions={
      <span className="viz-note" style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
        <span className={`viz-dot ${live ? '' : 'viz-dot--off'}`} aria-hidden="true" />{live ? 'LIVE' : 'NOT LIVE'}{statusText ? ` · ${statusText}` : ''}
      </span>}>
      {!lines?.length ? <EmptyState hint={emptyHint || 'No feed items yet.'} /> : (
        <div className="viz-feed" role="log" aria-label={title}>
          {lines.map((l, i) => <div key={i} className="viz-feed__line"><span className="viz-feed__time">{l.time}</span><span>{l.text}</span></div>)}
        </div>
      )}
    </PanelCard>
  )
}
