import { useEffect, useState } from 'react'
import { Maximize2, Minimize2 } from 'lucide-react'

const ACCENT = { blue: '#3b82f6', teal: '#2dd4d4', amber: '#f59e0b', red: '#ef4444', green: '#22c55e', purple: '#a78bfa' }
export const accentColor = (a) => ACCENT[a] || a || ACCENT.blue

export default function PanelCard({ title, subtitle, icon: Icon, accent = 'blue', critical = false, expandable = true, actions, className = '', children }) {
  const [full, setFull] = useState(false)
  useEffect(() => {
    if (!full) return undefined
    const onKey = (e) => e.key === 'Escape' && setFull(false)
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [full])
  const cls = ['viz-panel', critical && 'viz-panel--critical', accent === 'teal' && 'viz-panel--teal', accent === 'purple' && 'viz-panel--purple', full && 'viz-panel--full', className].filter(Boolean).join(' ')
  return (
    <section className={cls} style={{ '--accent': accentColor(accent) }} role={full ? 'dialog' : undefined} aria-label={title} aria-modal={full || undefined}>
      <header className="viz-panel__head">
        <span className="viz-panel__bar" aria-hidden="true" />
        {Icon && <Icon size={15} className="text-gray-400" aria-hidden="true" />}
        <div className="viz-panel__title">{title}{subtitle && <div className="viz-panel__sub">{subtitle}</div>}</div>
        {actions}
        {expandable && (
          <button type="button" className="viz-iconbtn" onClick={() => setFull((f) => !f)} aria-label={full ? `Close fullscreen ${title}` : `Expand ${title} to fullscreen`}>
            {full ? <Minimize2 size={14} /> : <Maximize2 size={14} />}
          </button>
        )}
      </header>
      <div className="viz-body">{children}</div>
    </section>
  )
}
