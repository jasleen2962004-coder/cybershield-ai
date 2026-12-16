import { useEffect, useState } from 'react'
import { NavLink, useLocation } from 'react-router-dom'
import { ChevronDown, ChevronRight } from 'lucide-react'
import { NAV } from './navConfig'

const KEY = 'cybershield.sidebar.open'
const isActive = (item, pathname) => (item.end ? pathname === item.path : pathname === item.path || pathname.startsWith(`${item.path}/`))

// Glowing border + travelling light for every sidebar feature link. Every selector is scoped to
// .cs-side-glow (added to the sidebar links only), so nothing outside the sidebar is affected.
const DET_CSS = `
@property --cs-side-a { syntax: '<angle>'; inherits: false; initial-value: 0deg; }
.viz-side__link.cs-side-glow { position: relative; isolation: isolate;
  box-shadow: 0 0 5px rgba(59, 130, 246, 0.35), 0 0 11px rgba(59, 130, 246, 0.14);
  background-image: linear-gradient(110deg, transparent 38%, rgba(147, 197, 253, 0.2) 50%, transparent 62%);
  background-repeat: no-repeat; background-size: 260% 100%; background-position: 130% 0;
  transition: box-shadow 0.35s ease, color 0.25s ease, text-shadow 0.25s ease, background-position 0.9s ease; }
/* travelling light: a 1px ring that follows the card's border */
.cs-side-glow::before { content: ''; position: absolute; inset: 0 0 0 -2px; padding: 1px; border-radius: inherit; pointer-events: none; z-index: 1;
  background: conic-gradient(from var(--cs-side-a), rgba(59, 130, 246, 0.5) 0 55%, #1d4ed8 68%, #60a5fa 80%, #ffffff 86%, #2dd4d4 92%, rgba(59, 130, 246, 0.5) 100%);
  -webkit-mask: linear-gradient(#000 0 0) content-box, linear-gradient(#000 0 0); -webkit-mask-composite: xor;
  mask: linear-gradient(#000 0 0) content-box exclude, linear-gradient(#000 0 0);
  animation: cs-side-spin 3.6s linear infinite; }
/* slow pulsing outer glow */
.cs-side-glow::after { content: ''; position: absolute; inset: 0 0 0 -2px; border-radius: inherit; pointer-events: none; z-index: -1;
  box-shadow: 0 0 9px 1px rgba(59, 130, 246, 0.55); opacity: 0.4; animation: cs-side-pulse 3.2s ease-in-out infinite; }
/* hover: slightly stronger glow, soft sheen sweep, faintly glowing title */
.viz-side__link.cs-side-glow:hover { color: #fff; text-shadow: 0 0 9px rgba(96, 165, 250, 0.85); background-position: -30% 0;
  box-shadow: 0 0 7px rgba(96, 165, 250, 0.6), 0 0 15px rgba(59, 130, 246, 0.28); }
.cs-side-glow:hover svg { filter: drop-shadow(0 0 4px rgba(96, 165, 250, 0.9)); }
@keyframes cs-side-spin { to { --cs-side-a: 360deg; } }
@keyframes cs-side-pulse { 0%, 100% { opacity: 0.3; } 50% { opacity: 0.95; } }
@media (prefers-reduced-motion: reduce) {
  .cs-side-glow::before { animation: none; }
  .cs-side-glow::after { animation: none; opacity: 0.6; }
  .viz-side__link.cs-side-glow { transition: none; }
}
`

function loadOpen() {
  try { const v = JSON.parse(localStorage.getItem(KEY)); if (v && typeof v === 'object') return v } catch { /* ignore */ }
  return null
}

export default function Sidebar({ open, onClose }) {
  const { pathname } = useLocation()
  const [openCats, setOpenCats] = useState(() => loadOpen() || { overview: true, detection: true })

  // the category that holds the active route is always expanded
  useEffect(() => {
    const cat = NAV.find((c) => c.items.some((i) => isActive(i, pathname)))
    if (cat && !openCats[cat.id]) setOpenCats((o) => ({ ...o, [cat.id]: true }))
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pathname])
  useEffect(() => { try { localStorage.setItem(KEY, JSON.stringify(openCats)) } catch { /* storage unavailable */ } }, [openCats])
  useEffect(() => { onClose?.() }, [pathname]) // eslint-disable-line react-hooks/exhaustive-deps

  return (
    <aside id="app-sidebar" className={`viz-side ${open ? 'viz-side--open' : ''}`} aria-label="Feature navigation">
      <style>{DET_CSS}</style>
      <nav className="viz-side__inner">
        {NAV.map((cat) => {
          const expanded = !!openCats[cat.id]
          const CatIcon = cat.icon
          const hasActive = cat.items.some((i) => isActive(i, pathname))
          return (
            <div key={cat.id} style={{ marginBottom: 4 }}>
              <button type="button" className="viz-side__cat" aria-expanded={expanded} aria-controls={`cat-${cat.id}`} onClick={() => setOpenCats((o) => ({ ...o, [cat.id]: !o[cat.id] }))}
                style={hasActive ? { color: '#fff' } : undefined}>
                <CatIcon size={15} className={hasActive ? 'text-electric-400' : 'text-gray-500'} aria-hidden="true" />
                <span style={{ flex: 1, textAlign: 'left' }}>{cat.label}</span>
                {expanded ? <ChevronDown size={14} aria-hidden="true" /> : <ChevronRight size={14} aria-hidden="true" />}
              </button>
              {expanded && (
                <div id={`cat-${cat.id}`}>
                  {cat.items.map((it) => {
                    const I = it.icon
                    const active = isActive(it, pathname)
                    return (
                      <NavLink key={it.path} to={it.path} end={it.end} className={`viz-side__link ${active ? 'viz-side__link--active' : ''} cs-side-glow`} aria-current={active ? 'page' : undefined}>
                        <I size={14} aria-hidden="true" /><span>{it.label}</span>
                      </NavLink>
                    )
                  })}
                </div>
              )}
            </div>
          )
        })}
      </nav>
    </aside>
  )
}