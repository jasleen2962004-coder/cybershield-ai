import { useState } from 'react'
import { Menu, X } from 'lucide-react'
import Sidebar from './Sidebar'
import '../../styles/viz.css'

// Sidebar on the left (desktop) / slide-in drawer (mobile). The existing top Navbar is rendered by App.jsx, untouched.
export default function AppShell({ children }) {
  const [open, setOpen] = useState(false)
  return (
    <div style={{ display: 'flex', alignItems: 'flex-start' }}>
      <Sidebar open={open} onClose={() => setOpen(false)} />
      <button type="button" className="viz-side__toggle viz-btn" onClick={() => setOpen((o) => !o)} aria-expanded={open} aria-controls="app-sidebar">
        {open ? <X size={16} aria-hidden="true" /> : <Menu size={16} aria-hidden="true" />}{open ? 'Close menu' : 'Menu'}
      </button>
      <div className={`viz-scrim ${open ? 'viz-scrim--open' : ''}`} onClick={() => setOpen(false)} aria-hidden="true" />
      <div style={{ flex: 1, minWidth: 0 }}>{children}</div>
    </div>
  )
}
