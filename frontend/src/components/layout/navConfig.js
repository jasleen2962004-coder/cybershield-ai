import {
  LayoutDashboard, ScanSearch, Globe, ImageIcon, QrCode, ShieldCheck, ServerCog, TrendingUp, LifeBuoy, Bot,
  FileText, History,
  Radar, Siren, BookOpen, Lock,
} from 'lucide-react'

// Organisation only: categories group existing and new pages, they never merge features.
export const NAV = [
  { id: 'overview', label: 'Overview', icon: Radar, items: [{ label: 'Security Overview', path: '/overview', icon: LayoutDashboard }] },
  { id: 'detection', label: 'Detection', icon: ScanSearch, items: [
    { label: 'AI Scam Analysis', path: '/', icon: ScanSearch, end: true },
    { label: 'URL & Website Intelligence', path: '/features/website-safety', icon: Globe },
    { label: 'Screenshot Scam Detection', path: '/features/screenshot', icon: ImageIcon },
    { label: 'QR Code Scam Detection', path: '/features/qr', icon: QrCode },
  ] },
  { id: 'prevention', label: 'Prevention & Protection', icon: ShieldCheck, items: [
    { label: 'Browser Security & Phishing Protection', path: '/modules/browser-protection', icon: ShieldCheck },
    { label: 'Website Security Auditor', path: '/modules/site-auditor', icon: ServerCog },
  ] },
  { id: 'response', label: 'Incident Response & Recovery', icon: Siren, items: [{ label: 'Incident Assistant', path: '/modules/incident-response', icon: LifeBuoy }] },
  { id: 'assistant', label: 'AI Security Assistance', icon: Bot, items: [{ label: 'Cybersecurity Chatbot', path: '/modules/chatbot', icon: Bot }] },
  { id: 'reports', label: 'Reports & History', icon: FileText, items: [
    { label: 'Analysis History', path: '/history', icon: History },
  ] },
  { id: 'threat-intel', label: 'Threat Intel', icon: TrendingUp, items: [{ label: 'Threat Intel', path: '/threat-trends', icon: TrendingUp }] },
]
export { BookOpen, Lock }