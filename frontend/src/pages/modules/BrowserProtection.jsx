import { API_BASE } from '../../config'
import { useEffect, useState } from 'react'
import { AlertTriangle, CheckCircle2, Chrome, Download, ShieldCheck, XCircle } from 'lucide-react'
import { Card, ErrorBanner } from '../../components/Bits'
import { PanelCard } from '../../components/viz'

export default function BrowserProtection() {
  const [ping, setPing] = useState({ state: 'checking' })
  const check = async () => {
    setPing({ state: 'checking' })
    try {
      const check = async () => {
  setPing({ state: 'checking' })
     try {
      const r = await fetch(`${API_BASE}/extension/ping`)
      if (!r.ok) throw new Error(`HTTP ${r.status}`)
      setPing({ state: 'ok', at: new Date() })
    } catch (e) { setPing({ state: 'down', error: e.message }) }
}
      if (!r.ok) throw new Error(`HTTP ${r.status}`)
      setPing({ state: 'ok', at: new Date() })
    } catch (e) { setPing({ state: 'down', error: e.message }) }
  }
  useEffect(() => { check() }, [])
  return (
    <div className="viz-page">
      <h1 style={{ fontSize: '1.4rem', fontWeight: 800 }}>Browser Security & Phishing Protection</h1>
      <p className="viz-note" style={{ marginBottom: 12 }}>A Chromium (Manifest V3) extension that asks your own CyberShield backend about pages you open and warns you about confirmed threats. This page explains setup and shows whether the backend is reachable. It does not monitor your browser.</p>
      <div className="viz-grid">
        <div className="viz-span-4">
          <PanelCard title="Backend status" icon={ShieldCheck} accent={ping.state === 'ok' ? 'green' : 'red'} expandable={false}>
            {ping.state === 'checking' && <p className="viz-note" role="status">Checking…</p>}
            {ping.state === 'ok' && <p className="text-sm flex gap-2 items-center" role="status"><CheckCircle2 size={16} className="text-green-400" aria-hidden="true" />Extension API reachable ({ping.at.toLocaleTimeString()}).</p>}
            {ping.state === 'down' && <p className="text-sm flex gap-2 items-center" role="alert"><XCircle size={16} className="text-red-400" aria-hidden="true" />Extension API not reachable ({ping.error}). Start the backend, then retry.</p>}
            <button type="button" className="viz-btn mt-3" onClick={check}>Re-check</button>
            <p className="viz-note mt-2">This only tests that the API answers. It cannot tell whether the extension is installed in your browser - open the extension popup for its own status.</p>
          </PanelCard>
        </div>
        <div className="viz-span-8">
          <Card>
            <h2 className="text-base font-semibold mb-2 flex items-center gap-2"><Download size={16} aria-hidden="true" />Install (unpacked)</h2>
            <ol className="text-sm text-gray-300" style={{ paddingLeft: '1.1rem', display: 'grid', gap: 6, listStyle: 'decimal' }}>
              <li>Open <code>chrome://extensions</code> (or <code>edge://extensions</code>) and switch on <strong>Developer mode</strong>.</li>
              <li>Choose <strong>Load unpacked</strong> and select the <code>browser-extension/</code> folder of this project.</li>
              <li>Open the extension’s <strong>Options</strong>. The backend URL defaults to <code>http://localhost:8000</code>; for another address, set it and approve the permission prompt.</li>
              <li>Visit a page. Confirmed threats show a full warning; suspicious pages ask for confirmation; low or unknown results never interrupt you.</li>
            </ol>
            <p className="viz-note mt-2">If your server restricts <code>CORS_ORIGINS</code>, add the extension’s origin (<code>chrome-extension://&lt;id&gt;</code>) to it.</p>
          </Card>
        </div>
        <div className="viz-span-6">
          <PanelCard title="Privacy" icon={Chrome} accent="teal" expandable={false}>
            <ul className="text-sm text-gray-300" style={{ paddingLeft: '1.1rem', display: 'grid', gap: 5, listStyle: 'disc' }}>
              <li>Pages you visit are sent <strong>to your own backend</strong> and from there to the reputation services you configured (for example VirusTotal, URLhaus).</li>
              <li>Fragments are removed, and query strings are removed by default (a setting lets you include them).</li>
              <li>No browsing history is stored: only the warnings you were shown, capped, locally in the browser, with a clear button.</li>
              <li>chrome://, extension, localhost, private-network and non-web addresses are never checked. No API keys live in the extension.</li>
            </ul>
          </PanelCard>
        </div>
        <div className="viz-span-6">
          <PanelCard title="Honest limitations" icon={AlertTriangle} accent="amber" expandable={false}>
            <ul className="text-sm text-gray-300" style={{ paddingLeft: '1.1rem', display: 'grid', gap: 5, listStyle: 'disc' }}>
              <li>Manifest V3 checks start when a navigation starts and then redirect to the warning page - they cannot guarantee that no request reaches the site first.</li>
              <li>“Not listed” does not mean “safe”. If the backend is unreachable you see “unable to check”, never “safe”.</li>
              <li>Only <em>confirmed</em> threat-intel listings trigger the full block; heuristics only ask for confirmation and never block automatically.</li>
            </ul>
          </PanelCard>
        </div>
      </div>
      <ErrorBanner error={null} />
    </div>
  )
}
