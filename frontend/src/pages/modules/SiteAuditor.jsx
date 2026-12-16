import { useEffect, useState } from 'react'
import { Code2, Globe, KeyRound, Lock, Mail, ServerCog, ShieldAlert, ListChecks } from 'lucide-react'
import { moduleApi } from '../../services/moduleApi'
import { Card, ErrorBanner, PrimaryButton, inputCls } from '../../components/Bits'
import { GaugeCard, KpiTile, PanelCard, SeverityChip, SeverityTable, fmt } from '../../components/viz'

const ST = { pass: ['low', 'Pass'], warn: ['medium', 'Weak'], fail: ['high', 'Fail'], not_checked: ['neutral', 'Could not be checked'], info: ['info', 'Info'] }
const Chip = ({ s }) => <SeverityChip level={ST[s]?.[0] || 'neutral'} text={ST[s]?.[1] || s} />

export default function SiteAuditor() {
  const [domain, setDomain] = useState('')
  const [ok, setOk] = useState(false)
  const [res, setRes] = useState(null)
  const [past, setPast] = useState([])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)
  const [tab, setTab] = useState('nginx')
  const refresh = () => moduleApi.siteList().then((r) => setPast(r.items)).catch(() => {})
  useEffect(() => { refresh() }, [])
  const run = async () => {
    setBusy(true); setError(null)
    try { setRes(await moduleApi.siteAudit(domain.trim(), ok)); refresh() } catch (e) { setError(e) } finally { setBusy(false) }
  }
  const openPast = async (id) => { try { setRes(await moduleApi.siteGet(id)) } catch (e) { setError(e) } }
  const t = res?.tls_info
  const snippetKeys = ['nginx', 'apache', 'express', 'dns']

  return (
    <div className="viz-page">
      <h1 style={{ fontSize: '1.4rem', fontWeight: 800 }}>Website Security Configuration Auditor</h1>
      <p className="viz-note" style={{ marginBottom: 12 }}>Checks the configuration of a site <strong>you own</strong> (not whether a site is dangerous to visit - use URL & Website Intelligence for that). Read-only: one HEAD request, one homepage GET, a TLS handshake and DNS lookups. No crawling, scanning or attack payloads.</p>
      <ErrorBanner error={error} onClose={() => setError(null)} />
      <Card className="max-w-3xl" >
        <label htmlFor="dom" className="block text-sm font-medium text-gray-200 mb-1.5">Domain</label>
        <input id="dom" className={inputCls} placeholder="example.com" value={domain} onChange={(e) => setDomain(e.target.value)} maxLength={253} />
        <label className="text-sm text-gray-300" style={{ display: 'flex', gap: 8, marginTop: 10, alignItems: 'flex-start' }}>
          <input type="checkbox" style={{ marginTop: 4 }} checked={ok} onChange={(e) => setOk(e.target.checked)} />
          <span>I own this domain or I am authorised to test it.</span>
        </label>
        <PrimaryButton className="mt-3" disabled={!ok || domain.trim().length < 3} onClick={run} loading={busy} loadingLabel="Auditing (up to ~30 s)…">Run read-only audit</PrimaryButton>
        {past.length > 0 && <div className="mt-3 flex flex-wrap gap-2">{past.slice(0, 5).map((p) => <button key={p.id} type="button" className="viz-btn" onClick={() => openPast(p.id)}>{p.domain} · {Math.round(p.risk_score)}</button>)}</div>}
      </Card>

      {res && (
        <div style={{ display: 'grid', gap: 14, marginTop: 16 }}>
          <div className="viz-grid">
            <div className="viz-span-4"><GaugeCard title={`Risk score - ${res.domain}`} icon={ServerCog} value={res.risk_score} label="0 = best. Based on configuration only." sub={`Checked ${fmt(res.checked_at)}`} /></div>
            <div className="viz-span-8">
              <div className="viz-kpis">
                <KpiTile label="HTTPS" value={res.https_status.available ? 'Available' : 'Unavailable'} sub={res.https_status.redirect_detail} icon={Lock} accent={res.https_status.available ? 'green' : 'red'} />
                <KpiTile label="TLS" value={t.protocol || 'Unknown'} sub={t.cipher || 'Cipher not read'} icon={KeyRound} accent="blue" />
                <KpiTile label="Certificate" value={t.days_left != null ? `${t.days_left} days left` : t.valid === false ? 'Invalid' : 'Could not be read'} sub={t.issuer ? `Issuer: ${t.issuer}` : t.error || undefined} icon={Lock} accent="teal" />
                <KpiTile label="Missing / weak" value={res.missing_configurations.length} sub="Findings to fix" icon={ShieldAlert} accent="amber" />
              </div>
              {t.san?.length > 0 && <p className="viz-note mt-2">Certificate covers: {t.san.slice(0, 8).join(', ')}{t.san.length > 8 ? '…' : ''}</p>}
            </div>
          </div>

          <PanelCard title="Security headers" icon={ListChecks} accent="blue">
            <SeverityTable caption="Security headers" rows={res.headers.map((h) => ({ ...h, f: res.findings.find((x) => x.id === h.finding) }))}
              columns={[{ key: 'header', label: 'Header' }, { key: 'status', label: 'Result', render: (r) => <Chip s={r.f?.status} /> }, { key: 'value', label: 'Value', render: (r) => r.present ? <code className="text-xs break-all">{r.value}</code> : 'absent' }, { key: 'd', label: 'Explanation', render: (r) => r.f?.detail }]} />
          </PanelCard>
          <div className="viz-grid">
            <div className="viz-span-6"><PanelCard title="Cookie security" icon={KeyRound} accent="amber">
              <SeverityTable caption="Cookies" empty="No cookies were set on the homepage response (cookies elsewhere were not checked)." rows={res.cookies}
                columns={[{ key: 'name', label: 'Cookie' }, { key: 'secure', label: 'Secure', render: (r) => (r.secure ? 'Yes' : 'No') }, { key: 'httponly', label: 'HttpOnly', render: (r) => (r.httponly ? 'Yes' : 'No') }, { key: 'samesite', label: 'SameSite', render: (r) => r.samesite || 'not set' }]} />
              <p className="viz-note mt-1">Cookie values are never stored or shown.</p>
            </PanelCard></div>
            <div className="viz-span-6"><PanelCard title="DNS checks" subtitle={`for ${res.dns_domain}`} icon={Mail} accent="teal">
              <SeverityTable caption="DNS" rows={res.dns} columns={[{ key: 'check', label: 'Check' }, { key: 'status', label: 'Result', render: (r) => <Chip s={r.status} /> }, { key: 'detail', label: 'Detail' }]} />
            </PanelCard></div>
          </div>
          <PanelCard title="Missing or weak configurations" icon={ShieldAlert} accent="red">
            <SeverityTable caption="Findings" empty="Nothing failed among the checks that could run." rows={res.findings.filter((f) => f.status === 'fail' || f.status === 'warn')}
              columns={[{ key: 'severity', label: 'Severity', severity: true }, { key: 'title', label: 'Finding' }, { key: 'detail', label: 'Technical explanation' }]} />
            {res.not_checked.length > 0 && <div className="mt-3"><strong className="text-sm">Could not be checked (not the same as passing):</strong>
              <ul className="viz-note" style={{ paddingLeft: '1.1rem' }}>{res.not_checked.map((n) => <li key={n.id + n.title}>{n.title}: {n.reason}</li>)}</ul></div>}
          </PanelCard>
          <PanelCard title="Recommended fixes" icon={Code2} accent="green">
            {!res.fixes.length ? <p className="viz-note">No fixes needed for the checks that ran.</p> : (<>
              <div className="viz-seg" role="group" aria-label="Server type" style={{ marginBottom: 10 }}>{snippetKeys.map((k) => <button type="button" key={k} aria-pressed={tab === k} onClick={() => setTab(k)}>{k === 'dns' ? 'DNS record' : k}</button>)}</div>
              <div style={{ display: 'grid', gap: 14 }}>{res.fixes.map((f) => (
                <div key={f.fix_key}><div className="flex items-center gap-2"><SeverityChip level={f.severity} /><strong className="text-sm">{f.for}</strong></div>
                  <p className="text-sm text-gray-400 mt-1">{f.explanation}</p>
                  {f.snippets[tab] ? <pre className="viz-code mt-1">{f.snippets[tab]}</pre> : <p className="viz-note mt-1">No {tab} snippet for this item.</p>}</div>))}</div>
              <p className="viz-note mt-3">Snippets are examples - adapt domain names and test in staging before deploying.</p></>)}
          </PanelCard>
          <p className="viz-note"><Globe size={12} style={{ display: 'inline' }} aria-hidden="true" /> {res.disclaimer}</p>
        </div>
      )}
    </div>
  )
}
