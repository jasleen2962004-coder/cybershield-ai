import { useEffect, useState } from 'react'
import { CheckCircle2, CircleSlash, ListChecks, Router, ShieldAlert, Upload, Wifi } from 'lucide-react'
import { moduleApi } from '../../services/moduleApi'
import { Card, ErrorBanner, PrimaryButton, inputCls } from '../../components/Bits'
import { GaugeCard, KpiTile, PanelCard, SeverityChip, SeverityTable, fmt } from '../../components/viz'

const TRI = [['', 'Not sure / skip'], ['yes', 'Yes'], ['no', 'No']]
const STATUS_TEXT = { ok: 'Pass', bad: 'Fail', weak: 'Weak', not_checked: 'Not checked' }

function Select({ id, label, value, onChange, options }) {
  return (
    <div><label htmlFor={id} className="block text-sm font-medium text-gray-200 mb-1.5">{label}</label>
      <select id={id} className={inputCls} value={value} onChange={(e) => onChange(e.target.value)}>{options.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select></div>
  )
}

export default function NetworkAuditor() {
  const [f, setF] = useState({ ssid: '', encryption: '', cipher: '', wps_enabled: '', default_admin_changed: '', remote_admin: '', upnp: '', guest_network: '', firmware_installed: '', firmware_latest_known: '', auto_update: '', devices_text: '', known_devices_text: '', config_text: '' })
  const [fileName, setFileName] = useState('')
  const [res, setRes] = useState(null)
  const [past, setPast] = useState([])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)
  const set = (k) => (v) => setF((s) => ({ ...s, [k]: v }))
  const refresh = () => moduleApi.networkList().then((r) => setPast(r.items)).catch(() => {})
  useEffect(() => { refresh() }, [])

  const onFile = async (file, key) => {
    if (!file) return
    if (file.size > 200 * 1024) { setError(new Error('That file is larger than 200 KB. Paste only the relevant settings.')); return }
    set(key)(await file.text())
    if (key === 'config_text') setFileName(file.name)
  }
  const run = async () => {
    setBusy(true); setError(null)
    const body = Object.fromEntries(Object.entries(f).filter(([, v]) => v !== ''))
    try { setRes(await moduleApi.networkAudit(body)); refresh() } catch (e) { setError(e) } finally { setBusy(false) }
  }
  const openPast = async (id) => { try { setRes(await moduleApi.networkGet(id)) } catch (e) { setError(e) } }

  return (
    <div className="viz-page">
      <h1 style={{ fontSize: '1.4rem', fontWeight: 800 }}>Wi-Fi & Network Security Auditor</h1>
      <p className="viz-note" style={{ marginBottom: 12 }}>Input only: CyberShield never scans your network or connects to your router. Answer what you know - anything you skip is shown as “not checked”, never as safe. Do not enter your Wi-Fi or admin password.</p>
      <ErrorBanner error={error} onClose={() => setError(null)} />
      <div className="viz-grid">
        <div className="viz-span-5" style={{ display: 'grid', gap: 12, alignContent: 'start' }}>
          <Card>
            <h2 className="text-base font-semibold mb-3 flex items-center gap-2"><Router size={16} aria-hidden="true" />Router details</h2>
            <div style={{ display: 'grid', gap: 12, gridTemplateColumns: 'repeat(auto-fit,minmax(11rem,1fr))' }}>
              <div><label htmlFor="ssid" className="block text-sm font-medium text-gray-200 mb-1.5">Network name (SSID)</label><input id="ssid" className={inputCls} maxLength={64} value={f.ssid} onChange={(e) => set('ssid')(e.target.value)} /></div>
              <Select id="enc" label="Wi-Fi security" value={f.encryption} onChange={set('encryption')} options={[['', 'Not sure / skip'], ['open', 'Open (none)'], ['wep', 'WEP'], ['wpa', 'WPA'], ['wpa2', 'WPA2'], ['wpa2_wpa3', 'WPA2/WPA3 mixed'], ['wpa3', 'WPA3']]} />
              <Select id="cipher" label="Cipher" value={f.cipher} onChange={set('cipher')} options={[['', 'Not sure / skip'], ['aes', 'AES / CCMP'], ['tkip', 'TKIP'], ['tkip_aes', 'TKIP + AES']]} />
              <Select id="wps" label="WPS enabled?" value={f.wps_enabled} onChange={set('wps_enabled')} options={TRI} />
              <Select id="admin" label="I changed the default admin login (self-declared)" value={f.default_admin_changed} onChange={set('default_admin_changed')} options={TRI} />
              <Select id="remote" label="Remote administration on?" value={f.remote_admin} onChange={set('remote_admin')} options={TRI} />
              <Select id="upnp" label="UPnP on?" value={f.upnp} onChange={set('upnp')} options={TRI} />
              <Select id="guest" label="Guest network" value={f.guest_network} onChange={set('guest_network')} options={[['', 'Not sure / skip'], ['none', 'No guest network'], ['isolated', 'Isolated'], ['not_isolated', 'Not isolated']]} />
              <div><label htmlFor="fwi" className="block text-sm font-medium text-gray-200 mb-1.5">Installed firmware version</label><input id="fwi" className={inputCls} maxLength={40} value={f.firmware_installed} onChange={(e) => set('firmware_installed')(e.target.value)} /></div>
              <div><label htmlFor="fwl" className="block text-sm font-medium text-gray-200 mb-1.5">Latest version you found (vendor site)</label><input id="fwl" className={inputCls} maxLength={40} value={f.firmware_latest_known} onChange={(e) => set('firmware_latest_known')(e.target.value)} /></div>
              <Select id="auto" label="Automatic updates on?" value={f.auto_update} onChange={set('auto_update')} options={TRI} />
            </div>
          </Card>
          <Card>
            <h2 className="text-base font-semibold mb-1 flex items-center gap-2"><Upload size={16} aria-hidden="true" />Router configuration report (optional)</h2>
            <p className="viz-note mb-2">Text, JSON or key=value. Parsed on a best-effort basis; password/key fields are ignored. Form answers take priority.</p>
            <input type="file" accept=".txt,.json,.cfg,.conf,.log" aria-label="Upload configuration report" onChange={(e) => onFile(e.target.files[0], 'config_text')} className="text-sm text-gray-300" />
            {fileName && <p className="viz-note mt-1">Loaded {fileName}</p>}
            <textarea className={`${inputCls} mt-2`} rows={4} placeholder="…or paste it here" value={f.config_text} onChange={(e) => set('config_text')(e.target.value)} maxLength={200000} aria-label="Configuration text" />
          </Card>
          <Card>
            <h2 className="text-base font-semibold mb-1">Connected devices (optional)</h2>
            <p className="viz-note mb-2">One per line: name, MAC, IP. Devices are only ever taken from what you paste.</p>
            <textarea className={inputCls} rows={4} value={f.devices_text} onChange={(e) => set('devices_text')(e.target.value)} aria-label="Device list" placeholder="Living-room TV, AA:BB:CC:DD:EE:01, 192.168.1.20" />
            <textarea className={`${inputCls} mt-2`} rows={3} value={f.known_devices_text} onChange={(e) => set('known_devices_text')(e.target.value)} aria-label="Known devices" placeholder="Devices you recognise (name or MAC) - needed to flag unfamiliar ones" />
            <input type="file" aria-label="Upload device list" className="text-sm text-gray-300 mt-2" onChange={(e) => onFile(e.target.files[0], 'devices_text')} />
          </Card>
          <PrimaryButton onClick={run} loading={busy} loadingLabel="Auditing…">Run audit</PrimaryButton>
          {past.length > 0 && <Card><h3 className="text-sm font-semibold mb-2">Past audits</h3>{past.slice(0, 6).map((p) => <button key={p.id} type="button" className="block text-sm text-electric-400 underline" onClick={() => openPast(p.id)}>{fmt(p.created_at)} — {p.risk_level} ({Math.round(p.risk_score)})</button>)}</Card>}
        </div>

        <div className="viz-span-7" style={{ display: 'grid', gap: 12, alignContent: 'start' }}>
          {!res ? <PanelCard title="Results" icon={Wifi} expandable={false}><p className="viz-note">Run an audit to see your score, findings and recommendations.</p></PanelCard> : (<>
            <div className="viz-grid">
              <div className="viz-span-6"><GaugeCard title="Network risk score" icon={Wifi} value={res.risk_score} label="0 = best. Higher means more exposure." sub={`Network Security Score: ${res.security_score}/100`} /></div>
              <div className="viz-span-6" style={{ display: 'grid', gap: 10, alignContent: 'start' }}>
                <KpiTile label="Encryption" value={res.encryption_status.label} sub={res.encryption_status.cipher ? `Cipher: ${res.encryption_status.cipher}` : STATUS_TEXT[res.encryption_status.status]} accent="blue" />
                <KpiTile label="WPS" value={res.wps_status.label} sub={STATUS_TEXT[res.wps_status.status]} accent="amber" />
                <KpiTile label="Router firmware" value={res.firmware_status.status.replace('_', ' ')} sub={res.firmware_status.message} accent="teal" />
              </div>
            </div>
            <p className="viz-note">{res.score_note}</p>
            <PanelCard title="Detected weaknesses" icon={ShieldAlert} accent="red">
              <SeverityTable caption="Weaknesses" empty="No weaknesses found among the checks that could run." rows={res.weaknesses}
                columns={[{ key: 'severity', label: 'Severity', severity: true }, { key: 'title', label: 'Finding' }, { key: 'detail', label: 'Why it matters' }]} />
            </PanelCard>
            <PanelCard title="Checklist" subtitle={`${res.checks_run} of ${res.checks_total} checks had data`} icon={ListChecks} accent="teal">
              <div style={{ display: 'grid', gap: 8, gridTemplateColumns: 'repeat(auto-fill,minmax(12rem,1fr))' }}>
                {res.findings.map((x) => (
                  <div key={x.id} className="viz-kpi" style={{ '--accent': x.status === 'ok' ? '#22c55e' : x.status === 'not_checked' ? '#64748b' : '#ef4444', padding: '0.5rem 0.7rem' }}>
                    <div className="viz-kpi__label">{x.status === 'ok' ? <CheckCircle2 size={13} aria-hidden="true" /> : x.status === 'not_checked' ? <CircleSlash size={13} aria-hidden="true" /> : <ShieldAlert size={13} aria-hidden="true" />}{x.title}</div>
                    <div style={{ fontSize: '0.8rem', fontWeight: 700, marginTop: 2 }}>{STATUS_TEXT[x.status]}</div>
                  </div>
                ))}
              </div>
            </PanelCard>
            <PanelCard title="Device information" icon={Router} accent="purple">
              {!res.device_info.provided ? <p className="viz-note" role="status">{res.device_info.message}</p> : (<>
                <p className="viz-note mb-2">{res.device_info.message}</p>
                <SeverityTable caption="Devices" rows={res.device_info.devices} columns={[{ key: 'name', label: 'Name' }, { key: 'mac', label: 'MAC' }, { key: 'ip', label: 'IP' },
                  { key: 'status', label: 'Status', render: (r) => <SeverityChip level={r.status === 'potentially_unknown' ? 'medium' : r.status === 'known' ? 'low' : 'neutral'} text={r.status.replace('_', ' ')} /> }, { key: 'note', label: 'Note' }]} /></>)}
            </PanelCard>
            <PanelCard title="Recommended improvements" icon={ListChecks} accent="green">
              {res.recommendations.length ? <ol className="text-sm text-gray-300" style={{ paddingLeft: '1.1rem', display: 'grid', gap: 6 }}>{res.recommendations.map((r, i) => <li key={i}><SeverityChip level={r.severity} /> {r.text} <span className="viz-note">({r.for})</span></li>)}</ol> : <p className="viz-note">Nothing to improve among the checks that could run.</p>}
            </PanelCard>
            {res.config_parse && (
              <PanelCard title="What was read from the uploaded report" subtitle={`Format: ${res.config_parse.format}, ${res.config_parse.lines_read} line(s)`} accent="blue">
                <SeverityTable caption="Recognised fields" empty="No fields were recognised." rows={res.config_parse.recognized} columns={[{ key: 'field', label: 'Field in report' }, { key: 'meaning', label: 'Understood as' }, { key: 'value', label: 'Value' }]} />
                {res.config_parse.unrecognized.length > 0 && <p className="viz-note mt-2"><strong>Not recognised:</strong> {res.config_parse.unrecognized.join(', ')}</p>}
                {res.config_parse.ignored_sensitive.length > 0 && <p className="viz-note mt-1"><strong>Ignored (looked like secrets, values discarded):</strong> {res.config_parse.ignored_sensitive.join(', ')}</p>}
              </PanelCard>)}
            <p className="viz-note">{res.disclaimer}</p>
          </>)}
        </div>
      </div>
    </div>
  )
}
