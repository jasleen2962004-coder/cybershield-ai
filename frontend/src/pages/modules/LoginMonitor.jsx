import { useEffect, useRef, useState } from 'react'
import { AlertOctagon, Clock, Globe2, Grid3x3, MonitorSmartphone, Plus, ShieldAlert, Trash2, UserSearch } from 'lucide-react'
import { moduleApi } from '../../services/moduleApi'
import { Card, ErrorBanner, PrimaryButton, inputCls } from '../../components/Bits'
import { AreaTrendCard, GaugeCard, HeatmapGrid, KpiTile, PanelCard, SeverityChip, SeverityTable, fmt } from '../../components/viz'

const FIELDS = [['timestamp', 'Timestamp *'], ['status', 'Status (success/failure) *'], ['account', 'Account'], ['ip', 'IP address'], ['country', 'Location / country'], ['device', 'Device'], ['browser', 'Browser / user agent']]
const blank = { timestamp: '', status: 'success', account: '', ip: '', country: '', device: '', browser: '' }

export default function LoginMonitor() {
  const [mode, setMode] = useState('file')
  const [file, setFile] = useState(null)
  const [preview, setPreview] = useState(null)
  const [mapping, setMapping] = useState({})
  const [manual, setManual] = useState([])
  const [draft, setDraft] = useState(blank)
  const [geo, setGeo] = useState(false)
  const [scope, setScope] = useState('upload')
  const [status, setStatus] = useState(null)
  const [res, setRes] = useState(null)
  const [past, setPast] = useState([])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)
  const inputRef = useRef(null)
  const refresh = () => moduleApi.loginAudits().then((r) => setPast(r.items)).catch(() => {})
  useEffect(() => { moduleApi.loginStatus().then(setStatus).catch(() => {}); refresh() }, [])

  const pick = async (f) => {
    setFile(f); setPreview(null); setError(null)
    if (!f) return
    try { const p = await moduleApi.loginPreview(f); setPreview(p); setMapping(p.suggested_mapping) } catch (e) { setError(e) }
  }
  const run = async () => {
    setBusy(true); setError(null)
    try {
      setRes(mode === 'file' ? await moduleApi.loginAnalyzeFile(file, mapping, geo, scope) : await moduleApi.loginAnalyzeManual(manual, geo, scope))
      refresh(); moduleApi.loginStatus().then(setStatus).catch(() => {})
    } catch (e) { setError(e) } finally { setBusy(false) }
  }
  const clear = async () => { if (window.confirm('Delete all stored login events? Saved analyses stay.')) { await moduleApi.loginClear().catch(setError); moduleApi.loginStatus().then(setStatus) } }
  const addManual = () => {
    if (!draft.timestamp) { setError(new Error('Enter a timestamp, e.g. 2026-03-01T22:15:00Z')); return }
    setManual((m) => [...m, Object.fromEntries(Object.entries(draft).filter(([, v]) => v !== ''))]); setDraft(blank); setError(null)
  }
  const ready = mode === 'file' ? !!preview && mapping.timestamp && mapping.status : manual.length > 0
  const heat = res?.heatmap
  const evCols = [{ key: 'ts', label: 'Time', render: (r) => fmt(r.ts) }, { key: 'account', label: 'Account' }, { key: 'ip', label: 'IP' }, { key: 'country', label: 'Country' }, { key: 'browser', label: 'Browser / device', render: (r) => [r.device, r.browser].filter(Boolean).join(' / ') || '—' }]
  const alertCols = [{ key: 'severity', label: 'Severity', severity: true }, { key: 'title', label: 'Alert' }, { key: 'account', label: 'Account' }, { key: 'ts', label: 'When', render: (r) => fmt(r.ts) }, { key: 'reason', label: 'Reason' }]

  return (
    <div className="viz-page">
      <h1 style={{ fontSize: '1.4rem', fontWeight: 800 }}>Suspicious Login & Activity Monitor</h1>
      <p className="viz-note" style={{ marginBottom: 12 }}>Analyses <strong>only the login logs you give it</strong> (upload or manual entry). It is not continuous monitoring. Alerts are indicators, never proof that an account was compromised.</p>
      <ErrorBanner error={error} onClose={() => setError(null)} />
      <div className="viz-grid">
        <div className="viz-span-5" style={{ display: 'grid', gap: 12, alignContent: 'start' }}>
          <Card>
            <div className="viz-seg" role="group" aria-label="Input method" style={{ marginBottom: 10 }}>
              <button type="button" aria-pressed={mode === 'file'} onClick={() => setMode('file')}>Upload CSV / JSON</button>
              <button type="button" aria-pressed={mode === 'manual'} onClick={() => setMode('manual')}>Enter events</button>
            </div>
            {mode === 'file' ? (<>
              <p className="viz-note mb-2">Up to 2 MB and 5,000 rows. Re-uploading the same events never double-counts them.</p>
              <input ref={inputRef} type="file" accept=".csv,.json,.txt" aria-label="Login log file" className="text-sm text-gray-300" onChange={(e) => pick(e.target.files[0])} />
              {preview && (<div className="mt-3">
                <p className="text-sm text-gray-300 mb-2">{preview.row_count} rows. Check the column mapping:</p>
                <div style={{ display: 'grid', gap: 8 }}>{FIELDS.map(([k, label]) => (
                  <label key={k} className="text-xs text-gray-400" style={{ display: 'grid', gridTemplateColumns: '9rem 1fr', gap: 8, alignItems: 'center' }}>{label}
                    <select className={inputCls} value={mapping[k] || ''} onChange={(e) => setMapping((m) => ({ ...m, [k]: e.target.value || undefined }))}><option value="">— not in file —</option>{preview.columns.map((c) => <option key={c} value={c}>{c}</option>)}</select></label>))}</div>
                <div className="viz-table-wrap mt-3"><table className="viz-table"><thead><tr>{preview.columns.map((c) => <th key={c}>{c}</th>)}</tr></thead><tbody>{preview.sample.map((r, i) => <tr key={i}>{preview.columns.map((c) => <td key={c}>{String(r[c] ?? '').slice(0, 30)}</td>)}</tr>)}</tbody></table></div>
              </div>)}
            </>) : (<>
              <div style={{ display: 'grid', gap: 8 }}>
                {FIELDS.map(([k, label]) => k === 'status' ? (
                  <label key={k} className="text-xs text-gray-400" style={{ display: 'grid', gridTemplateColumns: '9rem 1fr', gap: 8, alignItems: 'center' }}>{label}
                    <select className={inputCls} value={draft.status} onChange={(e) => setDraft((d) => ({ ...d, status: e.target.value }))}><option value="success">success</option><option value="failure">failure</option></select></label>
                ) : (
                  <label key={k} className="text-xs text-gray-400" style={{ display: 'grid', gridTemplateColumns: '9rem 1fr', gap: 8, alignItems: 'center' }}>{label}
                    <input className={inputCls} value={draft[k]} placeholder={k === 'timestamp' ? '2026-03-01T22:15:00Z' : ''} onChange={(e) => setDraft((d) => ({ ...d, [k]: e.target.value }))} /></label>))}
                <button type="button" className="viz-btn" onClick={addManual}><Plus size={14} aria-hidden="true" />Add event</button>
              </div>
              {manual.length > 0 && <div className="mt-3"><p className="text-sm text-gray-300">{manual.length} event(s) ready</p><button type="button" className="viz-btn mt-1" onClick={() => setManual([])}>Clear list</button></div>}
            </>)}
            <div className="mt-4" style={{ display: 'grid', gap: 8 }}>
              <label className="text-sm text-gray-300" style={{ display: 'flex', gap: 8, alignItems: 'flex-start' }}>
                <input type="checkbox" style={{ marginTop: 4 }} checked={geo} disabled={status && !status.geolocation_available} onChange={(e) => setGeo(e.target.checked)} />
                <span>Look up countries from IP addresses. <strong className="text-amber-300">This sends the log’s public IPs to a third-party service (ip-api.com).</strong>{status && !status.geolocation_available && ' Disabled on this server.'}</span></label>
              <label className="text-sm text-gray-300">Analyse <select className={`${inputCls} mt-1`} value={scope} onChange={(e) => setScope(e.target.value)}><option value="upload">only the events I provide now</option><option value="all">these plus all stored events (de-duplicated)</option></select></label>
              <PrimaryButton disabled={!ready} onClick={run} loading={busy} loadingLabel="Analysing…">Analyse logs</PrimaryButton>
              {status && <p className="viz-note">{status.stored_events} event(s) stored. The anomaly model needs {status.min_events_for_ml}+ events. <button type="button" className="underline" onClick={clear}><Trash2 size={11} style={{ display: 'inline' }} aria-hidden="true" /> delete stored events</button></p>}
            </div>
          </Card>
          {past.length > 0 && <Card><h3 className="text-sm font-semibold mb-2">Past analyses</h3>{past.slice(0, 8).map((p) => <button key={p.id} type="button" className="block text-sm text-electric-400 underline" onClick={() => moduleApi.loginAudit(p.id).then(setRes).catch(setError)}>{fmt(p.created_at)} — {p.source_name} ({p.event_count} events, {p.risk_level})</button>)}</Card>}
        </div>

        <div className="viz-span-7" style={{ display: 'grid', gap: 12, alignContent: 'start' }}>
          {!res ? <PanelCard title="Results" icon={UserSearch} expandable={false}><p className="viz-note">No data yet - upload a log or enter events and run the analysis.</p></PanelCard> : (<>
            <div className="viz-grid">
              <div className="viz-span-5"><GaugeCard title="Activity risk score" icon={UserSearch} value={res.risk_score} label="0 = best. From rules and a statistical model." sub={`${res.summary.events} events · ${res.summary.accounts} account(s)`} /></div>
              <div className="viz-span-7"><div className="viz-kpis">
                <KpiTile label="Successful" value={res.summary.successful} accent="green" icon={Clock} />
                <KpiTile label="Failed" value={res.summary.failed} accent="red" icon={AlertOctagon} />
                <KpiTile label="Alerts" value={res.alert_total} accent="amber" icon={ShieldAlert} />
                <KpiTile label="Unrecognised status" value={res.summary.unknown_status} sub="Rows not counted as success/failure" accent="purple" />
              </div></div>
            </div>
            <div className="viz-warn" role="note"><ShieldAlert size={15} aria-hidden="true" /><span>{res.limitations[0]} {res.limitations[1]}</span></div>
            {res.notes.length > 0 && <ul className="viz-note" style={{ paddingLeft: '1.1rem' }}>{res.notes.map((n, i) => <li key={i}>{n}</li>)}</ul>}
            {res.ingest.unrecognised_status_values?.length > 0 && <p className="viz-note">Status values not understood: {res.ingest.unrecognised_status_values.map((u) => `“${u.value}” ×${u.count}`).join(', ')}.</p>}
            <p className="viz-note">Anomaly model: {res.anomaly_model.message} {res.anomaly_model.status === 'ok' && 'Flagged events are statistical anomalies, not proof of compromise.'} {res.geolocation.status !== 'not_requested' && res.geolocation.message}</p>
            <AreaTrendCard title="Login activity timeline" subtitle="Successful vs failed logins per day (UTC)" icon={Clock} data={res.timeline} xKey="date" series={[{ key: 'successful', label: 'Successful', color: '#22c55e' }, { key: 'failed', label: 'Failed', color: '#ef4444' }]} emptyHint="No events with usable timestamps." />
            <HeatmapGrid title="Logins by hour × weekday" subtitle="Event counts, UTC" icon={Grid3x3} rows={heat.weekdays} cols={Array.from({ length: 24 }, (_, i) => String(i).padStart(2, '0'))} values={heat.rows} colLabelEvery={3} rgb="59,130,246" />
            <PanelCard title="Suspicious activity alerts" icon={ShieldAlert} accent="red"><SeverityTable caption="Alerts" empty="No alerts were raised." rows={res.alerts} columns={alertCols} />
              {res.alert_total > res.alerts.length && <p className="viz-note mt-1">Showing the first {res.alerts.length} of {res.alert_total}.</p>}</PanelCard>
            <div className="viz-grid">
              <div className="viz-span-6"><PanelCard title="Unusual locations" icon={Globe2} accent="amber"><SeverityTable caption="Locations" empty="No unusual locations (or no location data in the log)." rows={res.unusual_locations} columns={[{ key: 'severity', label: 'Severity', severity: true }, { key: 'account', label: 'Account' }, { key: 'reason', label: 'Reason' }]} /></PanelCard></div>
              <div className="viz-span-6"><PanelCard title="Unfamiliar devices" icon={MonitorSmartphone} accent="purple"><SeverityTable caption="Devices" empty="No unfamiliar devices (or no device data in the log)." rows={res.unfamiliar_devices} columns={[{ key: 'severity', label: 'Severity', severity: true }, { key: 'account', label: 'Account' }, { key: 'reason', label: 'Reason' }]} /></PanelCard></div>
              <div className="viz-span-6"><PanelCard title="Successful attempts" icon={Clock} accent="green"><SeverityTable caption="Successful" empty="None." rows={res.successful_attempts.slice(0, 25)} columns={evCols} /></PanelCard></div>
              <div className="viz-span-6"><PanelCard title="Failed attempts" icon={AlertOctagon} accent="red"><SeverityTable caption="Failed" empty="None." rows={res.failed_attempts.slice(0, 25)} columns={evCols} /></PanelCard></div>
            </div>
            <PanelCard title="Recommendations" icon={ShieldAlert} accent="green"><ul className="text-sm text-gray-300" style={{ paddingLeft: '1.1rem', display: 'grid', gap: 4 }}>{res.recommendations.map((r, i) => <li key={i}>{r}</li>)}</ul></PanelCard>
          </>)}
        </div>
      </div>
    </div>
  )
}
