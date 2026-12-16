import { useState } from 'react'
import { RefreshCw, ShieldAlert, Clock, Activity, Globe2, Wrench, Database, Radar } from 'lucide-react'
import { PieChart, Pie, Cell, ResponsiveContainer, Tooltip, BarChart, Bar, XAxis, YAxis, CartesianGrid, Legend } from 'recharts'
import { Card, SectionTitle, Badge, DataBadge, ErrorBanner, Spinner } from '../components/Bits'
import IntelFilters, { DEFAULT_FILTERS } from '../components/IntelFilters'
import useIntel from '../hooks/useIntel'
import { Link } from 'react-router-dom'

export const CAT_COLORS = { Phishing: '#3b82f6', 'Malware distribution': '#ef4444' }
export const SEV_COLORS = { low: '#22c55e', medium: '#f59e0b', high: '#ef4444', critical: '#b91c1c' }
const TIP = { contentStyle: { background: '#111a2e', border: '1px solid #233047', borderRadius: 8, fontSize: 12 } }
const AXIS = { tick: { fontSize: 11, fill: '#9ca3af' }, axisLine: { stroke: '#233047' }, tickLine: false }

export function fmt(iso) {
  return iso ? new Date(iso).toLocaleString() : 'never'
}

export function SourceCards({ sources }) {
  return (
    <div className="grid sm:grid-cols-2 gap-3">
      {sources.map((s) => (
        <div key={s.id} className="p-3 rounded-xl bg-navy-800/80 border border-navy-600">
          <div className="flex items-center justify-between gap-2">
            <p className="text-sm font-semibold text-white">{s.name}</p>
            {!s.configured ? <Badge tone="neutral">Not configured</Badge> : s.last_error ? <Badge tone="high">Last pull failed</Badge> : s.last_success ? <Badge tone="low">Connected</Badge> : <Badge tone="medium">No data yet</Badge>}
          </div>
          <p className="text-xs text-gray-400 mt-1.5 flex items-center gap-1"><Clock size={12} /> Last successful update: {fmt(s.last_success)}</p>
          {s.configured && <p className="text-xs text-gray-500">{s.items_in_range} item(s) in range · {s.last_count} in last pull</p>}
          {s.note && <p className="text-xs text-amber-300 mt-1">{s.note}</p>}
          {s.last_error && <p className="text-xs text-red-300 mt-1">{s.last_error}</p>}
        </div>
      ))}
    </div>
  )
}

export default function ThreatTrends() {
  const [filters, setFilters] = useState(DEFAULT_FILTERS)
  const [limit, setLimit] = useState(25)
  const { data, loading, error, refresh, refreshing, refreshMsg } = useIntel({ ...filters, limit })

  return (
    <div className="max-w-6xl mx-auto px-4 sm:px-6 py-10">
      <div className="flex flex-wrap items-start justify-between gap-3 mb-1">
        <div>
          <h1 className="text-2xl font-bold text-white flex items-center gap-2"><Radar className="text-electric-400" /> Threat Intelligence Dashboard</h1>
          <p className="text-sm text-gray-400 mt-1 flex items-center gap-2 flex-wrap">
            <Clock size={13} /> Last successful update: <b className="text-gray-200">{fmt(data?.last_successful_update)}</b>
            {data && <span className="text-gray-500">· auto-refresh {data.auto_refresh.enabled ? `every ${data.auto_refresh.interval_minutes} min` : 'off'} · page re-reads every minute</span>}
          </p>
        </div>
        <button onClick={refresh} disabled={refreshing} className="flex items-center gap-2 px-4 py-2 rounded-xl bg-electric-600 hover:bg-electric-500 disabled:opacity-50 text-sm font-semibold text-white">
          <RefreshCw size={14} className={refreshing ? 'animate-spin' : ''} /> {refreshing ? 'Refreshing...' : 'Refresh now'}
        </button>
      </div>
      {refreshMsg && <p className={`text-xs mt-2 ${refreshMsg.tone === 'ok' ? 'text-green-300' : refreshMsg.tone === 'err' ? 'text-red-300' : 'text-amber-300'}`}>{refreshMsg.text}</p>}

      <div className="flex flex-wrap gap-2 my-4 text-[11px] text-gray-400 items-center">
        <DataBadge kind="live" /> from providers <DataBadge kind="estimated" /> derived by CyberShield <DataBadge kind="local" /> your own analyses
      </div>

      <Card className="mb-5"><IntelFilters filters={filters} onChange={(f) => { setFilters(f); setLimit(25) }} categories={data?.categories} /></Card>

      <ErrorBanner error={error} />
      {loading && !data && <Spinner label="Loading threat intelligence..." />}

      {data && (
        <>
          <SectionTitle icon={Database}>Data sources</SectionTitle>
          <SourceCards sources={data.sources} />

          {data.totals.threats === 0 ? (
            <Card className="mt-5 text-center py-10">
              <ShieldAlert className="mx-auto text-gray-500 mb-2" />
              <p className="text-gray-200 font-semibold">No threat data for these filters</p>
              <p className="text-sm text-gray-400 mt-1 max-w-xl mx-auto">
                {data.last_successful_update
                  ? 'Nothing matches the selected date range, category, severity and source. Try widening the filters.'
                  : 'No feed has been downloaded yet. Check the source cards above — OpenPhish needs internet access from the server, and URLhaus needs a free URLHAUS_AUTH_KEY. No sample data is shown here.'}
              </p>
            </Card>
          ) : (
            <Dashboard data={data} limit={limit} setLimit={setLimit} />
          )}

          <LocalActivity local={data.local} />
          <ul className="mt-6 space-y-1 text-[11px] text-gray-500 list-disc pl-5">{Object.values(data.data_labels).map((t, i) => <li key={i}>{t}</li>)}</ul>
        </>
      )}
    </div>
  )
}

function Dashboard({ data, limit, setLimit }) {
  const { totals, timeline, categories, techniques, brands, tags, countries, recent, geo_coverage: geo } = data
  const catData = Object.entries(totals.by_category).map(([name, value]) => ({ name, value }))
  const sevData = ['critical', 'high', 'medium', 'low'].filter((s) => totals.by_severity[s]).map((s) => ({ name: s, value: totals.by_severity[s] }))
  return (
    <div className="mt-5 space-y-5">
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <Kpi label="Threat URLs in range" value={totals.threats} badge="live" />
        <Kpi label="Phishing" value={totals.by_category.Phishing || 0} badge="live" />
        <Kpi label="Malware distribution" value={totals.by_category['Malware distribution'] || 0} badge="live" />
        <Kpi label="Critical / High (est.)" value={(totals.by_severity.critical || 0) + (totals.by_severity.high || 0)} badge="estimated" />
      </div>

      <Card>
        <div className="flex items-center justify-between"><SectionTitle icon={Activity}>Threat activity over time</SectionTitle><DataBadge kind="live" /></div>
        <ResponsiveContainer width="100%" height={250}>
          <BarChart data={timeline}>
            <CartesianGrid stroke="#182338" strokeDasharray="3 3" />
            <XAxis dataKey="date" {...AXIS} tickFormatter={(d) => d.slice(5)} /><YAxis {...AXIS} allowDecimals={false} />
            <Tooltip {...TIP} /><Legend wrapperStyle={{ fontSize: 11 }} />
            {categories.map((c) => <Bar key={c} dataKey={c} stackId="a" fill={CAT_COLORS[c] || '#14b8b8'} />)}
          </BarChart>
        </ResponsiveContainer>
        <p className="text-[11px] text-gray-500">{data.data_labels.timeline_basis}</p>
      </Card>

      <div className="grid lg:grid-cols-2 gap-5">
        <Card>
          <div className="flex items-center justify-between"><SectionTitle>Threat categories</SectionTitle><DataBadge kind="live" /></div>
          <ResponsiveContainer width="100%" height={210}>
            <PieChart><Pie data={catData} dataKey="value" nameKey="name" innerRadius={50} outerRadius={80} paddingAngle={3} label={({ name, value }) => `${name} (${value})`} labelLine={false}>
              {catData.map((d) => <Cell key={d.name} fill={CAT_COLORS[d.name] || '#14b8b8'} />)}</Pie><Tooltip {...TIP} /></PieChart>
          </ResponsiveContainer>
        </Card>
        <Card>
          <div className="flex items-center justify-between"><SectionTitle>Risk / severity</SectionTitle><DataBadge kind="estimated" /></div>
          <ResponsiveContainer width="100%" height={210}>
            <BarChart data={sevData}><CartesianGrid stroke="#182338" strokeDasharray="3 3" /><XAxis dataKey="name" {...AXIS} /><YAxis {...AXIS} allowDecimals={false} /><Tooltip {...TIP} />
              <Bar dataKey="value" radius={[6, 6, 0, 0]}>{sevData.map((d) => <Cell key={d.name} fill={SEV_COLORS[d.name]} />)}</Bar></BarChart>
          </ResponsiveContainer>
          <p className="text-[11px] text-gray-500">Severity is a CyberShield rule: malware online = critical, phishing = high, offline malware = medium.</p>
        </Card>
        <RankCard icon={Wrench} title="Common attack techniques" badge="estimated" rows={techniques.map((t) => ({ name: t.name, count: t.count }))} note="Structural features found in the threat URLs by CyberShield's URL analysis." />
        <RankCard title="Malware families / tags" badge="live" rows={tags} note="Tags reported by URLhaus contributors." empty="No tags in this range (OpenPhish provides none)." />
        <RankCard title="Brands named in URLs" badge="estimated" rows={brands.map((b) => ({ name: b.brand, count: b.count }))} note="Best-effort keyword match; it does not prove the brand was the actual target." />
        <Card>
          <div className="flex items-center justify-between"><SectionTitle icon={Globe2}>Top hosting countries</SectionTitle><DataBadge kind="live" /></div>
          {countries.length ? countries.slice(0, 6).map((c) => <div key={c.country_code} className="flex justify-between text-sm py-0.5"><span className="text-gray-200">{c.country}</span><span className="text-gray-400">{c.count}</span></div>) : <p className="text-sm text-gray-500">No location data yet.</p>}
          <p className="text-[11px] text-gray-500 mt-2">{geo.located} of {geo.total} URLs located. <Link to="/features/heatmap" className="text-electric-400">Open the heatmap →</Link></p>
        </Card>
      </div>

      <Card className="!p-0 overflow-hidden">
        <div className="px-5 pt-4 flex items-center justify-between"><SectionTitle>Recently reported threats</SectionTitle><DataBadge kind="live" /></div>
        <p className="px-5 text-[11px] text-gray-500 -mt-1 mb-2">URLs are defanged (hxxp, [.]) — they are not clickable on purpose.</p>
        <div className="overflow-x-auto">
          <table className="w-full text-xs min-w-[720px]">
            <thead><tr className="text-left text-gray-500 uppercase tracking-wide border-y border-navy-700">
              <th className="px-5 py-2">First seen</th><th className="px-2">URL</th><th className="px-2">Category</th><th className="px-2">Severity <span className="normal-case text-amber-300/80">(est.)</span></th><th className="px-2">Country</th><th className="px-2">Source</th></tr></thead>
            <tbody>
              {recent.map((r, i) => (
                <tr key={i} className="border-b border-navy-700/50 hover:bg-navy-700/30">
                  <td className="px-5 py-2 text-gray-400 whitespace-nowrap" title={r.first_seen_basis === 'source_reported' ? 'Reported by the provider' : 'First seen by CyberShield (feed has no timestamps)'}>
                    {new Date(r.first_seen).toLocaleDateString()}{r.first_seen_basis !== 'source_reported' && <span className="text-gray-600"> *</span>}</td>
                  <td className="px-2 text-gray-200 break-all max-w-xs">{r.url_defanged.slice(0, 90)}</td>
                  <td className="px-2 text-gray-300">{r.category}</td>
                  <td className="px-2"><Badge tone={r.severity}>{r.severity}</Badge></td>
                  <td className="px-2 text-gray-400">{r.country || '—'}</td>
                  <td className="px-2 text-gray-500">{r.source}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {recent.length >= limit && limit < 100 && <button onClick={() => setLimit(limit + 25)} className="w-full py-3 text-xs text-electric-400 hover:bg-navy-700/40">Load more</button>}
        <p className="px-5 py-2 text-[11px] text-gray-600">* date = when CyberShield first saw the URL (OpenPhish provides no timestamps)</p>
      </Card>
    </div>
  )
}

function Kpi({ label, value, badge }) {
  return <div className="p-4 rounded-2xl bg-navy-800/80 border border-navy-600"><p className="text-2xl font-bold text-white">{value}</p><p className="text-xs text-gray-400 mt-0.5">{label}</p><div className="mt-1.5"><DataBadge kind={badge} /></div></div>
}

function RankCard({ icon: Icon, title, badge, rows, note, empty = 'Nothing to show for this range.' }) {
  const max = Math.max(1, ...rows.map((r) => r.count))
  return (
    <Card>
      <div className="flex items-center justify-between"><SectionTitle icon={Icon}>{title}</SectionTitle><DataBadge kind={badge} /></div>
      {rows.length ? rows.slice(0, 6).map((r) => (
        <div key={r.name} className="mb-1.5"><div className="flex justify-between text-xs"><span className="text-gray-200">{r.name}</span><span className="text-gray-400">{r.count}</span></div>
          <div className="h-1.5 rounded-full bg-navy-700"><div className="h-full rounded-full bg-electric-500" style={{ width: `${(r.count / max) * 100}%` }} /></div></div>
      )) : <p className="text-sm text-gray-500">{empty}</p>}
      <p className="text-[11px] text-gray-500 mt-2">{note}</p>
    </Card>
  )
}

function LocalActivity({ local }) {
  const types = Object.entries(local.by_input_type).map(([name, value]) => ({ name, value }))
  const levels = ['low', 'medium', 'high', 'critical'].map((l) => ({ name: l, value: local.by_risk_level[l] || 0 }))
  return (
    <Card className="mt-5">
      <div className="flex items-center justify-between"><SectionTitle>Your activity — last {local.days} days</SectionTitle><DataBadge kind="local" /></div>
      <p className="text-xs text-gray-500 mb-2">{local.label}. {local.total} analyses.</p>
      {local.total === 0 ? <p className="text-sm text-gray-500">You have not analysed anything in this period.</p> : (
        <div className="grid sm:grid-cols-2 gap-4">
          <ResponsiveContainer width="100%" height={170}><BarChart data={levels}><CartesianGrid stroke="#182338" strokeDasharray="3 3" /><XAxis dataKey="name" {...AXIS} /><YAxis {...AXIS} allowDecimals={false} /><Tooltip {...TIP} />
            <Bar dataKey="value" radius={[6, 6, 0, 0]}>{levels.map((d) => <Cell key={d.name} fill={SEV_COLORS[d.name]} />)}</Bar></BarChart></ResponsiveContainer>
          <ResponsiveContainer width="100%" height={170}><BarChart data={types}><CartesianGrid stroke="#182338" strokeDasharray="3 3" /><XAxis dataKey="name" {...AXIS} /><YAxis {...AXIS} allowDecimals={false} /><Tooltip {...TIP} /><Bar dataKey="value" fill="#14b8b8" radius={[6, 6, 0, 0]} /></BarChart></ResponsiveContainer>
        </div>
      )}
    </Card>
  )
}
