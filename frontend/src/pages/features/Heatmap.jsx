import { useState } from 'react'
import { MapPinned, Info } from 'lucide-react'
import { BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, Cell } from 'recharts'
import { Card, SectionTitle, DataBadge, ErrorBanner, Spinner } from '../../components/Bits'
import IntelFilters, { DEFAULT_FILTERS } from '../../components/IntelFilters'
import useIntel from '../../hooks/useIntel'
import { fmt } from '../ThreatTrends'

const flag = (cc) => (cc && cc.length === 2 ? String.fromCodePoint(...[...cc.toUpperCase()].map((c) => 127397 + c.charCodeAt(0))) : '')

export default function Heatmap() {
  const [filters, setFilters] = useState(DEFAULT_FILTERS)
  const { data, loading, error } = useIntel({ ...filters, limit: 1 })
  const rows = data?.countries || []
  const max = Math.max(1, ...rows.map((r) => r.count))

  return (
    <div className="max-w-4xl mx-auto px-4 sm:px-6 py-10">
      <h1 className="text-2xl font-bold text-white mb-1 flex items-center gap-2"><MapPinned className="text-electric-400" /> Threat Location Heatmap</h1>
      <p className="text-sm text-gray-400 mb-4">Where the servers hosting currently-reported phishing and malware URLs are located. <DataBadge kind="live" /></p>
      <p className="text-xs text-amber-100/90 bg-amber-500/10 border border-amber-500/30 rounded-lg px-3 py-2 mb-5 flex gap-2">
        <Info size={14} className="shrink-0 mt-0.5" />
        This is the hosting country of each malicious host (DNS + IP geolocation) — not where attackers or victims are. India-state scam statistics are not shown because no live public source provides them; the previous state-level chart was demo data and has been removed.
      </p>

      <Card className="mb-5"><IntelFilters filters={filters} onChange={setFilters} categories={data?.categories} /></Card>
      <ErrorBanner error={error} />
      {loading && !data && <Spinner label="Loading..." />}

      {data && (
        <Card>
          <SectionTitle>Hosting country of reported threat URLs</SectionTitle>
          {rows.length === 0 ? (
            <p className="text-sm text-gray-400">No located threats for these filters. {data.geo_coverage.total > 0 ? 'Hosts could not be resolved to a location yet (geolocation may be disabled or rate limited).' : 'No threat data has been downloaded yet — see the Threat Trends page for source status.'}</p>
          ) : (
            <>
              <ResponsiveContainer width="100%" height={Math.max(180, rows.length * 32)}>
                <BarChart data={rows} layout="vertical" margin={{ left: 20 }}>
                  <CartesianGrid stroke="#182338" strokeDasharray="3 3" horizontal={false} />
                  <XAxis type="number" tick={{ fontSize: 11, fill: '#9ca3af' }} allowDecimals={false} axisLine={false} tickLine={false} />
                  <YAxis type="category" dataKey="country" width={120} tick={{ fontSize: 11, fill: '#d1d5db' }} axisLine={false} tickLine={false} />
                  <Tooltip contentStyle={{ background: '#111a2e', border: '1px solid #233047', borderRadius: 8, fontSize: 12 }} />
                  <Bar dataKey="count" radius={[0, 6, 6, 0]}>{rows.map((r) => <Cell key={r.country_code} fill={`rgba(239,68,68,${0.35 + 0.65 * (r.count / max)})`} />)}</Bar>
                </BarChart>
              </ResponsiveContainer>
              <div className="mt-3 grid sm:grid-cols-2 gap-x-8">
                {rows.map((r) => <div key={r.country_code} className="flex justify-between text-sm py-1 border-b border-navy-700/50"><span className="text-gray-200">{flag(r.country_code)} {r.country}</span><span className="text-gray-400">{r.count}</span></div>)}
              </div>
            </>
          )}
          <p className="text-[11px] text-gray-500 mt-3">{data.geo_coverage.located} of {data.geo_coverage.total} URLs in range have a resolved location · last successful feed update {fmt(data.last_successful_update)}</p>
        </Card>
      )}
    </div>
  )
}
