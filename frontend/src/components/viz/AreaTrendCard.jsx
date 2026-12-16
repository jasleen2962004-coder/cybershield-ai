import { useId } from 'react'
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import PanelCard from './PanelCard'
import EmptyState from './EmptyState'

export const AXIS = { stroke: '#64748b', fontSize: 11 }
export const TIP = { background: '#0b1120', border: '1px solid #233047', borderRadius: 8, fontSize: 12, color: '#e5e7eb' }

export default function AreaTrendCard({ title, subtitle, icon, accent = 'blue', data, xKey, series, yDomain, emptyHint, hasData }) {
  const uid = useId().replace(/:/g, '')
  const filled = hasData ?? (data || []).some((d) => series.some((s) => d[s.key] != null))
  return (
    <PanelCard title={title} subtitle={subtitle} icon={icon} accent={accent}>
      {!filled ? <EmptyState hint={emptyHint || 'No data yet - run an analysis.'} /> : (
        <div className="viz-chart" role="img" aria-label={`${title} chart`}>
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={data} margin={{ top: 6, right: 8, left: -18, bottom: 0 }}>
              <defs>{series.map((s) => (
                <linearGradient key={s.key} id={`${uid}-${s.key}`} x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor={s.color} stopOpacity={0.55} /><stop offset="100%" stopColor={s.color} stopOpacity={0.02} />
                </linearGradient>))}
              </defs>
              <CartesianGrid stroke="#1b2740" strokeDasharray="3 3" vertical={false} />
              <XAxis dataKey={xKey} {...AXIS} tickLine={false} />
              <YAxis {...AXIS} tickLine={false} axisLine={false} domain={yDomain} allowDecimals={false} />
              <Tooltip contentStyle={TIP} />
              {series.map((s) => <Area key={s.key} type="monotone" dataKey={s.key} name={s.label} stroke={s.color} strokeWidth={2} dot={{ r: 3, fill: s.color }} fill={`url(#${uid}-${s.key})`} connectNulls />)}
            </AreaChart>
          </ResponsiveContainer>
        </div>
      )}
    </PanelCard>
  )
}
