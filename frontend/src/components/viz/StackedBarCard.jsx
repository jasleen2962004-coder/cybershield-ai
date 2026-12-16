import { useState } from 'react'
import { Bar, BarChart, CartesianGrid, Legend, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import PanelCard from './PanelCard'
import EmptyState from './EmptyState'
import { AXIS, TIP } from './AreaTrendCard'

export default function StackedBarCard({ title, subtitle, icon, accent = 'blue', data, xKey, series, emptyHint }) {
  const [mode, setMode] = useState('stacked')
  const filled = (data || []).some((d) => series.some((s) => d[s.key] > 0))
  const toggle = (
    <div className="viz-seg" role="group" aria-label="Chart style">
      {['stacked', 'line'].map((m) => <button type="button" key={m} aria-pressed={mode === m} onClick={() => setMode(m)}>{m === 'stacked' ? 'Stacked' : 'Line'}</button>)}
    </div>
  )
  const common = { data, margin: { top: 6, right: 8, left: -18, bottom: 0 } }
  return (
    <PanelCard title={title} subtitle={subtitle} icon={icon} accent={accent} actions={filled ? toggle : null}>
      {!filled ? <EmptyState hint={emptyHint || 'No data yet - run an analysis.'} /> : (
        <div className="viz-chart" role="img" aria-label={`${title} chart`}>
          <ResponsiveContainer width="100%" height="100%">
            {mode === 'stacked' ? (
              <BarChart {...common}>
                <CartesianGrid stroke="#1b2740" strokeDasharray="3 3" vertical={false} />
                <XAxis dataKey={xKey} {...AXIS} tickLine={false} /><YAxis {...AXIS} tickLine={false} axisLine={false} allowDecimals={false} />
                <Tooltip contentStyle={TIP} cursor={{ fill: 'rgba(59,130,246,0.08)' }} /><Legend wrapperStyle={{ fontSize: 11 }} />
                {series.map((s) => <Bar key={s.key} dataKey={s.key} name={s.label} stackId="a" fill={s.color} radius={[2, 2, 0, 0]} />)}
              </BarChart>
            ) : (
              <LineChart {...common}>
                <CartesianGrid stroke="#1b2740" strokeDasharray="3 3" vertical={false} />
                <XAxis dataKey={xKey} {...AXIS} tickLine={false} /><YAxis {...AXIS} tickLine={false} axisLine={false} allowDecimals={false} />
                <Tooltip contentStyle={TIP} /><Legend wrapperStyle={{ fontSize: 11 }} />
                {series.map((s) => <Line key={s.key} type="monotone" dataKey={s.key} name={s.label} stroke={s.color} strokeWidth={2} dot={{ r: 2 }} />)}
              </LineChart>
            )}
          </ResponsiveContainer>
        </div>
      )}
    </PanelCard>
  )
}
