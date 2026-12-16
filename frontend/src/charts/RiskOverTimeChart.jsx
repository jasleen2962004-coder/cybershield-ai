import { useEffect, useState } from 'react'
import { ComposedChart, Area, Line, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid } from 'recharts'
import { api } from '../services/api'

const PERIODS = ['7D', '30D', '3M']

export default function RiskOverTimeChart() {
  const [period, setPeriod] = useState('7D')
  const [data, setData] = useState([])

  useEffect(() => {
    let active = true
    api.getRiskOverTime(period).then((res) => {
      if (active) setData(res?.data || [])
    })
    return () => {
      active = false
    }
  }, [period])

  // no real analyses in this period (or the history could not be loaded)
  const empty = data.length === 0 || data.every((d) => d.risk == null)

  return (
    <div>
      <div className="flex items-center justify-between mb-3">
        <p className="text-xs text-gray-400">Average risk of <b className="text-gray-300">your own</b> analyses <span className="ml-1 px-1.5 py-0.5 rounded bg-electric-500/10 border border-electric-500/40 text-electric-400 text-[10px] font-semibold">LOCAL</span></p>
        <div className="cs-chart-seg">
          {PERIODS.map((p) => (
            <button
              key={p}
              onClick={() => setPeriod(p)}
              className={`px-2.5 py-1 text-xs rounded-md font-medium transition-colors ${
                period === p ? 'bg-electric-500 text-white' : 'text-gray-400 hover:text-white'
              }`}
            >
              {p}
            </button>
          ))}
        </div>
      </div>
      {empty ? (
        <p className="text-xs text-gray-500 text-center py-10">No analyses in this period yet.</p>
      ) : (
        <ResponsiveContainer width="100%" height={180}>
          <ComposedChart data={data} margin={{ top: 5, right: 8, left: -20, bottom: 0 }}>
            <defs>
              <linearGradient id="riskFill" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#3b82f6" stopOpacity={0.4} />
                <stop offset="100%" stopColor="#3b82f6" stopOpacity={0.02} />
              </linearGradient>
            </defs>
            <CartesianGrid stroke="#182338" strokeDasharray="3 3" />
            <XAxis dataKey="label" tick={{ fontSize: 10, fill: '#9ca3af' }} axisLine={{ stroke: '#233047' }} tickLine={false} interval="preserveStartEnd" minTickGap={16} />
            <YAxis tick={{ fontSize: 10, fill: '#9ca3af' }} axisLine={false} tickLine={false} domain={[0, 100]} ticks={[0, 25, 50, 75, 100]} tickFormatter={(v) => `${v}%`} />
            <Tooltip
              contentStyle={{ background: '#111a2e', border: '1px solid #233047', borderRadius: 8, fontSize: 12 }}
              labelStyle={{ color: '#e5e7eb' }}
              formatter={(v) => [`${v}%`, 'Average risk']}
            />
            <Area type="monotone" connectNulls dataKey="risk" stroke="none" fill="url(#riskFill)" isAnimationActive={false} activeDot={false} legendType="none" tooltipType="none" />
            <Line className="cs-chart-line" type="monotone" connectNulls dataKey="risk" stroke="#4f9bff" strokeWidth={2.5} dot={{ r: 2.5, fill: '#4f9bff' }} activeDot={{ r: 5 }} />
          </ComposedChart>
        </ResponsiveContainer>
      )}
    </div>
  )
}