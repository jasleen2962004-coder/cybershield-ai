import { Line, LineChart, ResponsiveContainer } from 'recharts'
import { accentColor } from './PanelCard'

export default function KpiTile({ label, value, sub, accent = 'blue', icon: Icon, spark, hint }) {
  const color = accentColor(accent)
  const points = Array.isArray(spark) && spark.filter((v) => v != null).length > 1 ? spark.map((v, i) => ({ i, v })) : null
  return (
    <div className="viz-kpi" style={{ '--accent': color }} title={hint}>
      <div className="viz-kpi__label">{Icon && <Icon size={13} aria-hidden="true" />}{label}</div>
      <div className="viz-kpi__value">{value ?? '—'}</div>
      {sub && <div className="viz-kpi__sub">{sub}</div>}
      {points && (
        <div style={{ height: 28, marginTop: 4 }} aria-hidden="true">
          <ResponsiveContainer width="100%" height="100%"><LineChart data={points}><Line type="monotone" dataKey="v" stroke={color} strokeWidth={2} dot={false} connectNulls /></LineChart></ResponsiveContainer>
        </div>
      )}
    </div>
  )
}
