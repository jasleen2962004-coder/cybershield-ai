import { Pie, PieChart, ResponsiveContainer, Cell } from 'recharts'
import PanelCard from './PanelCard'
import EmptyState from './EmptyState'
import { SeverityChip } from './SeverityTable'

// Zones mirror services/scoring.py: 0-30 low, 31-60 medium, 61-85 high, 86-100 critical.
export const ZONES = [{ n: 30, c: '#22c55e', l: 'low' }, { n: 30, c: '#f59e0b', l: 'medium' }, { n: 25, c: '#f97316', l: 'high' }, { n: 15, c: '#ef4444', l: 'critical' }]
export const levelColor = (l) => ({ low: '#22c55e', medium: '#f59e0b', high: '#f97316', critical: '#ef4444' }[l] || '#3b82f6')
export const levelOf = (s) => (s <= 30 ? 'low' : s <= 60 ? 'medium' : s <= 85 ? 'high' : 'critical')

export default function GaugeCard({ title, value, label, sub, accent = 'blue', icon, note, expandable = false }) {
  const has = value != null && !Number.isNaN(Number(value))
  const v = has ? Math.max(0, Math.min(100, Number(value))) : 0
  const lvl = levelOf(v)
  return (
    <PanelCard title={title} icon={icon} accent={accent} critical={has && lvl === 'critical'} expandable={expandable}>
      {!has ? <EmptyState title="No data yet" hint={note || 'Run an analysis to see this gauge.'} /> : (
        <>
          <div className="viz-gauge" style={{ height: 150 }} role="img" aria-label={`${label || title}: ${Math.round(v)} out of 100, ${lvl} risk`}>
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie data={ZONES} dataKey="n" startAngle={180} endAngle={0} cx="50%" cy="85%" innerRadius="78%" outerRadius="92%" stroke="none" isAnimationActive={false}>
                  {ZONES.map((z) => <Cell key={z.l} fill={z.c} fillOpacity={0.3} />)}
                </Pie>
                <Pie data={[{ n: v }, { n: 100 - v }]} dataKey="n" startAngle={180} endAngle={0} cx="50%" cy="85%" innerRadius="58%" outerRadius="74%" stroke="none" cornerRadius={4}>
                  <Cell fill={levelColor(lvl)} /><Cell fill="#182338" />
                </Pie>
              </PieChart>
            </ResponsiveContainer>
            <div className="viz-gauge__center"><div className="viz-gauge__num">{Math.round(v)}</div><SeverityChip level={lvl} text={`${lvl} risk`} /></div>
          </div>
          {label && <p className="viz-note" style={{ textAlign: 'center', marginTop: 6 }}>{label}</p>}
          {sub && <p className="viz-note" style={{ textAlign: 'center' }}>{sub}</p>}
        </>
      )}
    </PanelCard>
  )
}
