import { useEffect, useState } from 'react'
import { Activity, AlertOctagon, BarChart3, LifeBuoy, Radar, ShieldAlert, Rss } from 'lucide-react'
import { moduleApi } from '../services/moduleApi'
import { ErrorBanner } from '../components/Bits'
import { KpiTile, GaugeCard, AreaTrendCard, StackedBarCard } from '../components/viz'

const LEVEL_SERIES = [{ key: 'low', label: 'Low', color: '#22c55e' }, { key: 'medium', label: 'Medium', color: '#f59e0b' }, { key: 'high', label: 'High', color: '#f97316' }, { key: 'critical', label: 'Critical', color: '#ef4444' }]

export default function Overview() {
  const [data, setData] = useState(null)
  const [error, setError] = useState(null)

  useEffect(() => {
    let alive = true
    moduleApi.overview().then((d) => alive && setData(d)).catch((e) => alive && setError(e))
    return () => { alive = false }
  }, [])

  if (error && !data) return <div className="viz-page"><ErrorBanner error={error} /></div>
  if (!data) return <div className="viz-page"><p className="viz-note" role="status">Loading overview…</p></div>
  const k = data.kpis
  const spark = data.risk_over_time.map((d) => d.risk)

  return (
    <div className="viz-page">
      <div style={{ marginBottom: 14 }}>
        <h1 style={{ fontSize: '1.4rem', fontWeight: 800 }}>Security Overview</h1>
        <p className="viz-note">Everything here is read from this installation’s own analyses, audits, incidents and the live threat feed. CyberShield does not capture network traffic, so there are no bandwidth or traffic-map panels.</p>
      </div>
      <ErrorBanner error={error} onClose={() => setError(null)} />

      <div className="viz-kpis" style={{ marginBottom: 16 }}>
        <KpiTile label="Analyses run" value={k.analyses_total} sub="All inputs, all time" icon={Activity} accent="blue" spark={spark} />
        <KpiTile label="High / critical" value={k.high_or_critical} sub="Analyses scored 61+" icon={AlertOctagon} accent="red" />
        <KpiTile label="Scams found" value={k.scams_found} sub="Analyses flagged as scam" icon={ShieldAlert} accent="amber" />
        <KpiTile label="Feed items, 7 days" value={k.feed_items_7d} sub="Threat-intel listings first seen" icon={Rss} accent="teal" />
        <KpiTile label="Open incidents" value={k.open_incidents} sub="Not yet closed" icon={LifeBuoy} accent="purple" />
      </div>

      <div className="viz-grid">
        <div className="viz-span-3"><GaugeCard title="Threat posture" icon={Radar} value={data.posture.average_risk_7d} label={data.posture.label} sub={data.posture.average_risk_7d != null ? `${data.posture.analyses_7d} analysis(es)` : null} note="No analyses in the last 7 days." /></div>
        <div className="viz-span-5"><AreaTrendCard title="Risk over time" subtitle="Average risk of your analyses per day, last 7 days" icon={Activity} data={data.risk_over_time} xKey="label" yDomain={[0, 100]} series={[{ key: 'risk', label: 'Avg risk', color: '#3b82f6' }]} /></div>
        <div className="viz-span-4"><StackedBarCard title="Analyses per week" subtitle="By risk level, last 8 weeks" icon={BarChart3} data={data.weekly} xKey="week" series={LEVEL_SERIES} /></div>
      </div>
    </div>
  )
}