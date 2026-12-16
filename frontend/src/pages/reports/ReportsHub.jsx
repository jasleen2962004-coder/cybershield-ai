import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { FileDown, FileText, AlertOctagon, CheckCircle2, LifeBuoy } from 'lucide-react'
import { moduleApi } from '../../services/moduleApi'
import { ErrorBanner } from '../../components/Bits'
import { KpiTile, PanelCard, SeverityTable, SeverityChip, fmt } from '../../components/viz'

const COPY = {
  security: { title: 'Automated Security Reports', blurb: 'Every analysis you run gets a PDF report. This is a read-only list that links to the existing PDF download.' },
  investigations: { title: 'Investigation Reports', blurb: 'Multi-evidence investigations you have run. Open the PDF, or find the full result in Analysis History.' },
  incidents: { title: 'Incident Reports', blurb: 'Incidents from the Incident Assistant with their recovery progress. Reopen one to continue or read its summary.' },
}

export default function ReportsHub({ kind }) {
  const [data, setData] = useState(null)
  const [error, setError] = useState(null)
  useEffect(() => { setData(null); setError(null); moduleApi.reportsHub(kind).then(setData).catch(setError) }, [kind])
  const c = COPY[kind]
  const k = data?.kpis
  const isInc = kind === 'incidents'
  const columns = isInc ? [
    { key: 'id', label: 'ID', render: (r) => `#${r.id}` }, { key: 'type_label', label: 'Incident' }, { key: 'created_at', label: 'Reported', render: (r) => fmt(r.created_at) },
    { key: 'status', label: 'Status' }, { key: 'progress', label: 'Steps done', render: (r) => `${r.progress.done}/${r.progress.total} (${r.progress.pct}%)` },
    { key: 'risk_level', label: 'Risk', render: (r) => <SeverityChip level={r.risk_level} text={`${r.risk_level} · ${Math.round(r.risk_score)}`} /> },
    { key: 'open', label: '', render: () => <Link className="viz-btn" to="/modules/incident-response">Open assistant</Link> },
  ] : [
    { key: 'id', label: 'ID', render: (r) => `#${r.id}` }, { key: 'input_type', label: 'Type' }, { key: 'created_at', label: 'Created', render: (r) => fmt(r.created_at) },
    { key: 'scam_type', label: 'Result' }, { key: 'risk_level', label: 'Risk', render: (r) => <SeverityChip level={r.risk_level} text={`${r.risk_level} · ${Math.round(r.risk_score)}`} /> },
    { key: 'pdf', label: 'Report', render: (r) => <a className="viz-btn" href={r.pdf_url} target="_blank" rel="noreferrer"><FileDown size={13} aria-hidden="true" />PDF</a> },
    { key: 'view', label: '', render: () => <Link className="viz-btn" to="/history">Open in History</Link> },
  ]
  return (
    <div className="viz-page">
      <h1 style={{ fontSize: '1.4rem', fontWeight: 800 }}>{c.title}</h1>
      <p className="viz-note" style={{ marginBottom: 14 }}>{c.blurb}</p>
      <ErrorBanner error={error} />
      {k && (
        <div className="viz-kpis" style={{ marginBottom: 16 }}>
          <KpiTile label={isInc ? 'Incidents' : 'Reports available'} value={k.total} icon={FileText} accent="blue" />
          {isInc ? <>
            <KpiTile label="Open" value={k.open} icon={LifeBuoy} accent="purple" />
            <KpiTile label="Closed" value={k.closed} icon={CheckCircle2} accent="green" />
          </> : <KpiTile label="PDFs generated" value={k.pdfs_generated} sub="Among the latest 100" icon={FileDown} accent="teal" />}
          <KpiTile label="High / critical" value={k.high_or_critical} sub={isInc ? undefined : 'Among the latest 100'} icon={AlertOctagon} accent="red" />
        </div>
      )}
      <PanelCard title={c.title} icon={FileText} expandable>
        {!data ? <p className="viz-note">Loading…</p> : <SeverityTable columns={columns} rows={data.items} caption={c.title}
          empty={isInc ? 'No data yet - start an incident in the Incident Assistant.' : 'No data yet - run an analysis first.'} />}
      </PanelCard>
    </div>
  )
}
