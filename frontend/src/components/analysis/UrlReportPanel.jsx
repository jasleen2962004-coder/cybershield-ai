import { ShieldAlert, Globe2, Route, Lock, ListChecks, Database, EyeOff, CheckCircle2, XCircle, AlertTriangle, MinusCircle } from 'lucide-react'
import { SectionTitle, Badge, DataBadge } from '../Bits'

const VERDICT = {
  malicious: { tone: 'high', text: 'Listed as malicious' },
  suspicious: { tone: 'medium', text: 'Suspicious' },
  clean: { tone: 'low', text: 'No detections' },
  not_listed: { tone: 'neutral', text: 'Not listed (not proof of safety)' },
}
const STATUS_TEXT = { not_configured: 'Not configured', rate_limited: 'Rate limited', error: 'Check failed', skipped: 'Skipped' }
const CHECK_ICON = { pass: CheckCircle2, fail: XCircle, warn: AlertTriangle, unknown: MinusCircle, skipped: EyeOff }
const CHECK_COLOR = { pass: 'text-green-400', fail: 'text-red-400', warn: 'text-amber-400', unknown: 'text-gray-500', skipped: 'text-gray-500' }

export default function UrlReportPanel({ report }) {
  if (!report) return null
  const { domain_info: d, reputation = [], redirects: rd, ssl, checks = [], score_reasons: reasons = [], coverage, threats = [], target } = report
  const reg = d?.registration

  return (
    <div className="mt-5 space-y-5">
      {threats.length > 0 && (
        <div className="p-3 rounded-xl bg-red-900/30 border border-red-500/60">
          <p className="text-sm font-semibold text-red-200 flex items-center gap-2"><ShieldAlert size={16} /> Confirmed by threat intelligence <DataBadge kind="confirmed" /></p>
          <ul className="mt-1 text-xs text-red-100 space-y-0.5">{threats.map((t, i) => <li key={i}><b>{t.source}:</b> {t.detail}</li>)}</ul>
        </div>
      )}

      <section>
        <SectionTitle icon={Globe2}>Domain information</SectionTitle>
        <dl className="grid sm:grid-cols-2 gap-x-6 gap-y-1.5 text-sm">
          <Row k="Domain" v={d.registered_domain} />
          <Row k="Host" v={d.host} />
          <Row k="Resolves to" v={d.dns_resolves ? d.resolved_ips.slice(0, 3).join(', ') : 'Does not resolve (DNS)'} />
          <Row k="Registered" v={reg?.created ? `${new Date(reg.created).toLocaleDateString()} (${reg.age_label})` : (reg?.detail || (d.is_ip ? 'Not applicable (IP address)' : 'Unavailable'))} />
          <Row k="Registrar" v={reg?.registrar || 'Unknown'} />
          <Row k="Shortener" v={target?.is_shortener ? 'Yes' : 'No'} />
        </dl>
      </section>

      <section>
        <SectionTitle icon={Database}>Reputation &amp; threat detection</SectionTitle>
        <div className="space-y-2">
          {reputation.map((r, i) => {
            const v = r.status === 'ok' ? VERDICT[r.verdict] : null
            return (
              <div key={i} className="p-2.5 rounded-lg bg-navy-900 border border-navy-700">
                <div className="flex items-center justify-between gap-2 flex-wrap">
                  <span className="text-sm text-gray-200 font-medium">{r.name}{r.target === 'final_destination' && <span className="text-xs text-gray-500"> · final destination</span>}</span>
                  {v ? <Badge tone={v.tone}>{v.text}</Badge> : <Badge tone="neutral">{STATUS_TEXT[r.status] || r.status}</Badge>}
                </div>
                <p className="text-xs text-gray-400 mt-1">{r.detail}</p>
                {r.link && <p className="text-[11px] text-gray-500 mt-0.5 break-all">Details: {r.link}</p>}
              </div>
            )
          })}
        </div>
      </section>

      <section>
        <SectionTitle icon={Route}>Redirects</SectionTitle>
        {rd?.performed ? (
          <>
            <ol className="space-y-1">
              {rd.chain.map((h, i) => (
                <li key={i} className="text-xs text-gray-300 flex gap-2 break-all"><span className="text-electric-400 font-semibold">{i + 1}.</span>{h.url.replace(/^http/, 'hxxp')} <span className="text-gray-500">({h.status ?? h.note})</span></li>
              ))}
            </ol>
            {rd.detail && <p className="text-xs text-amber-300 mt-1">{rd.detail}</p>}
            <p className="text-[11px] text-gray-500 mt-1">Only response headers were read; page content was never downloaded or opened. Links are shown defanged.</p>
          </>
        ) : <p className="text-xs text-gray-400">{rd?.detail || 'Not followed.'}</p>}
      </section>

      <section>
        <SectionTitle icon={Lock}>Security checks</SectionTitle>
        <div className="space-y-1.5">
          {checks.map((c) => {
            const Icon = CHECK_ICON[c.status] || MinusCircle
            return (
              <div key={c.key} className="flex gap-2 items-start">
                <Icon size={15} className={`mt-0.5 shrink-0 ${CHECK_COLOR[c.status]}`} />
                <div><p className="text-sm text-gray-200">{c.label} <span className="text-[11px] uppercase text-gray-500">{c.status}</span></p><p className="text-xs text-gray-400">{c.detail}</p></div>
              </div>
            )
          })}
        </div>
        {ssl?.valid && <p className="text-xs text-gray-500 mt-2">Certificate: {ssl.subject} · issuer {ssl.issuer} · {ssl.protocol} · expires {new Date(ssl.not_after).toLocaleDateString()}</p>}
      </section>

      {reasons.length > 0 && (
        <section>
          <SectionTitle icon={ListChecks}>Why this risk score</SectionTitle>
          <div className="space-y-1">
            {reasons.map((r, i) => (
              <div key={i} className="flex justify-between gap-3 text-xs border-b border-navy-700/60 py-1">
                <span className="text-gray-300">{r.label} <span className="text-gray-500">· {r.source}</span></span>
                <span className="text-red-300 font-semibold shrink-0">+{r.points}</span>
              </div>
            ))}
          </div>
        </section>
      )}

      {coverage?.not_checked?.length > 0 && (
        <section className="p-3 rounded-xl bg-amber-500/10 border border-amber-500/30">
          <p className="text-xs font-semibold text-amber-300 mb-1">Checks not performed (so the result is less certain)</p>
          <ul className="text-xs text-amber-100/80 space-y-0.5">{coverage.not_checked.map((n, i) => <li key={i}><b>{n.name}:</b> {n.reason}</li>)}</ul>
        </section>
      )}
    </div>
  )
}

function Row({ k, v }) {
  return <div className="flex gap-2"><dt className="text-gray-500 w-24 shrink-0">{k}</dt><dd className="text-gray-200 break-all">{v}</dd></div>
}
