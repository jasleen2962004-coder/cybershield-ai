const sel = 'rounded-lg bg-navy-900 border border-navy-600 px-2.5 py-1.5 text-xs text-gray-200 focus:border-electric-500 outline-none'

export const DEFAULT_FILTERS = { days: 7, category: 'all', severity: 'all', source: 'all' }

export default function IntelFilters({ filters, onChange, categories = [] }) {
  const set = (k, v) => onChange({ ...filters, [k]: k === 'days' ? Number(v) : v })
  const cats = Array.from(new Set(['Phishing', 'Malware distribution', ...categories]))
  return (
    <div className="flex flex-wrap gap-3 items-center" role="group" aria-label="Threat filters">
      <label className="text-xs text-gray-400 flex items-center gap-1.5">Date
        <select className={sel} value={filters.days} onChange={(e) => set('days', e.target.value)}>
          <option value={1}>Last 24 hours</option><option value={7}>Last 7 days</option><option value={30}>Last 30 days</option><option value={90}>Last 90 days</option>
        </select>
      </label>
      <label className="text-xs text-gray-400 flex items-center gap-1.5">Category
        <select className={sel} value={filters.category} onChange={(e) => set('category', e.target.value)}>
          <option value="all">All</option>{cats.map((c) => <option key={c}>{c}</option>)}
        </select>
      </label>
      <label className="text-xs text-gray-400 flex items-center gap-1.5">Severity <span className="text-amber-300/80">(est.)</span>
        <select className={sel} value={filters.severity} onChange={(e) => set('severity', e.target.value)}>
          <option value="all">All</option><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option>
        </select>
      </label>
      <label className="text-xs text-gray-400 flex items-center gap-1.5">Source
        <select className={sel} value={filters.source} onChange={(e) => set('source', e.target.value)}>
          <option value="all">All</option><option value="openphish">OpenPhish</option><option value="urlhaus">URLhaus</option>
        </select>
      </label>
    </div>
  )
}
