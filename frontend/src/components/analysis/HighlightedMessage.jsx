import { Card, SectionTitle, DataBadge } from '../Bits'
import { Highlighter } from 'lucide-react'

// Renders the ORIGINAL text with suspicious sentences marked. Highlight ranges
// come from the backend (rule hits + AI sentences verified to exist in the text).
export default function HighlightedMessage({ text, highlights = [] }) {
  if (!text || highlights.length === 0) return null
  const parts = []
  let cursor = 0
  const sorted = [...highlights].sort((a, b) => a.start - b.start)
  sorted.forEach((h, i) => {
    if (h.start < cursor) return // overlapping range: skip
    if (h.start > cursor) parts.push(<span key={`t${i}`}>{text.slice(cursor, h.start)}</span>)
    const aiOnly = h.sources.length === 1 && h.sources[0] === 'ai'
    parts.push(
      <mark
        key={`h${i}`}
        title={h.reasons.map((r) => r.text).join(' • ')}
        className={`rounded px-0.5 text-gray-100 ${aiOnly ? 'bg-amber-500/25 border-b border-dashed border-amber-400' : 'bg-danger/25 border-b border-red-400'}`}
      >
        {text.slice(h.start, h.end)}
      </mark>,
    )
    cursor = h.end
  })
  if (cursor < text.length) parts.push(<span key="tail">{text.slice(cursor)}</span>)

  return (
    <div className="mt-5">
      <SectionTitle icon={Highlighter}>Suspicious sentences</SectionTitle>
      <div className="p-3 rounded-xl bg-navy-900 border border-navy-600 text-sm text-gray-300 leading-relaxed whitespace-pre-wrap break-words">{parts}</div>
      <p className="text-[11px] text-gray-500 mt-1.5">
        <span className="inline-block w-2.5 h-2.5 rounded-sm bg-danger/40 mr-1 align-middle" />rule-based match &nbsp;
        <span className="inline-block w-2.5 h-2.5 rounded-sm bg-amber-500/40 mr-1 align-middle" />AI observation (unverified)
      </p>
      <div className="mt-3 space-y-2">
        {sorted.map((h, i) => (
          <div key={i} className="p-2.5 rounded-lg bg-navy-900/70 border border-navy-700">
            <p className="text-xs text-gray-200 italic break-words">“{h.text}”</p>
            <ul className="mt-1 space-y-0.5">
              {h.reasons.map((r, j) => (
                <li key={j} className="text-xs text-gray-400 flex gap-1.5 items-start">
                  {r.source === 'ai' ? <DataBadge kind="ai" /> : <span className="text-red-300 font-semibold shrink-0">{r.tactic}:</span>}
                  <span>{r.text}</span>
                </li>
              ))}
            </ul>
          </div>
        ))}
      </div>
    </div>
  )
}
