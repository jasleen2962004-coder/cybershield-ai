import { Inbox } from 'lucide-react'

export default function EmptyState({ title = 'No data yet', hint = 'Run an analysis to see results here.', children }) {
  return (
    <div className="viz-empty" role="status">
      <Inbox size={20} aria-hidden="true" />
      <strong>{title}</strong>
      <span>{hint}</span>
      {children}
    </div>
  )
}
