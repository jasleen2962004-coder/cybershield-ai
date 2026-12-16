import { useMemo } from 'react'
import { ReactFlow, Background, Controls, Handle, Position, MarkerType } from '@xyflow/react'
import '@xyflow/react/dist/style.css'
import { MessageSquare, Link2, Phone, Mail, Wallet, ImageIcon, Globe, Landmark, User } from 'lucide-react'

const LEVEL_BORDER = { low: '#22c55e', medium: '#f59e0b', high: '#ef4444', critical: '#b91c1c' }
const ICON = { message: MessageSquare, screenshot: ImageIcon, url: Link2, phone: Phone, email: Mail, upi: Wallet, domain: Globe, bank_account: Landmark, social: User }

function EvidenceNode({ data }) {
  const Icon = ICON[data.type] || MessageSquare
  return (
    <div className="rounded-xl bg-navy-800 px-3 py-2 w-52 shadow-glow" style={{ border: `2px solid ${LEVEL_BORDER[data.risk_level] || '#233047'}`, outline: data.selected ? '2px solid #5b9dff' : 'none' }}>
      <Handle type="target" position={Position.Left} style={{ background: '#f59e0b' }} />
      <Handle type="source" position={Position.Right} style={{ background: '#5b9dff' }} />
      <div className="flex items-center gap-2 text-xs text-white font-semibold"><Icon size={13} className="text-teal-400" />{data.label}</div>
      <p className="text-[11px] text-gray-400 truncate mt-0.5">{data.preview}</p>
      <p className="text-[11px] mt-0.5" style={{ color: LEVEL_BORDER[data.risk_level] }}>{data.risk_score}% · {data.risk_level}</p>
    </div>
  )
}

function EntityNode({ data }) {
  const Icon = ICON[data.type] || Link2
  return (
    <div className={`rounded-lg px-2.5 py-1.5 w-48 ${data.shared ? 'bg-red-900/30 border-2 border-red-400' : 'bg-navy-900 border border-navy-600'}`}>
      <Handle type="target" position={Position.Left} style={{ background: '#2dd4d4' }} />
      <Handle type="source" position={Position.Right} style={{ background: '#2dd4d4' }} />
      <div className="flex items-center gap-1.5 text-[11px] text-gray-200"><Icon size={12} className="text-teal-400 shrink-0" /><span className="truncate" title={data.value}>{data.label}</span></div>
      <p className="text-[10px] text-gray-500 mt-0.5">{data.type.replace('_', ' ')}{data.shared && <span className="text-red-300 font-semibold"> · shared by {data.count} items</span>}</p>
    </div>
  )
}

const nodeTypes = { evidence: EvidenceNode, entity: EntityNode }

export function layout(graph, selectedId) {
  const ev = graph.nodes.filter((n) => n.kind === 'evidence')
  const evIndex = Object.fromEntries(ev.map((n, i) => [n.id, i]))
  const ents = graph.nodes.filter((n) => n.kind === 'entity')
  const avg = (n) => (n.evidence_ids.length ? n.evidence_ids.reduce((s, id) => s + (evIndex[id] ?? 0), 0) / n.evidence_ids.length : 0)
  const col = (n) => (n.type === 'domain' ? 2 : 1)
  const nodes = []
  ev.forEach((n, i) => nodes.push({ id: n.id, type: 'evidence', position: { x: 0, y: i * 110 }, data: { ...n, selected: n.id === selectedId } }))
  ;[1, 2].forEach((c) => {
    ents.filter((n) => col(n) === c).sort((a, b) => avg(a) - avg(b)).forEach((n, i) =>
      nodes.push({ id: n.id, type: 'entity', position: { x: c * 300, y: i * 70 }, data: { ...n, count: n.evidence_ids.length } }))
  })
  const edges = graph.edges.map((e) => {
    const base = { id: e.id, source: e.source, target: e.target, label: e.type === 'contains' ? undefined : e.label }
    if (e.type === 'similar_wording') return { ...base, animated: true, style: { stroke: '#f59e0b', strokeDasharray: '5 4' }, labelStyle: { fill: '#fbbf24', fontSize: 10 }, labelBgStyle: { fill: '#111a2e' } }
    if (e.type === 'belongs_to') return { ...base, style: { stroke: '#2dd4d4', strokeDasharray: '2 3' }, labelStyle: { fill: '#9ca3af', fontSize: 10 }, labelBgStyle: { fill: '#111a2e' } }
    return { ...base, style: { stroke: '#5b9dff' }, markerEnd: { type: MarkerType.ArrowClosed, color: '#5b9dff' } }
  })
  return { nodes, edges }
}

export default function InvestigationGraph({ graph, selectedId, onSelectEvidence, onSelectEntity }) {
  const { nodes, edges } = useMemo(() => layout(graph, selectedId), [graph, selectedId])
  const height = Math.min(620, Math.max(340, Math.max(...nodes.map((n) => n.position.y)) + 160))
  return (
    <div style={{ height }} className="rounded-xl border border-navy-600 bg-navy-950 overflow-hidden">
      <ReactFlow
        nodes={nodes} edges={edges} nodeTypes={nodeTypes} colorMode="dark" fitView fitViewOptions={{ padding: 0.15 }}
        nodesConnectable={false} proOptions={{ hideAttribution: true }} minZoom={0.3}
        onNodeClick={(_, n) => (n.type === 'evidence' ? onSelectEvidence?.(n.id) : onSelectEntity?.(n.id))}
      >
        <Background color="#182338" gap={18} />
        <Controls showInteractive={false} />
      </ReactFlow>
    </div>
  )
}
