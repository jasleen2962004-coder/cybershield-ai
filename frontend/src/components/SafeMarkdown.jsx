// Tiny markdown renderer that builds React elements only (no dangerouslySetInnerHTML, no HTML pass-through).
// Supports headings, bold, italic, inline code, code fences, bullet/numbered lists and paragraphs.
// Links are deliberately NOT turned into anchors: model-written URLs are never made clickable.
function inline(text, keyBase) {
  const out = []
  const re = /(\*\*[^*]+\*\*|`[^`]+`|\*[^*\s][^*]*\*|\[[^\]]+\]\([^)]+\))/g
  let last = 0
  let m
  let i = 0
  while ((m = re.exec(text))) {
    if (m.index > last) out.push(text.slice(last, m.index))
    const t = m[0]
    const k = `${keyBase}-${i++}`
    if (t.startsWith('**')) out.push(<strong key={k}>{t.slice(2, -2)}</strong>)
    else if (t.startsWith('`')) out.push(<code key={k} className="viz-code" style={{ padding: '0 4px', display: 'inline' }}>{t.slice(1, -1)}</code>)
    else if (t.startsWith('[')) { const mm = /\[([^\]]+)\]\(([^)]+)\)/.exec(t); out.push(<span key={k}>{mm[1]} <span className="viz-note">({mm[2]})</span></span>) }
    else out.push(<em key={k}>{t.slice(1, -1)}</em>)
    last = m.index + t.length
  }
  if (last < text.length) out.push(text.slice(last))
  return out
}

export default function SafeMarkdown({ text }) {
  const lines = String(text || '').replace(/\r/g, '').split('\n')
  const blocks = []
  let i = 0
  while (i < lines.length) {
    const line = lines[i]
    if (line.trim().startsWith('```')) {
      const buf = []
      i++
      while (i < lines.length && !lines[i].trim().startsWith('```')) buf.push(lines[i++])
      i++
      blocks.push(<pre key={blocks.length} className="viz-code" style={{ margin: '6px 0' }}>{buf.join('\n')}</pre>)
    } else if (/^#{1,4}\s/.test(line)) {
      const level = line.match(/^#+/)[0].length
      blocks.push(<div key={blocks.length} role="heading" aria-level={Math.min(level + 2, 6)} style={{ fontWeight: 700, fontSize: level <= 2 ? '1rem' : '0.9rem', margin: '10px 0 4px', color: '#fff' }}>{inline(line.replace(/^#+\s/, ''), `h${blocks.length}`)}</div>)
      i++
    } else if (/^\s*([-*•]|\d+[.)])\s+/.test(line)) {
      const ordered = /^\s*\d+[.)]/.test(line)
      const items = []
      while (i < lines.length && /^\s*([-*•]|\d+[.)])\s+/.test(lines[i])) items.push(lines[i++].replace(/^\s*([-*•]|\d+[.)])\s+/, ''))
      const Tag = ordered ? 'ol' : 'ul'
      blocks.push(<Tag key={blocks.length} style={{ paddingLeft: '1.2rem', margin: '4px 0', listStyle: ordered ? 'decimal' : 'disc' }}>{items.map((t, j) => <li key={j}>{inline(t, `l${blocks.length}-${j}`)}</li>)}</Tag>)
    } else if (!line.trim()) {
      i++
    } else {
      const buf = []
      while (i < lines.length && lines[i].trim() && !/^(#{1,4}\s|```|\s*([-*•]|\d+[.)])\s+)/.test(lines[i])) buf.push(lines[i++])
      blocks.push(<p key={blocks.length} style={{ margin: '4px 0' }}>{inline(buf.join(' '), `p${blocks.length}`)}</p>)
    }
  }
  return <div className="text-sm text-gray-200">{blocks}</div>
}
