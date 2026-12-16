// Decorative 3D-style cybersecurity robot (pure inline SVG, no external assets). Purely visual: aria-hidden.
const Star = ({ x, y, s = 10, fill }) => (
  <path d={`M${x} ${y - s} Q${x} ${y} ${x + s} ${y} Q${x} ${y} ${x} ${y + s} Q${x} ${y} ${x - s} ${y} Q${x} ${y} ${x} ${y - s}Z`} fill={fill} />
)

export default function CyberRobot({ className = '' }) {
  return (
    <svg className={className} viewBox="0 0 320 370" role="presentation" aria-hidden="true" focusable="false" xmlns="http://www.w3.org/2000/svg">
      <defs>
        <radialGradient id="cr-shell" cx="35%" cy="22%" r="85%">
          <stop offset="0" stopColor="#ffffff" />
          <stop offset="0.5" stopColor="#e9efff" />
          <stop offset="1" stopColor="#aebbe8" />
        </radialGradient>
        <linearGradient id="cr-visor" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor="#060b26" />
          <stop offset="1" stopColor="#101a55" />
        </linearGradient>
        <linearGradient id="cr-blue" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="#7dd3fc" />
          <stop offset="0.5" stopColor="#3b82f6" />
          <stop offset="1" stopColor="#4f46e5" />
        </linearGradient>
        <linearGradient id="cr-shield" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="#60a5fa" />
          <stop offset="0.55" stopColor="#2563eb" />
          <stop offset="1" stopColor="#4338ca" />
        </linearGradient>
        <radialGradient id="cr-ball" cx="35%" cy="30%" r="75%">
          <stop offset="0" stopColor="#e0faff" />
          <stop offset="0.5" stopColor="#38e1ff" />
          <stop offset="1" stopColor="#2563eb" />
        </radialGradient>
        <filter id="cr-glow" x="-40%" y="-40%" width="180%" height="180%">
          <feGaussianBlur stdDeviation="3.2" result="b" />
          <feMerge><feMergeNode in="b" /><feMergeNode in="SourceGraphic" /></feMerge>
        </filter>
        <filter id="cr-blur" x="-30%" y="-30%" width="160%" height="160%"><feGaussianBlur stdDeviation="7" /></filter>
      </defs>

      {/* floor shadow + sparkles */}
      <ellipse cx="160" cy="350" rx="95" ry="12" fill="#02030d" opacity="0.55" filter="url(#cr-blur)" />
      <Star x={34} y={92} s={15} fill="#a78bfa" />
      <Star x={292} y={206} s={11} fill="#7dd3fc" />
      <Star x={20} y={300} s={8} fill="#7dd3fc" />
      <rect x="268" y="34" width="14" height="14" rx="3" fill="#6366f1" opacity="0.85" />
      <rect x="18" y="238" width="12" height="12" rx="3" fill="#3b82f6" opacity="0.8" />

      {/* left arm (hand on hip) */}
      <path d="M106 226 Q68 234 64 266 Q62 286 80 288 Q98 286 100 266 Q102 250 116 244 Z" fill="url(#cr-shell)" />
      <ellipse cx="80" cy="274" rx="19" ry="8" transform="rotate(-8 80 274)" fill="url(#cr-blue)" />

      {/* torso */}
      <path d="M98 214 Q98 196 122 196 H198 Q222 196 222 214 V288 Q222 326 160 332 Q98 326 98 288 Z" fill="url(#cr-shell)" />
      <ellipse cx="132" cy="236" rx="16" ry="30" fill="#fff" opacity="0.5" transform="rotate(8 132 236)" />
      <ellipse cx="160" cy="197" rx="42" ry="9" fill="#93a4d8" />
      <circle cx="132" cy="296" r="6" fill="url(#cr-blue)" opacity="0.9" />

      {/* right arm */}
      <rect x="206" y="222" width="36" height="74" rx="18" transform="rotate(-12 224 222)" fill="url(#cr-shell)" />

      {/* shield with lock */}
      <g filter="url(#cr-glow)">
        <path d="M232 204 L284 222 V268 Q284 314 232 338 Q180 314 180 268 V222 Z" fill="url(#cr-shield)" stroke="#9bc8ff" strokeWidth="3" />
      </g>
      <path d="M232 212 L276 227 V268 Q276 306 232 328 Q188 306 188 268 V227 Z" fill="none" stroke="#bfdbfe" strokeWidth="1.5" opacity="0.55" />
      <path d="M190 232 L232 218 V250 Q205 262 190 258 Z" fill="#fff" opacity="0.14" />
      <path d="M223 262 V254 a9 9 0 0 1 18 0 V262" fill="none" stroke="#eaf2ff" strokeWidth="6" strokeLinecap="round" />
      <rect x="215" y="260" width="34" height="28" rx="7" fill="#eaf2ff" />
      <circle cx="232" cy="272" r="4.5" fill="#1d4ed8" />
      <rect x="230.5" y="274" width="3" height="8" rx="1.5" fill="#1d4ed8" />

      {/* headband, mic, antenna */}
      <path d="M52 114 C58 8 262 8 268 114" fill="none" stroke="url(#cr-blue)" strokeWidth="9" strokeLinecap="round" />
      <path d="M272 152 Q270 192 214 198" fill="none" stroke="#3b82f6" strokeWidth="5" strokeLinecap="round" />
      <circle cx="212" cy="198" r="7" fill="url(#cr-ball)" filter="url(#cr-glow)" />

      {/* head */}
      <rect x="50" y="56" width="220" height="150" rx="70" fill="url(#cr-shell)" />
      <ellipse cx="112" cy="76" rx="46" ry="11" transform="rotate(-8 112 76)" fill="#fff" opacity="0.7" />

      {/* ear cups */}
      <circle cx="46" cy="132" r="27" fill="url(#cr-blue)" />
      <circle cx="46" cy="132" r="13" fill="#0b1a4d" stroke="#38e1ff" strokeWidth="2" filter="url(#cr-glow)" />
      <circle cx="274" cy="132" r="27" fill="url(#cr-blue)" />
      <circle cx="274" cy="132" r="13" fill="#0b1a4d" stroke="#38e1ff" strokeWidth="2" filter="url(#cr-glow)" />

      {/* face visor */}
      <rect x="68" y="82" width="184" height="100" rx="48" fill="url(#cr-visor)" stroke="#38e1ff" strokeOpacity="0.55" strokeWidth="2" />
      <path d="M92 94 Q160 76 228 94 Q160 84 92 94Z" fill="#fff" opacity="0.12" />
      <g filter="url(#cr-glow)" fill="none" strokeLinecap="round" strokeWidth="9">
        <path d="M108 128 Q124 106 140 128" stroke="#34e5ff" />
        <path d="M180 128 Q196 106 212 128" stroke="#34e5ff" />
        <path d="M146 148 Q160 162 174 148" stroke="#c7a8ff" strokeWidth="7" />
      </g>
      <ellipse cx="96" cy="150" rx="11" ry="6" fill="#7dd3fc" opacity="0.25" />
      <ellipse cx="224" cy="150" rx="11" ry="6" fill="#7dd3fc" opacity="0.25" />

      {/* antenna (drawn last so it sits in front of the headband) */}
      <path d="M106 62 L100 30" stroke="#9fb0e0" strokeWidth="6" strokeLinecap="round" />
      <circle cx="99" cy="20" r="12" fill="url(#cr-ball)" filter="url(#cr-glow)" />
    </svg>
  )
}