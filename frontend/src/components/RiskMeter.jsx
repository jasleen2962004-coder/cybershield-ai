import { useEffect, useId, useState } from 'react'

const LEVEL_COLOR = { low: '#22c55e', medium: '#f59e0b', high: '#ef4444', critical: '#b91c1c' }
const LEVEL_LABEL = { low: 'LOW RISK', medium: 'MEDIUM RISK', high: 'HIGH RISK', critical: 'CRITICAL RISK' }
// lighter tint of the level colour, used as the leading edge of the glowing gradient
const LEVEL_SOFT = { low: '#4ade80', medium: '#fbbf24', high: '#fb7185', critical: '#ef4444' }

// `glow` is opt-in (used on the scam result page). Score, level and the arc maths are identical either way.
export default function RiskMeter({ score = 0, level = 'low', size = 200, glow = false }) {
  const [animated, setAnimated] = useState(0)
  const [counted, setCounted] = useState(0) // number that counts up in step with the ring (glow mode only)
  const gid = useId().replace(/:/g, '')
  const color = LEVEL_COLOR[level] || LEVEL_COLOR.low
  const soft = LEVEL_SOFT[level] || LEVEL_SOFT.low

  useEffect(() => {
    setAnimated(0)
    const timeout = setTimeout(() => setAnimated(score), 80)
    return () => clearTimeout(timeout)
  }, [score])

  // count-up for the glowing ring: same final number as `score`, just animated
  useEffect(() => {
    if (!glow) return undefined
    let raf
    let start
    const tick = (t) => {
      if (start == null) start = t
      const p = Math.min(1, (t - start) / 1000)
      setCounted(Math.round(score * (1 - Math.pow(1 - p, 3))))
      if (p < 1) raf = requestAnimationFrame(tick)
    }
    setCounted(0)
    raf = requestAnimationFrame(tick)
    return () => cancelAnimationFrame(raf)
  }, [score, glow])

  const radius = (size - 20) / 2
  const circumference = 2 * Math.PI * radius
  const offset = circumference - (Math.min(100, Math.max(0, animated)) / 100) * circumference

  return (
    <div className="flex flex-col items-center">
      <div className={`relative ${glow ? 'cs-meter' : ''}`} style={{ width: size, height: size, '--meter-color': color }}>
        {glow && (
          <>
            <span className="cs-meter__halo" aria-hidden="true" />
            <span className="cs-meter__shine" aria-hidden="true" />
          </>
        )}
        {glow && (
          <svg className="cs-meter__orbit" width={size * 1.5} height={size * 1.5} viewBox="-75 -75 150 150" aria-hidden="true">
            <defs>
              <linearGradient id={`${gid}-orb`} x1="0" y1="0" x2="1" y2="0">
                <stop offset="0" stopColor="#3b82f6" stopOpacity="0" />
                <stop offset="0.45" stopColor="#a78bfa" stopOpacity="0.55" />
                <stop offset="1" stopColor={color} stopOpacity="0.7" />
              </linearGradient>
            </defs>
            <g className="cs-meter__orbit-a"><ellipse rx="70" ry="24" fill="none" stroke={`url(#${gid}-orb)`} strokeWidth="0.9" /></g>
            <g className="cs-meter__orbit-b"><ellipse rx="66" ry="20" fill="none" stroke={`url(#${gid}-orb)`} strokeWidth="0.6" /></g>
          </svg>
        )}
        <svg width={size} height={size} className={`-rotate-90 ${glow ? 'cs-meter__ring' : ''}`}>
          {glow && (
            <defs>
              <linearGradient id={`${gid}-ring`} x1="0" y1="0" x2="1" y2="1">
                <stop offset="0" stopColor="#3b82f6" />
                <stop offset="0.38" stopColor="#a78bfa" />
                <stop offset="0.7" stopColor={soft} />
                <stop offset="1" stopColor={color} />
              </linearGradient>
            </defs>
          )}
          <circle cx={size / 2} cy={size / 2} r={radius} stroke={glow ? 'rgba(59,130,246,0.16)' : '#182338'} strokeWidth="14" fill="none" />
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            stroke={glow ? `url(#${gid}-ring)` : color}
            strokeWidth="14"
            fill="none"
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={offset}
            style={{ transition: 'stroke-dashoffset 1s cubic-bezier(0.4,0,0.2,1), stroke 0.4s' }}
          />
          {glow && (
            // slow-travelling highlight over the ring = the shimmer
            <circle
              className="cs-meter__spark"
              cx={size / 2} cy={size / 2} r={radius}
              stroke="rgba(255,255,255,0.55)" strokeWidth="3" fill="none" strokeLinecap="round"
              strokeDasharray={`${circumference * 0.04} ${circumference}`}
              style={{ transformOrigin: '50% 50%' }}
            />
          )}
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center cs-meter__text">
          <span className="text-4xl font-extrabold text-white">{glow ? counted : Math.round(animated)}%</span>
          <span className="text-xs font-medium tracking-wide mt-1" style={{ color: glow ? soft : color }}>
            {LEVEL_LABEL[level] || 'LOW RISK'}
          </span>
        </div>
      </div>
    </div>
  )
}