import { useId } from 'react'
import { ShieldCheck, Globe, QrCode, Wallet, ImageIcon } from 'lucide-react'
import { Card } from '../Bits'

// ---------------------------------------------------------------------------
// Plain-English wording. Everything here is derived from the REAL analysis result
// (input_type, scam_type, detected_tactics, risk_indicators, url_report, qr, risk_level)
// - nothing is sample data, and nothing from one detection method leaks into another.
// ---------------------------------------------------------------------------
const KNOWN_SCAMS = {
  'Banking / KYC Phishing': {
    what: 'This message pretends to come from your bank and says your account or KYC needs urgent action.',
    goal: 'get you to open a fake link and enter your login, card details, PIN or OTP, so they can take money from your account.',
  },
  'Lottery / Prize Scam': {
    what: 'This message says you have won a prize or money.',
    goal: 'get you to pay a "fee" or share your bank details to claim a prize that does not exist.',
  },
  'Fake Job Offer Scam': {
    what: 'This message offers an easy, well-paid job.',
    goal: 'collect a registration fee or your personal documents before any real job exists.',
  },
  'Investment / Trading Scam': {
    what: 'This message promises big, guaranteed profits.',
    goal: 'get you to send money to a fake investment scheme.',
  },
  'Tech Support Scam': {
    what: 'This message says there is a problem with your phone, computer or account.',
    goal: 'get you to call them, give access to your device, or pay for a fix you do not need.',
  },
  'Message with a confirmed malicious link': {
    what: 'A link in this message is on a list of known dangerous websites.',
    goal: 'get you to open the link so they can steal your details or put harmful software on your device.',
  },
}

const TACTIC_PHRASE = {
  urgency: 'pushes you to act fast',
  fear: 'tries to scare you',
  authority_impersonation: 'pretends to be a trusted company or office',
  reward_greed: 'promises a big reward',
  payment_pressure: 'asks for money or bank details',
  suspicious_link: 'asks you to click a link',
  social_pressure: 'rushes you with "limited" offers',
}

const NOUN = { message: 'message', url: 'website', qr: 'QR code', screenshot: 'message in this screenshot', payment: 'payment request' }

function joinList(items) {
  if (items.length <= 1) return items[0] || ''
  return `${items.slice(0, -1).join(', ')} and ${items[items.length - 1]}`
}

const stripDot = (t = '') => String(t).trim().replace(/[.\s]+$/, '')

function qrKind(result) {
  const qr = result?.qr
  return qr?.codes?.[qr.primary_index ?? 0]?.kind || null
}

// 'risky' | 'caution' | 'safe'
export function resultState(result) {
  const { is_scam, risk_level = 'low' } = result || {}
  if (is_scam === true || risk_level === 'high' || risk_level === 'critical') return 'risky'
  if (risk_level === 'medium') return 'caution'
  return 'safe'
}

// "Why is it suspicious" - built only from data the analysis really returned.
function whyLine(result) {
  const { input_type, detected_tactics = [], risk_indicators = [], url_report, risk_score } = result
  if (input_type === 'message' || input_type === 'screenshot') {
    const phrases = detected_tactics.map((t) => TACTIC_PHRASE[t.key]).filter(Boolean).slice(0, 3)
    if (phrases.length) return `It ${joinList(phrases)}.`
  }
  const sources = [...new Set((url_report?.threats || []).map((t) => t.source).filter(Boolean))]
  if (sources.length) return `It is listed as dangerous by ${joinList(sources)}.`
  const labels = risk_indicators.map((r) => stripDot(r.label)).filter(Boolean).slice(0, 3)
  if (labels.length) return `Warning signs found: ${labels.join('; ')}.`
  if (Number.isFinite(risk_score)) return `Its overall risk score is ${Math.round(risk_score)}%.`
  return ''
}

// Returns { heading, what, why, goal, state } - all strings, all driven by the real result.
export function describeResult(result) {
  const { scam_type = '', input_type = 'message', url_report } = result || {}
  const state = resultState(result)
  const noun = NOUN[input_type] || 'item'
  const known = KNOWN_SCAMS[scam_type]
  const kind = qrKind(result)
  const confirmed = (url_report?.threats || []).length > 0

  if (input_type === 'screenshot' && scam_type === 'No text detected') {
    return { state: 'safe', heading: 'No Text Found in Screenshot', what: 'We could not read any text in this image, so no scam check was possible.', why: '', goal: '' }
  }
  if (state === 'safe') {
    return { state, heading: 'No Major Red Flags Found', what: `We did not find the usual signs of a scam in this ${noun}.`, why: 'Nothing matched the common warning signs, but that does not prove it is safe. Stay careful with any request for money or personal details.', goal: '' }
  }
  if (state === 'caution') {
    return { state, heading: 'Some Warning Signs Found', what: `This ${noun} shows a few warning signs, but not enough to call it a scam.`, why: whyLine(result), goal: '' }
  }

  // ---- risky ----
  if (input_type === 'url') {
    return {
      state,
      heading: confirmed ? 'Known Malicious Website' : 'Suspicious URL',
      what: confirmed ? 'This website is listed as dangerous by a security database.' : 'This website shows several warning signs of a fake or harmful site.',
      why: whyLine(result),
      goal: 'trick you into typing your password, card or bank details on a fake page, or into downloading something harmful.',
    }
  }
  if (input_type === 'qr') {
    if (kind === 'upi') return { state, heading: 'Suspicious Payment QR Code', what: 'This QR code asks you to make a UPI payment.', why: whyLine(result), goal: 'get you to send money or enter your UPI PIN. Receiving money never needs a scan or a PIN.' }
    if (kind === 'url') return { state, heading: 'Suspicious QR Link', what: 'This QR code opens a website link that looks risky.', why: whyLine(result), goal: 'send you to a fake website to steal your details.' }
    return { state, heading: 'Suspicious QR Code', what: 'The content of this QR code looks risky.', why: whyLine(result), goal: 'get you to act on it without checking first.' }
  }
  if (input_type === 'payment') {
    return { state, heading: 'Suspicious Payment Request', what: 'This UPI ID or payment link has warning signs.', why: whyLine(result), goal: 'get you to send money to an account they control.' }
  }
  if (input_type === 'screenshot') {
    return {
      state,
      heading: known ? `Screenshot-Based ${scam_type}` : 'Suspicious Message in Screenshot',
      what: known ? known.what.replace(/^This message/, 'The message in this screenshot') : 'The message in this screenshot looks risky.',
      why: whyLine(result),
      goal: known ? known.goal : 'get you to act quickly without checking who is really contacting you.',
    }
  }
  // message
  return {
    state,
    heading: scam_type || 'Suspicious Message',
    what: known ? known.what : 'This message looks risky, but it does not match one exact scam type.',
    why: whyLine(result),
    goal: known ? known.goal : 'get you to act quickly without checking who is really contacting you.',
  }
}

export function plainSummary(result) {
  const d = describeResult(result)
  return [d.what, d.why].filter(Boolean).join(' ')
}

// Used only if the saved result carries no recommended_action of its own.
export function fallbackActions(result) {
  const t = result?.input_type
  const first = t === 'url' ? 'Do not open this link; type the official website address yourself.'
    : t === 'qr' ? 'Do not open or pay through this QR code until you have checked it.'
    : t === 'payment' ? 'Do not send money until you have confirmed who the receiver is.'
    : 'Do not click any link or call any number in this message.'
  return [
    first,
    'Never share your OTP, PIN or password with anyone.',
    'Check with the real company using its official app or website.',
    'Report anything suspicious to cybercrime.gov.in or helpline 1930.',
  ]
}

// ---------------------------------------------------------------------------
// Illustrations (inline SVG - no external assets)
// ---------------------------------------------------------------------------
function EnvelopeArt({ safe }) {
  const id = useId().replace(/:/g, '')
  return (
    <svg viewBox="0 0 150 120" width="136" height="110" role="img" aria-label={safe ? 'Message looks safe' : 'Suspicious message'} className="cs-float">
      <defs>
        <linearGradient id={`${id}-b`} x1="0" y1="0" x2="0" y2="1"><stop offset="0" stopColor="#60a5fa" /><stop offset="1" stopColor="#2563eb" /></linearGradient>
        <linearGradient id={`${id}-f`} x1="0" y1="0" x2="0" y2="1"><stop offset="0" stopColor="#3b82f6" /><stop offset="1" stopColor="#1d4ed8" /></linearGradient>
        <filter id={`${id}-g`} x="-30%" y="-30%" width="160%" height="160%"><feGaussianBlur stdDeviation="5" /></filter>
      </defs>
      <ellipse cx="72" cy="104" rx="52" ry="6" fill="#3b82f6" opacity="0.35" filter={`url(#${id}-g)`} />
      <rect x="22" y="38" width="100" height="62" rx="8" fill={`url(#${id}-b)`} />
      <rect x="34" y="26" width="76" height="46" rx="4" fill="#e2e8f0" />
      <rect x="42" y="34" width="34" height="4" rx="2" fill="#93c5fd" /><rect x="42" y="43" width="56" height="3" rx="1.5" fill="#cbd5e1" /><rect x="42" y="50" width="48" height="3" rx="1.5" fill="#cbd5e1" />
      <path d="M22 46 L72 82 L122 46 L122 92 a8 8 0 0 1 -8 8 H30 a8 8 0 0 1 -8 -8 Z" fill={`url(#${id}-f)`} />
      <path d="M22 46 L72 82 L122 46" fill="none" stroke="#93c5fd" strokeWidth="1.5" opacity="0.6" />
      <circle cx="116" cy="30" r="14" fill={safe ? '#16a34a' : '#ef4444'} />
      {safe
        ? <path d="M109 30 l5 5 l9 -10" fill="none" stroke="#fff" strokeWidth="3.5" strokeLinecap="round" strokeLinejoin="round" />
        : <><rect x="114" y="22" width="4" height="11" rx="2" fill="#fff" /><circle cx="116" cy="37" r="2.2" fill="#fff" /></>}
    </svg>
  )
}

function ShieldArt() {
  const id = useId().replace(/:/g, '')
  return (
    <svg viewBox="0 0 150 130" width="130" height="113" aria-hidden="true" className="cs-float">
      <defs>
        <linearGradient id={`${id}-s`} x1="0" y1="0" x2="0" y2="1"><stop offset="0" stopColor="#5b9dff" stopOpacity="0.35" /><stop offset="1" stopColor="#1d4ed8" stopOpacity="0.15" /></linearGradient>
        <filter id={`${id}-g`} x="-40%" y="-40%" width="180%" height="180%"><feGaussianBlur stdDeviation="4" /></filter>
      </defs>
      <ellipse cx="75" cy="68" rx="68" ry="20" fill="none" stroke="#3b82f6" strokeWidth="1.2" opacity="0.55" transform="rotate(-18 75 68)" />
      <path d="M75 12 L117 28 V62 C117 88 99 106 75 116 C51 106 33 88 33 62 V28 Z" fill="#3b82f6" opacity="0.5" filter={`url(#${id}-g)`} />
      <path d="M75 12 L117 28 V62 C117 88 99 106 75 116 C51 106 33 88 33 62 V28 Z" fill={`url(#${id}-s)`} stroke="#60a5fa" strokeWidth="4" strokeLinejoin="round" />
      <path d="M56 64 L70 78 L96 48" fill="none" stroke="#7dd3fc" strokeWidth="8" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  )
}

// ---------------------------------------------------------------------------
// Cards
// ---------------------------------------------------------------------------
const WHY_LABEL = { risky: 'Why it looks suspicious', caution: 'What we noticed', safe: 'Good to know' }
const TYPE_ICON = { url: Globe, qr: QrCode, payment: Wallet, screenshot: ImageIcon }

function IconArt({ Icon, state }) {
  return (
    <div className={`cs-iconart cs-iconart--${state} cs-float`} aria-hidden="true">
      <Icon size={46} strokeWidth={1.6} />
    </div>
  )
}

export function DetectionSummaryCard({ result }) {
  const d = describeResult(result)
  const Icon = TYPE_ICON[result.input_type]
  return (
    <Card glow>
      <h2 className="cs-card-title mb-4"><ShieldCheck size={22} className="text-emerald-400" aria-hidden="true" /> Detection Summary</h2>
      <div className="cs-summary">
        <div className="cs-summary__art">
          {Icon ? <IconArt Icon={Icon} state={d.state} /> : <EnvelopeArt safe={d.state === 'safe'} />}
        </div>
        <div className="cs-summary__divider" aria-hidden="true" />
        <div className="min-w-0 flex-1">
          <h3 className="text-lg font-bold text-white mb-2">{d.heading}</h3>
          <dl className="cs-facts">
            {d.what && <div><dt>What it is</dt><dd>{d.what}</dd></div>}
            {d.why && <div><dt>{WHY_LABEL[d.state]}</dt><dd>{d.why}</dd></div>}
            {d.goal && <div><dt>What the attacker wants</dt><dd>They want to {d.goal}</dd></div>}
          </dl>
        </div>
      </div>
    </Card>
  )
}

export function WhatToDoCard({ actions = [], result }) {
  const list = actions.length ? actions : fallbackActions(result)
  return (
    <Card glow>
      <h2 className="cs-card-title mb-4"><ShieldCheck size={22} className="text-emerald-400" aria-hidden="true" /> What Should You Do?</h2>
      <div className="cs-actions">
        <ol className="cs-steps flex-1 min-w-0">
          {list.map((a, i) => (
            <li key={i}><span className="cs-steps__n" aria-hidden="true">{i + 1}</span><span>{a}</span></li>
          ))}
        </ol>
        <div className="cs-actions__art"><ShieldArt /></div>
      </div>
    </Card>
  )
}