import { useEffect, useState } from 'react'
import {
  ShieldQuestion, Wallet, Briefcase, Link2, Flag, GraduationCap,
  Lightbulb, MessageSquare, ImageIcon, Zap, BarChart3, TrendingUp,
} from 'lucide-react'
import { Card, SectionTitle, ProgressBar, Badge } from './Bits'
import RiskOverTimeChart from '../charts/RiskOverTimeChart'
import { api } from '../services/api'
import { useNavigate } from 'react-router-dom'

function exposureTone(level) {
  if (level === 'Low') return 'low'
  if (level === 'Medium') return 'medium'
  return 'high'
}

// showExtras=false keeps the result page to its two right-hand cards; set true to bring back Insight + Quick Actions.
export default function PersonalDashboard({ showExtras = false }) {
  const [stats, setStats] = useState(null)
  const [insight, setInsight] = useState('')
  const navigate = useNavigate()

  useEffect(() => {
    api.getStats().then(setStats)
    api.getInsight().then((r) => setInsight(r.insight))
  }, [])

  return (
    <div className="space-y-4">
      {stats && (
      <Card glow>
        <h2 className="cs-card-title"><BarChart3 size={22} className="text-emerald-400" aria-hidden="true" /> Personal Risk Dashboard</h2>
        <p className="text-xs text-gray-400 mb-4 mt-0.5">Your cyber safety profile</p>

        <div className="grid grid-cols-3 gap-3 mb-4">
          <ExposureStat icon={ShieldQuestion} label="Phishing" value={stats.phishing_exposure} />
          <ExposureStat icon={Wallet} label="Financial" value={stats.financial_exposure} />
          <ExposureStat icon={Briefcase} label="Fake-Job" value={stats.job_scam_exposure} />
        </div>

        <div className="grid grid-cols-2 gap-3 mb-4">
          <div className="p-3 rounded-xl cs-tile text-center">
            <p className="text-2xl font-bold text-white">{stats.suspicious_links}</p>
            <p className="text-xs text-gray-400 flex items-center justify-center gap-1 mt-0.5"><Link2 size={12} /> Suspicious Links</p>
          </div>
          <div className="p-3 rounded-xl cs-tile text-center">
            <p className="text-2xl font-bold text-white">{stats.reports_submitted}</p>
            <p className="text-xs text-gray-400 flex items-center justify-center gap-1 mt-0.5"><Flag size={12} /> Reports Submitted</p>
          </div>
        </div>

        <div className="mb-1">
          <div className="flex items-center justify-between text-xs text-gray-400 mb-1.5">
            <span className="flex items-center gap-1"><GraduationCap size={13} /> Safety Training</span>
            <span className="text-gray-300 font-medium">{stats.training_progress}%</span>
          </div>
          <ProgressBar value={stats.training_progress} colorClass="bg-teal-500" />
        </div>
      </Card>
      )}

      <Card glow>
        <h2 className="cs-card-title mb-3"><TrendingUp size={22} className="text-electric-400" aria-hidden="true" /> Your Risk Over Time</h2>
        <RiskOverTimeChart />
      </Card>

      {showExtras && insight && (
        <Card>
          <SectionTitle icon={Lightbulb}>Your Safety Insight</SectionTitle>
          <p className="text-sm text-gray-300 leading-relaxed">{insight}</p>
        </Card>
      )}

      {showExtras && (
      <Card>
        <SectionTitle icon={Zap}>Quick Actions</SectionTitle>
        <div className="grid grid-cols-2 gap-2">
          <QuickBtn icon={MessageSquare} label="Check Message" onClick={() => navigate('/')} />
          <QuickBtn icon={Link2} label="Check URL" onClick={() => navigate('/')} />
          <QuickBtn icon={ImageIcon} label="Upload Screenshot" onClick={() => navigate('/')} />
          <QuickBtn icon={Wallet} label="Check Payment" onClick={() => navigate('/')} />
          <QuickBtn icon={GraduationCap} label="Start Training" onClick={() => navigate('/training')} />
          <QuickBtn icon={Zap} label="Threat Trends" onClick={() => navigate('/threat-trends')} />
        </div>
      </Card>
      )}
    </div>
  )
}

function ExposureStat({ icon: Icon, label, value }) {
  return (
    <div className="p-3 rounded-xl cs-tile text-center flex flex-col items-center gap-1.5">
      <Icon size={16} className="text-electric-400" />
      <p className="text-xs text-gray-400">{label}</p>
      <Badge tone={exposureTone(value)}>{value}</Badge>
    </div>
  )
}

function QuickBtn({ icon: Icon, label, onClick }) {
  return (
    <button
      onClick={onClick}
      className="flex items-center gap-2 px-3 py-2.5 rounded-xl bg-navy-900 border border-navy-600 hover:border-electric-500/60 text-xs text-gray-200 transition-colors"
    >
      <Icon size={14} className="text-teal-400 shrink-0" /> {label}
    </button>
  )
}