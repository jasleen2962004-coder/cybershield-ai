import { useEffect, useState } from 'react'
import { UserCircle2, ShieldCheck, Lock, Bell, History as HistoryIcon, GraduationCap } from 'lucide-react'
import { Card, SectionTitle, ProgressBar, Badge } from '../components/Bits'
import RiskMeter from '../components/RiskMeter'
import { api } from '../services/api'

export default function Profile() {
  const [stats, setStats] = useState(null)

  useEffect(() => {
    api.getStats().then(setStats)
  }, [])

  if (!stats) return null
  const safetyScore = Math.max(10, 100 - stats.suspicious_links * 3 - (stats.phishing_exposure === 'High' ? 20 : stats.phishing_exposure === 'Medium' ? 10 : 0))

  return (
    <div className="max-w-4xl mx-auto px-4 sm:px-6 py-10 space-y-6">
      <div className="flex items-center gap-3">
        <UserCircle2 size={40} className="text-electric-400" />
        <div>
          <h1 className="text-2xl font-bold text-white">Cyber Safety Profile</h1>
          <p className="text-sm text-gray-400">Your safety score, history and preferences</p>
        </div>
      </div>

      <div className="grid sm:grid-cols-[auto_1fr] gap-6 items-center">
        <Card className="flex justify-center">
          <RiskMeter score={safetyScore} level={safetyScore > 70 ? 'low' : safetyScore > 40 ? 'medium' : 'high'} size={160} />
        </Card>
        <div className="space-y-3">
          <Card>
            <SectionTitle icon={ShieldCheck}>Scam Exposure</SectionTitle>
            <div className="grid grid-cols-3 gap-2 text-center">
              <div><Badge tone={stats.phishing_exposure.toLowerCase()}>Phishing: {stats.phishing_exposure}</Badge></div>
              <div><Badge tone={stats.financial_exposure.toLowerCase()}>Financial: {stats.financial_exposure}</Badge></div>
              <div><Badge tone={stats.job_scam_exposure.toLowerCase()}>Job: {stats.job_scam_exposure}</Badge></div>
            </div>
          </Card>
        </div>
      </div>

      <Card>
        <SectionTitle icon={HistoryIcon}>Analysis History</SectionTitle>
        <p className="text-sm text-gray-300">{stats.total_analyses} items analyzed so far · {stats.reports_submitted} reports submitted.</p>
      </Card>

      <Card>
        <SectionTitle icon={GraduationCap}>Training Progress</SectionTitle>
        <ProgressBar value={stats.training_progress} colorClass="bg-teal-500" />
        <p className="text-xs text-gray-400 mt-1.5">{stats.training_progress}% complete</p>
      </Card>

      <Card>
        <SectionTitle icon={Bell}>Notification Settings</SectionTitle>
        <ToggleRow label="High-risk alert notifications" defaultOn />
        <ToggleRow label="Weekly safety digest" defaultOn />
        <ToggleRow label="Training reminders" />
      </Card>

      <Card>
        <SectionTitle icon={Lock}>🔒 Your Privacy Matters</SectionTitle>
        <ul className="text-sm text-gray-300 space-y-1.5 list-disc list-inside">
          <li>Passwords are never required.</li>
          <li>OTPs are never required.</li>
          <li>Only the information you choose to submit is analyzed.</li>
          <li>You have full control over your analysis history.</li>
        </ul>
      </Card>
    </div>
  )
}

function ToggleRow({ label, defaultOn = false }) {
  const [on, setOn] = useState(defaultOn)
  return (
    <div className="flex items-center justify-between py-2">
      <span className="text-sm text-gray-300">{label}</span>
      <button
        onClick={() => setOn((o) => !o)}
        className={`w-10 h-6 rounded-full relative transition-colors ${on ? 'bg-electric-500' : 'bg-navy-600'}`}
      >
        <span className={`absolute top-0.5 w-5 h-5 rounded-full bg-white transition-transform left-0.5 ${on ? 'translate-x-4' : 'translate-x-0'}`} />
      </button>
    </div>
  )
}
