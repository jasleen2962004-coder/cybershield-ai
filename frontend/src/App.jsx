import { Routes, Route } from 'react-router-dom'
import Navbar from './components/Navbar'
import Home from './pages/Home'
import History from './pages/History'
import ThreatTrends from './pages/ThreatTrends'
import Training from './pages/Training'
import Profile from './pages/Profile'
import ScamChain from './pages/features/ScamChain'
import Investigation from './pages/features/Investigation'
import WebsiteSafety from './pages/features/WebsiteSafety'
import TacticDetection from './pages/features/TacticDetection'
import ScamDNA from './pages/features/ScamDNA'
import AIGenerated from './pages/features/AIGenerated'
import ScreenshotIntel from './pages/features/ScreenshotIntel'
import PaymentSafety from './pages/features/PaymentSafety'
import Heatmap from './pages/features/Heatmap'
import Education from './pages/features/Education'
import QrScanner from './pages/features/QrScanner'
import AppShell from './components/layout/AppShell'
import Overview from './pages/Overview'
import IncidentAssistant from './pages/modules/IncidentAssistant'
import NetworkAuditor from './pages/modules/NetworkAuditor'
import SiteAuditor from './pages/modules/SiteAuditor'
import LoginMonitor from './pages/modules/LoginMonitor'
import SecurityChatbot from './pages/modules/SecurityChatbot'
import BrowserProtection from './pages/modules/BrowserProtection'
import ReportsHub from './pages/reports/ReportsHub'

export default function App() {
  return (
    <div className="min-h-screen flex flex-col">
      <Navbar />
      <AppShell>
      <main className="flex-1">
        <Routes>
          <Route path="/" element={<Home />} />
          <Route path="/history" element={<History />} />
          <Route path="/threat-trends" element={<ThreatTrends />} />
          <Route path="/training" element={<Training />} />
          <Route path="/profile" element={<Profile />} />
          <Route path="/features/scam-chain" element={<ScamChain />} />
          <Route path="/features/investigation" element={<Investigation />} />
          <Route path="/features/website-safety" element={<WebsiteSafety />} />
          <Route path="/features/tactics" element={<TacticDetection />} />
          <Route path="/features/scam-dna" element={<ScamDNA />} />
          <Route path="/features/ai-generated" element={<AIGenerated />} />
          <Route path="/features/screenshot" element={<ScreenshotIntel />} />
          <Route path="/features/payment" element={<PaymentSafety />} />
          <Route path="/features/heatmap" element={<Heatmap />} />
          <Route path="/features/education" element={<Education />} />
          <Route path="/features/qr" element={<QrScanner />} />
          <Route path="/overview" element={<Overview />} />
          <Route path="/modules/incident-response" element={<IncidentAssistant />} />
          <Route path="/modules/network-auditor" element={<NetworkAuditor />} />
          <Route path="/modules/site-auditor" element={<SiteAuditor />} />
          <Route path="/modules/login-monitor" element={<LoginMonitor />} />
          <Route path="/modules/chatbot" element={<SecurityChatbot />} />
          <Route path="/modules/browser-protection" element={<BrowserProtection />} />
          <Route path="/reports/security" element={<ReportsHub kind="security" />} />
          <Route path="/reports/investigations" element={<ReportsHub kind="investigations" />} />
          <Route path="/reports/incidents" element={<ReportsHub kind="incidents" />} />
        </Routes>
      </main>
      </AppShell>
    </div>
  )
}
