import AnalysisResult from '../AnalysisResult'
import PersonalDashboard from '../PersonalDashboard'

// The single result page used by Message, URL, Screenshot, QR and Payment results.
// LEFT : Scam Analysis, Detection Summary, What Should You Do?
// RIGHT: Personal Risk Dashboard, Your Risk Over Time
// Stacks into one column on small screens (nothing is hidden).
export default function ResultPage({ result, onReset, hideReset = false }) {
  if (!result) return null
  return (
    <div className="grid lg:grid-cols-[1.4fr_1fr] gap-6 items-start">
      <AnalysisResult result={result} onReset={onReset} hideReset={hideReset} />
      <PersonalDashboard key={result.id ?? 'result'} />
    </div>
  )
}