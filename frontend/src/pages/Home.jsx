import { useState } from 'react'
import InputBar from '../components/InputBar'
import HowItWorks from '../components/HowItWorks'
import AnalysisResult from '../components/AnalysisResult'
import PersonalDashboard from '../components/PersonalDashboard'

export default function Home() {
  const [result, setResult] = useState(null)

  return (
    <div className="max-w-7xl mx-auto px-4 sm:px-6 py-10">
      {!result && (
        <div className="max-w-3xl mx-auto text-center mb-10 animate-fade-in">
          <h1 className="text-3xl sm:text-4xl font-extrabold text-white leading-tight">
            Check Before You <span className="text-electric-400">Trust.</span>
          </h1>
          <p className="text-gray-400 mt-3 text-sm sm:text-base">
            Analyze suspicious messages, links, screenshots, QR codes and payment information with AI-powered scam intelligence.
          </p>
        </div>
      )}

      {!result ? (
        <div className="max-w-3xl mx-auto space-y-4">
          <InputBar onResult={setResult} />
          <HowItWorks />
        </div>
      ) : (
        <div className="grid lg:grid-cols-[1.4fr_1fr] gap-6">
          <AnalysisResult result={result} onReset={() => setResult(null)} layout="reference" />
          <PersonalDashboard />
        </div>
      )}
    </div>
  )
}
