import { useEffect, useState } from 'react'
import { GraduationCap, CheckCircle2, XCircle } from 'lucide-react'
import { Card, SectionTitle, ProgressBar, Badge } from '../components/Bits'
import { api } from '../services/api'

const FALLBACK = {
  progress_pct: 70,
  categories: ['Phishing', 'Banking scams', 'Job scams', 'Investment scams', 'KYC scams', 'Social engineering'],
  questions: [
    {
      id: 'q1', category: 'Banking scams',
      prompt: 'Your account will be blocked in 10 minutes. Click here to verify.',
      options: [
        { id: 'a', text: 'Click immediately' },
        { id: 'b', text: 'Share OTP' },
        { id: 'c', text: 'Verify through the official bank app' },
        { id: 'd', text: 'Reply to sender' },
      ],
      correct_option_id: 'c',
      explanation: 'Banks never ask you to verify your account through a link sent by SMS. Always use the official app or website.',
    },
  ],
}

export default function Training() {
  const [data, setData] = useState(null)
  const [answers, setAnswers] = useState({})

  useEffect(() => {
    api.getTrainingQuestions().then((res) => setData(res || FALLBACK))
  }, [])

  if (!data) return null

  const answer = (qid, optId) => setAnswers((prev) => ({ ...prev, [qid]: optId }))

  return (
    <div className="max-w-4xl mx-auto px-4 sm:px-6 py-10">
      <h1 className="text-2xl font-bold text-white mb-1 flex items-center gap-2">
        <GraduationCap className="text-electric-400" /> Scam Awareness Training
      </h1>
      <p className="text-sm text-gray-400 mb-6">Build your instincts for spotting scams before they cost you.</p>

      <Card className="mb-6">
        <div className="flex items-center justify-between mb-2">
          <span className="text-sm text-gray-300 font-medium">Overall Progress</span>
          <span className="text-sm text-white font-semibold">{data.progress_pct}%</span>
        </div>
        <ProgressBar value={data.progress_pct} colorClass="bg-teal-500" />
        <div className="flex flex-wrap gap-2 mt-4">
          {data.categories.map((c) => <Badge key={c} tone="medium">{c}</Badge>)}
        </div>
      </Card>

      <div className="space-y-5">
        {data.questions.map((q) => {
          const chosen = answers[q.id]
          const isCorrect = chosen === q.correct_option_id
          return (
            <Card key={q.id}>
              <SectionTitle>{q.category}</SectionTitle>
              <p className="text-sm text-gray-100 font-medium mb-4">"{q.prompt}"</p>
              <div className="grid sm:grid-cols-2 gap-2">
                {q.options.map((opt) => {
                  const selected = chosen === opt.id
                  const showCorrect = chosen && opt.id === q.correct_option_id
                  const showWrong = selected && !isCorrect
                  return (
                    <button
                      key={opt.id}
                      onClick={() => answer(q.id, opt.id)}
                      disabled={!!chosen}
                      className={`text-left px-3 py-2.5 rounded-xl border text-sm transition-colors flex items-center justify-between gap-2 ${
                        showCorrect ? 'border-safe/50 bg-safe/10 text-green-300'
                        : showWrong ? 'border-danger/50 bg-danger/10 text-red-300'
                        : 'border-navy-600 bg-navy-900 text-gray-200 hover:border-electric-500/50'
                      }`}
                    >
                      {opt.text}
                      {showCorrect && <CheckCircle2 size={15} />}
                      {showWrong && <XCircle size={15} />}
                    </button>
                  )
                })}
              </div>
              {chosen && (
                <p className="text-xs text-gray-400 mt-3 animate-fade-in">
                  <span className={`font-semibold ${isCorrect ? 'text-green-400' : 'text-amber-400'}`}>
                    {isCorrect ? 'Correct. ' : 'Not quite. '}
                  </span>
                  {q.explanation}
                </p>
              )}
            </Card>
          )
        })}
      </div>
    </div>
  )
}
