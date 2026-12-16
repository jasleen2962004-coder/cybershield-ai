import { useEffect, useState } from 'react'
import { GraduationCap, Lightbulb, Search, ShieldCheck, HelpCircle } from 'lucide-react'
import { Card, SectionTitle } from '../../components/Bits'
import { api } from '../../services/api'

export default function Education() {
  const [lessons, setLessons] = useState([])

  useEffect(() => {
    api.getEducationLessons().then((res) => setLessons(res?.lessons || []))
  }, [])

  return (
    <div className="max-w-4xl mx-auto px-4 sm:px-6 py-10">
      <h1 className="text-2xl font-bold text-white mb-1 flex items-center gap-2"><GraduationCap className="text-electric-400" /> Scam Education</h1>
      <p className="text-sm text-gray-400 mb-6">Learn how common scams work so you can recognize them instantly.</p>

      <div className="space-y-5">
        {lessons.map((l) => (
          <Card key={l.title}>
            <SectionTitle>{l.title}</SectionTitle>
            <div className="space-y-3">
              <LessonRow icon={HelpCircle} label="What happened?" text={l.what_happened} />
              <LessonRow icon={Lightbulb} label="Why does this scam work?" text={l.why_it_works} />
              <LessonRow icon={Search} label="How can you identify it?" text={l.how_to_identify} />
              <LessonRow icon={ShieldCheck} label="What should you do?" text={l.what_to_do} />
            </div>
          </Card>
        ))}
      </div>
    </div>
  )
}

function LessonRow({ icon: Icon, label, text }) {
  return (
    <div className="flex items-start gap-2.5">
      <Icon size={15} className="text-teal-400 mt-0.5 shrink-0" />
      <div>
        <p className="text-xs font-semibold text-gray-300">{label}</p>
        <p className="text-sm text-gray-400">{text}</p>
      </div>
    </div>
  )
}
