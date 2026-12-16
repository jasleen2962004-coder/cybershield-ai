import { useState, useCallback } from 'react'

// Small helper: run an async analysis with loading + friendly error state.
export default function useAnalysis() {
  const [result, setResult] = useState(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState(null)

  const run = useCallback(async (fn) => {
    setLoading(true)
    setError(null)
    setResult(null)
    try {
      setResult(await fn())
    } catch (err) {
      setError(err)
    } finally {
      setLoading(false)
    }
  }, [])

  return { result, loading, error, run, setError, reset: () => { setResult(null); setError(null) } }
}
