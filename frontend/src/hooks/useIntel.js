import { useCallback, useEffect, useRef, useState } from 'react'
import { api } from '../services/api'

const POLL_MS = 60_000 // reads only the local store; the server enforces feed rate limits

export default function useIntel(filters) {
  const [data, setData] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)
  const [refreshing, setRefreshing] = useState(false)
  const [refreshMsg, setRefreshMsg] = useState(null)
  const key = JSON.stringify(filters)
  const latest = useRef(key)
  latest.current = key

  const load = useCallback(async (quiet = false) => {
    if (!quiet) setLoading(true)
    try {
      const res = await api.getIntel(JSON.parse(latest.current))
      setData(res)
      setError(null)
    } catch (e) {
      setError(e)
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => { load() }, [key, load])
  useEffect(() => {
    const t = setInterval(() => document.visibilityState === 'visible' && load(true), POLL_MS)
    return () => clearInterval(t)
  }, [load])

  const refresh = async () => {
    setRefreshing(true)
    setRefreshMsg(null)
    try {
      const r = await api.refreshIntel()
      const srcs = Object.entries(r.sources || {})
      const waits = srcs.filter(([, v]) => v.status === 'rate_limited')
      if (r.refreshed) setRefreshMsg({ tone: 'ok', text: 'Feeds refreshed.' })
      else if (r.status === 'busy') setRefreshMsg({ tone: 'warn', text: 'A refresh is already running.' })
      else if (waits.length) setRefreshMsg({ tone: 'warn', text: `Feeds were pulled recently — next pull allowed in about ${Math.ceil(Math.min(...waits.map(([, v]) => v.retry_after_seconds)) / 60)} min.` })
      else setRefreshMsg({ tone: 'warn', text: 'No feed could be refreshed. See the source status cards below for the reason.' })
      await load(true)
    } catch (e) {
      setRefreshMsg({ tone: 'err', text: e.message })
    } finally {
      setRefreshing(false)
    }
  }

  return { data, loading, error, refresh, refreshing, refreshMsg }
}
