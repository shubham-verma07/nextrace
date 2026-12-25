import { useCallback, useEffect, useRef, useState } from 'react'
import { api } from './api'

export function useApi<T>(path: string | null, params?: Record<string, unknown>, opts: { interval?: number; deps?: unknown[] } = {}) {
  const [data, setData] = useState<T | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState<boolean>(!!path)
  const key = path ? path + JSON.stringify(params ?? {}) : null
  const reqId = useRef(0)

  const load = useCallback(
    async (silent = false) => {
      if (!path) return
      const id = ++reqId.current
      if (!silent) setLoading(true)
      try {
        const d = await api<T>(path, { params })
        if (id === reqId.current) {
          setData(d)
          setError(null)
        }
      } catch (e) {
        if (id === reqId.current) setError((e as Error).message)
      } finally {
        if (id === reqId.current) setLoading(false)
      }
    },
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [key, ...(opts.deps ?? [])],
  )

  useEffect(() => {
    load()
  }, [load])

  useEffect(() => {
    if (!opts.interval || !path) return
    const t = setInterval(() => {
      if (document.visibilityState === 'visible') load(true)
    }, opts.interval)
    return () => clearInterval(t)
  }, [load, opts.interval, path])

  return { data, error, loading, reload: load, setData }
}

export function useLocalState<T>(key: string, initial: T): [T, (v: T) => void] {
  const [v, setV] = useState<T>(() => {
    try {
      const s = localStorage.getItem(key)
      return s ? (JSON.parse(s) as T) : initial
    } catch {
      return initial
    }
  })
  const set = (nv: T) => {
    setV(nv)
    try {
      localStorage.setItem(key, JSON.stringify(nv))
    } catch {
      /* storage unavailable */
    }
  }
  return [v, set]
}
