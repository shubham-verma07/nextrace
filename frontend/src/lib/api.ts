export class ApiError extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

type Listener = () => void
const unauthorizedListeners = new Set<Listener>()
export function onUnauthorized(fn: Listener) {
  unauthorizedListeners.add(fn)
  return () => unauthorizedListeners.delete(fn)
}

function errorMessage(body: unknown, status: number): string {
  if (body && typeof body === 'object' && 'detail' in body) {
    const d = (body as { detail: unknown }).detail
    if (typeof d === 'string') return d
    if (Array.isArray(d))
      return d
        .map((e) => (e && typeof e === 'object' && 'msg' in e ? `${(e as { loc?: string[] }).loc?.slice(-1)[0] ?? ''}: ${(e as { msg: string }).msg}` : String(e)))
        .join('; ')
  }
  return `Request failed (HTTP ${status})`
}

export async function api<T = unknown>(path: string, opts: { method?: string; body?: unknown; params?: Record<string, unknown> } = {}): Promise<T> {
  let url = path
  if (opts.params) {
    const q = new URLSearchParams()
    for (const [k, v] of Object.entries(opts.params)) {
      if (v === undefined || v === null || v === '') continue
      q.set(k, String(v))
    }
    const s = q.toString()
    if (s) url += (url.includes('?') ? '&' : '?') + s
  }
  const res = await fetch(url, {
    method: opts.method ?? (opts.body !== undefined ? 'POST' : 'GET'),
    headers: { 'X-Requested-With': 'nextrace', ...(opts.body !== undefined ? { 'Content-Type': 'application/json' } : {}) },
    body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
    credentials: 'same-origin',
  })
  if (res.status === 401 && !path.startsWith('/api/auth/login')) {
    unauthorizedListeners.forEach((f) => f())
  }
  const ct = res.headers.get('content-type') ?? ''
  const body = ct.includes('application/json') ? await res.json().catch(() => null) : await res.text()
  if (!res.ok) throw new ApiError(res.status, errorMessage(body, res.status))
  return body as T
}

export const get = <T = unknown>(path: string, params?: Record<string, unknown>) => api<T>(path, { params })
export const post = <T = unknown>(path: string, body: unknown = {}) => api<T>(path, { method: 'POST', body })
export const patch = <T = unknown>(path: string, body: unknown) => api<T>(path, { method: 'PATCH', body })
export const put = <T = unknown>(path: string, body: unknown) => api<T>(path, { method: 'PUT', body })
export const del = <T = unknown>(path: string, params?: Record<string, unknown>) => api<T>(path, { method: 'DELETE', params })

/** Trigger a file download for an authenticated export endpoint. */
export function download(path: string, params?: Record<string, unknown>) {
  const q = new URLSearchParams()
  for (const [k, v] of Object.entries(params ?? {})) if (v !== undefined && v !== null && v !== '') q.set(k, String(v))
  const a = document.createElement('a')
  a.href = path + (q.toString() ? `?${q}` : '')
  a.rel = 'noopener'
  document.body.appendChild(a)
  a.click()
  a.remove()
}

/** POST and read an NDJSON stream line by line. Abort with the returned controller. */
export function stream(path: string, body: unknown, onLine: (obj: Record<string, unknown>) => void): { done: Promise<void>; abort: () => void } {
  const ctl = new AbortController()
  const done = (async () => {
    const res = await fetch(path, {
      method: 'POST', signal: ctl.signal, credentials: 'same-origin',
      headers: { 'X-Requested-With': 'nextrace', 'Content-Type': 'application/json' }, body: JSON.stringify(body),
    })
    if (res.status === 401) unauthorizedListeners.forEach((f) => f())
    if (!res.ok || !res.body) {
      const b = await res.json().catch(() => null)
      throw new ApiError(res.status, errorMessage(b, res.status))
    }
    const reader = res.body.getReader()
    const dec = new TextDecoder()
    let buf = ''
    for (;;) {
      const { value, done: end } = await reader.read()
      if (end) break
      buf += dec.decode(value, { stream: true })
      let i
      while ((i = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, i).trim()
        buf = buf.slice(i + 1)
        if (line) { try { onLine(JSON.parse(line)) } catch { /* ignore partial line */ } }
      }
    }
    if (buf.trim()) { try { onLine(JSON.parse(buf)) } catch { /* ignore */ } }
  })()
  return { done: done.catch((e) => { if ((e as Error).name !== 'AbortError') throw e }), abort: () => ctl.abort() }
}
