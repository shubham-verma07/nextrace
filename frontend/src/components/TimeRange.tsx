import { ChevronLeft, ChevronRight, Radio, ZoomIn, ZoomOut } from 'lucide-react'
import { useState } from 'react'

export const PRESETS: [string, string, number][] = [
  ['15m', '15m', 900], ['30m', '30m', 1800], ['1h', '1h', 3600], ['3h', '3h', 10800], ['6h', '6h', 21600], ['12h', '12h', 43200],
  ['24h', '24h', 86400], ['48h', '48h', 172800], ['7d', '7d', 604800], ['30d', '30d', 2592000],
]

export interface RangeState {
  preset: string // preset id or 'custom'
  start?: number // ms (custom only)
  end?: number
}

export function rangeParams(r: RangeState): Record<string, string> {
  if (r.preset !== 'custom' || r.start === undefined) return { range: r.preset }
  return { range: 'custom', start: new Date(r.start).toISOString(), end: new Date(r.end ?? Date.now()).toISOString() }
}

export function rangeBounds(r: RangeState): [number, number] {
  if (r.preset === 'custom' && r.start !== undefined) return [r.start, r.end ?? Date.now()]
  const secs = PRESETS.find((p) => p[0] === r.preset)?.[2] ?? 3600
  const now = Date.now()
  return [now - secs * 1000, now]
}

const toLocal = (ms: number) => {
  const d = new Date(ms)
  const p = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`
}

export function TimeRangePicker({ value, onChange, presets }: { value: RangeState; onChange: (r: RangeState) => void; presets?: string[] }) {
  const [custom, setCustom] = useState(false)
  const [b0, b1] = rangeBounds(value)
  const span = b1 - b0
  const list = PRESETS.filter((p) => !presets || presets.includes(p[0]))
  const live = value.preset !== 'custom'

  const shift = (dir: number) => {
    let s = b0 + dir * span * 0.5
    let e = b1 + dir * span * 0.5
    if (e > Date.now()) {
      e = Date.now()
      s = e - span
    }
    onChange({ preset: 'custom', start: s, end: e })
  }
  const zoom = (f: number) => {
    const c = (b0 + b1) / 2
    const ns = Math.max(60_000, span * f)
    let e = c + ns / 2
    if (e > Date.now()) e = Date.now()
    onChange({ preset: 'custom', start: e - ns, end: e })
  }

  return (
    <div className="flex flex-wrap items-center gap-1.5">
      <div className="flex rounded-md border border-line overflow-hidden">
        {list.map(([id, label]) => (
          <button key={id} onClick={() => { setCustom(false); onChange({ preset: id }) }}
            className={`px-2 py-1 text-[12px] border-r border-line last:border-r-0 ${value.preset === id ? 'bg-accentsoft text-accent font-medium' : 'bg-panel2 text-muted hover:text-fg'}`}>
            {label}
          </button>
        ))}
        <button onClick={() => setCustom(!custom)} className={`px-2 py-1 text-[12px] ${value.preset === 'custom' ? 'bg-accentsoft text-accent font-medium' : 'bg-panel2 text-muted hover:text-fg'}`}>Custom</button>
      </div>
      <button className="btn btn-sm" title="Earlier" onClick={() => shift(-1)} aria-label="Scroll back in time"><ChevronLeft size={14} /></button>
      <button className="btn btn-sm" title="Later" onClick={() => shift(1)} disabled={live} aria-label="Scroll forward in time"><ChevronRight size={14} /></button>
      <button className="btn btn-sm" title="Zoom in" onClick={() => zoom(0.5)} aria-label="Zoom in"><ZoomIn size={14} /></button>
      <button className="btn btn-sm" title="Zoom out" onClick={() => zoom(2)} aria-label="Zoom out"><ZoomOut size={14} /></button>
      <button className={`btn btn-sm ${live ? 'text-ok' : ''}`} title="Latest / live" onClick={() => onChange({ preset: live ? value.preset : '1h' })}>
        <Radio size={13} /> {live ? 'Live' : 'Go live'}
      </button>
      {custom && (
        <div className="flex items-center gap-1.5 w-full sm:w-auto">
          <input type="datetime-local" className="inp" defaultValue={toLocal(b0)} id="tr-start" />
          <span className="text-muted">→</span>
          <input type="datetime-local" className="inp" defaultValue={toLocal(b1)} id="tr-end" />
          <button className="btn btn-sm btn-primary" onClick={() => {
            const s = new Date((document.getElementById('tr-start') as HTMLInputElement).value).getTime()
            const e = new Date((document.getElementById('tr-end') as HTMLInputElement).value).getTime()
            if (s && e && s < e) onChange({ preset: 'custom', start: s, end: e })
          }}>Apply</button>
        </div>
      )}
    </div>
  )
}
