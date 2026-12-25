import { AlertTriangle, ChevronDown, ChevronLeft, ChevronRight, ChevronUp, Inbox, Loader2, X } from 'lucide-react'
import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from 'react'

export function Panel({ title, actions, children, className = '', bodyClass = 'p-3', subtitle }: {
  title?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string; bodyClass?: string; subtitle?: ReactNode
}) {
  return (
    <section className={`bg-panel border border-line rounded-lg min-w-0 ${className}`}>
      {(title || actions) && (
        <header className="flex items-center justify-between gap-2 px-3 py-2 border-b border-line min-h-[38px]">
          <div className="min-w-0">
            <h2 className="text-[13px] font-semibold truncate">{title}</h2>
            {subtitle && <div className="text-[11.5px] text-muted truncate">{subtitle}</div>}
          </div>
          {actions && <div className="flex items-center gap-2 shrink-0">{actions}</div>}
        </header>
      )}
      <div className={bodyClass}>{children}</div>
    </section>
  )
}

export function PageHeader({ title, subtitle, actions }: { title: ReactNode; subtitle?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="flex flex-wrap items-end justify-between gap-3 mb-3">
      <div className="min-w-0">
        <h1 className="text-[17px] font-semibold">{title}</h1>
        {subtitle && <p className="text-muted text-[12.5px] mt-0.5">{subtitle}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  )
}

const STATUS_COLORS: Record<string, string> = {
  online: 'var(--ok)', up: 'var(--ok)', ok: 'var(--ok)', healthy: 'var(--ok)', completed: 'var(--ok)', sent: 'var(--ok)', open: 'var(--ok)', reachable: 'var(--ok)', running: 'var(--ok)',
  warning: 'var(--warn)', degraded: 'var(--warn)', acknowledged: 'var(--warn)', suspected: 'var(--warn)', 'partial visibility': 'var(--warn)', pending: 'var(--warn)', dormant: 'var(--warn)',
  offline: 'var(--crit)', down: 'var(--crit)', critical: 'var(--crit)', failed: 'var(--crit)', active: 'var(--crit)', confirmed: 'var(--crit)', closed: 'var(--crit)', exited: 'var(--crit)', lowerlayerdown: 'var(--crit)',
  reserved: 'var(--info)', info: 'var(--info)', queued: 'var(--info)', available: 'var(--muted)', inventory_only: 'var(--info)', 'inventory only': 'var(--info)',
  partial: 'var(--warn)', warn: 'var(--warn)', fail: 'var(--crit)', inferred: 'var(--muted)',
  unknown: 'var(--off)', disabled: 'var(--off)', cancelled: 'var(--off)', resolved: 'var(--off)', 'never scanned': 'var(--off)', notpresent: 'var(--off)',
}

export function statusColor(s: string | null | undefined) {
  return STATUS_COLORS[(s ?? 'unknown').toLowerCase()] ?? 'var(--off)'
}

export function StatusDot({ status, size = 8 }: { status: string | null | undefined; size?: number }) {
  return <span className="inline-block rounded-full shrink-0" style={{ width: size, height: size, background: statusColor(status) }} />
}

export function Badge({ status, label }: { status: string | null | undefined; label?: ReactNode }) {
  const c = statusColor(status)
  return (
    <span className="inline-flex items-center gap-1.5 rounded px-1.5 py-[1px] text-[11.5px] font-medium whitespace-nowrap"
      style={{ color: c, background: `color-mix(in srgb, ${c} 13%, transparent)` }}>
      <StatusDot status={status} size={6} />
      {label ?? (status ? status.charAt(0).toUpperCase() + status.slice(1) : 'Unknown')}
    </span>
  )
}

export function Tag({ children }: { children: ReactNode }) {
  return <span className="inline-block rounded bg-panel2 border border-line px-1.5 text-[11px] text-muted mr-1">{children}</span>
}

export function Stat({ label, value, sub, tone, onClick }: { label: ReactNode; value: ReactNode; sub?: ReactNode; tone?: string; onClick?: () => void }) {
  return (
    <div className={`px-3 py-2.5 min-w-0 ${onClick ? 'cursor-pointer hover:bg-hover' : ''}`} onClick={onClick}>
      <div className="text-[11.5px] text-muted truncate">{label}</div>
      <div className="text-[19px] font-semibold tabular leading-tight mt-0.5 truncate" style={tone ? { color: tone } : undefined}>{value}</div>
      {sub && <div className="text-[11.5px] text-faint truncate mt-0.5">{sub}</div>}
    </div>
  )
}

export function StatGrid({ children, cols = 'grid-cols-2 sm:grid-cols-3 lg:grid-cols-6' }: { children: ReactNode; cols?: string }) {
  return <div className={`grid ${cols} divide-x divide-line border border-line rounded-lg bg-panel overflow-hidden [&>*]:border-b [&>*]:border-line`}>{children}</div>
}

export function Loading({ label = 'Loading…' }: { label?: string }) {
  return (
    <div className="flex items-center gap-2 text-muted p-4">
      <Loader2 size={15} className="animate-spin" /> {label}
    </div>
  )
}

export function ErrorBox({ error, onRetry }: { error: string | null; onRetry?: () => void }) {
  if (!error) return null
  return (
    <div className="flex items-start gap-2 rounded-md border px-3 py-2 my-2 text-[12.5px]" style={{ borderColor: 'color-mix(in srgb, var(--crit) 40%, transparent)', background: 'color-mix(in srgb, var(--crit) 8%, transparent)' }}>
      <AlertTriangle size={15} className="mt-0.5 text-crit shrink-0" />
      <div className="flex-1 break-words">{error}</div>
      {onRetry && <button className="btn btn-sm" onClick={onRetry}>Retry</button>}
    </div>
  )
}

export function Empty({ title = 'No data', children }: { title?: string; children?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center text-center py-8 px-4 text-muted">
      <Inbox size={22} className="mb-2 text-faint" />
      <div className="font-medium text-fg/80">{title}</div>
      {children && <div className="text-[12px] mt-1 max-w-md">{children}</div>}
    </div>
  )
}

export function Note({ children, tone = 'info' }: { children: ReactNode; tone?: 'info' | 'warn' }) {
  const c = tone === 'warn' ? 'var(--warn)' : 'var(--info)'
  return (
    <div className="rounded-md border px-3 py-2 text-[12px] my-2" style={{ borderColor: `color-mix(in srgb, ${c} 35%, transparent)`, background: `color-mix(in srgb, ${c} 7%, transparent)` }}>
      {children}
    </div>
  )
}

export interface Column<T> {
  key: string
  label: ReactNode
  render?: (row: T) => ReactNode
  sortable?: boolean
  className?: string
  sortValue?: (row: T) => unknown
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function DataTable<T = any>({ columns, rows, rowKey, sort, onSort, onRowClick, empty, maxHeight, clientSort = false }: {
  columns: Column<T>[]
  rows: NoInfer<T>[]
  rowKey: (r: T, i: number) => string | number
  sort?: { key: string; order: 'asc' | 'desc' }
  onSort?: (s: { key: string; order: 'asc' | 'desc' }) => void
  onRowClick?: (r: T) => void
  empty?: ReactNode
  maxHeight?: number | string
  clientSort?: boolean
}) {
  const [localSort, setLocalSort] = useState<{ key: string; order: 'asc' | 'desc' } | undefined>(undefined)
  const s = clientSort ? localSort : sort
  let data = rows
  if (clientSort && localSort) {
    const col = columns.find((c) => c.key === localSort.key)
    const val = (r: T) => (col?.sortValue ? col.sortValue(r) : (r as Record<string, unknown>)[localSort.key])
    data = [...rows].sort((a, b) => {
      const va = val(a) as never
      const vb = val(b) as never
      if (va === vb) return 0
      if (va === null || va === undefined) return 1
      if (vb === null || vb === undefined) return -1
      const r = typeof va === 'number' && typeof vb === 'number' ? va - vb : String(va).localeCompare(String(vb), undefined, { numeric: true })
      return localSort.order === 'asc' ? r : -r
    })
  }
  const click = (c: Column<T>) => {
    if (!c.sortable) return
    const next = { key: c.key, order: (s?.key === c.key && s.order === 'asc' ? 'desc' : 'asc') as 'asc' | 'desc' }
    if (clientSort) setLocalSort(next)
    else onSort?.(next)
  }
  return (
    <div className="overflow-auto" style={maxHeight ? { maxHeight } : undefined}>
      <table className="dt">
        <thead>
          <tr>
            {columns.map((c) => (
              <th key={c.key} className={`${c.sortable ? 'cursor-pointer select-none hover:text-fg' : ''} ${c.className ?? ''}`} onClick={() => click(c)}>
                <span className="inline-flex items-center gap-1">
                  {c.label}
                  {s?.key === c.key && (s.order === 'asc' ? <ChevronUp size={12} /> : <ChevronDown size={12} />)}
                </span>
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {data.map((r, i) => (
            <tr key={rowKey(r, i)} className={onRowClick ? 'cursor-pointer' : ''} onClick={() => onRowClick?.(r)}>
              {columns.map((c) => (
                <td key={c.key} className={c.className}>{c.render ? c.render(r) : String((r as Record<string, unknown>)[c.key] ?? '—')}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
      {data.length === 0 && (empty ?? <Empty />)}
    </div>
  )
}

export function Pagination({ page, pageSize, total, onPage }: { page: number; pageSize: number; total: number; onPage: (p: number) => void }) {
  const pages = Math.max(1, Math.ceil(total / pageSize))
  return (
    <div className="flex items-center justify-between px-3 py-2 border-t border-line text-muted text-[12px]">
      <span className="tabular">{total === 0 ? '0 results' : `${(page - 1) * pageSize + 1}–${Math.min(total, page * pageSize)} of ${total.toLocaleString()}`}</span>
      <div className="flex items-center gap-1">
        <button className="btn btn-sm" disabled={page <= 1} onClick={() => onPage(page - 1)} aria-label="Previous page"><ChevronLeft size={14} /></button>
        <span className="px-2 tabular">{page} / {pages}</span>
        <button className="btn btn-sm" disabled={page >= pages} onClick={() => onPage(page + 1)} aria-label="Next page"><ChevronRight size={14} /></button>
      </div>
    </div>
  )
}

export function Modal({ title, onClose, children, footer, width = 560 }: { title: ReactNode; onClose: () => void; children: ReactNode; footer?: ReactNode; width?: number }) {
  useEffect(() => {
    const k = (e: KeyboardEvent) => e.key === 'Escape' && onClose()
    window.addEventListener('keydown', k)
    return () => window.removeEventListener('keydown', k)
  }, [onClose])
  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center bg-black/50 p-4 overflow-y-auto" onMouseDown={onClose}>
      <div className="bg-panel border border-line rounded-lg w-full mt-[6vh] shadow-xl" style={{ maxWidth: width }} onMouseDown={(e) => e.stopPropagation()} role="dialog" aria-modal="true">
        <div className="flex items-center justify-between px-4 py-2.5 border-b border-line">
          <h3 className="font-semibold">{title}</h3>
          <button className="text-muted hover:text-fg" onClick={onClose} aria-label="Close"><X size={16} /></button>
        </div>
        <div className="p-4">{children}</div>
        {footer && <div className="flex justify-end gap-2 px-4 py-2.5 border-t border-line">{footer}</div>}
      </div>
    </div>
  )
}

export function Confirm({ title, message, confirmLabel = 'Confirm', danger, onConfirm, onClose }: {
  title: string; message: ReactNode; confirmLabel?: string; danger?: boolean; onConfirm: () => Promise<void> | void; onClose: () => void
}) {
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  return (
    <Modal title={title} onClose={onClose} width={440} footer={
      <>
        <button className="btn" onClick={onClose}>Cancel</button>
        <button className={`btn ${danger ? 'btn-danger' : 'btn-primary'}`} disabled={busy} onClick={async () => {
          setBusy(true)
          try { await onConfirm(); onClose() } catch (e) { setErr((e as Error).message) } finally { setBusy(false) }
        }}>{busy && <Loader2 size={13} className="animate-spin" />}{confirmLabel}</button>
      </>
    }>
      <div className="text-[13px]">{message}</div>
      <ErrorBox error={err} />
    </Modal>
  )
}

export function Tabs({ tabs, value, onChange }: { tabs: { id: string; label: ReactNode }[]; value: string; onChange: (id: string) => void }) {
  return (
    <div className="flex gap-0.5 border-b border-line mb-3 overflow-x-auto">
      {tabs.map((t) => (
        <button key={t.id} onClick={() => onChange(t.id)}
          className={`px-3 py-1.5 -mb-px border-b-2 whitespace-nowrap ${value === t.id ? 'border-accent text-fg font-medium' : 'border-transparent text-muted hover:text-fg'}`}>
          {t.label}
        </button>
      ))}
    </div>
  )
}

export function Field({ label, children, hint, className = '' }: { label: ReactNode; children: ReactNode; hint?: ReactNode; className?: string }) {
  return (
    <label className={`block ${className}`}>
      <span className="lbl">{label}</span>
      {children}
      {hint && <span className="block text-[11px] text-faint mt-0.5">{hint}</span>}
    </label>
  )
}

export function KV({ items, cols = 2 }: { items: [ReactNode, ReactNode][]; cols?: number }) {
  return (
    <dl className="grid gap-x-6 gap-y-1.5" style={{ gridTemplateColumns: `repeat(${cols}, minmax(0, 1fr))` }}>
      {items.map(([k, v], i) => (
        <div key={i} className="flex justify-between gap-3 min-w-0 border-b border-line/60 py-1">
          <dt className="text-muted shrink-0">{k}</dt>
          <dd className="text-right truncate min-w-0" title={typeof v === 'string' ? v : undefined}>{v ?? '—'}</dd>
        </div>
      ))}
    </dl>
  )
}

export function Meter({ value, max = 100, warn = 75, crit = 90 }: { value: number | null | undefined; max?: number; warn?: number; crit?: number }) {
  const pct = value === null || value === undefined ? 0 : Math.min(100, (100 * value) / max)
  const c = pct >= crit ? 'var(--crit)' : pct >= warn ? 'var(--warn)' : 'var(--ok)'
  return (
    <div className="h-1.5 rounded bg-panel2 border border-line overflow-hidden w-full">
      <div className="h-full rounded" style={{ width: `${pct}%`, background: c }} />
    </div>
  )
}

// ---------------------------------------------------------------- toasts
type Toast = { id: number; text: string; tone: 'ok' | 'error' }
const ToastCtx = createContext<(text: string, tone?: 'ok' | 'error') => void>(() => {})
export const useToast = () => useContext(ToastCtx)

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([])
  const push = useCallback((text: string, tone: 'ok' | 'error' = 'ok') => {
    const id = Date.now() + Math.random()
    setToasts((t) => [...t, { id, text, tone }])
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), 4500)
  }, [])
  return (
    <ToastCtx.Provider value={push}>
      {children}
      <div className="fixed bottom-4 right-4 z-[60] flex flex-col gap-2 max-w-sm">
        {toasts.map((t) => (
          <div key={t.id} className="bg-panel border border-line rounded-md px-3 py-2 shadow-lg text-[12.5px] border-l-4"
            style={{ borderLeftColor: t.tone === 'ok' ? 'var(--ok)' : 'var(--crit)' }}>{t.text}</div>
        ))}
      </div>
    </ToastCtx.Provider>
  )
}

export function Mono({ children }: { children: ReactNode }) {
  return <span className="mono">{children ?? '—'}</span>
}
