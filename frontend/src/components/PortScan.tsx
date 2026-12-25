import { Ban, Loader2, Play, ShieldAlert } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { can, useAuth } from '../App'
import { Badge, DataTable, Empty, ErrorBox, Field, Loading, Mono, Note, Panel, useToast } from './ui'
import { get, post } from '../lib/api'
import { fmtAgo, fmtDuration, fmtMs, fmtTime } from '../lib/format'
import { useApi } from '../lib/hooks'

/* eslint-disable @typescript-eslint/no-explicit-any */
type R = any

export const svcLabel = (r: R) => [r.service, r.product, r.version].filter(Boolean).join(' ') || '—'

/** Port scan launcher. Scans run in the background worker; this only queues them. */
export function ScanForm({ initialTarget = '', onQueued, compact = false }: { initialTarget?: string; onQueued?: (scan: R) => void; compact?: boolean }) {
  const { user } = useAuth()
  const toast = useToast()
  const prof = useApi<R>('/api/portscans/profiles')
  const [target, setTarget] = useState(initialTarget)
  const [profile, setProfile] = useState('common')
  const [ports, setPorts] = useState('')
  const [svc, setSvc] = useState(true)
  const [os, setOs] = useState(false)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  if (!can(user, 'operator')) return <Note>Port scans need the operator role.</Note>
  const lim = prof.data?.limits
  const submit = async () => {
    setBusy(true); setErr(null)
    try {
      const s: R = await post('/api/portscans', { target: target.trim(), profile, ports: profile === 'custom' ? ports : null, service_detection: svc, os_detection: os })
      toast(`Scan of ${s.target} queued`); onQueued?.(s)
    } catch (e) { setErr((e as Error).message) } finally { setBusy(false) }
  }
  return (
    <div>
      <form className="flex flex-wrap items-end gap-2" onSubmit={(e) => { e.preventDefault(); if (!busy) submit() }}>
        {!compact && <Field label="Target IP"><input className="inp w-44 mono" value={target} onChange={(e) => setTarget(e.target.value)} placeholder="192.168.1.10" required /></Field>}
        <Field label="Profile">
          <select className="inp" value={profile} onChange={(e) => setProfile(e.target.value)}>
            {(prof.data?.profiles ?? [{ id: 'common', name: 'Common ports' }]).map((p: R) => (
              <option key={p.id} value={p.id} disabled={p.allowed === false}>{p.name}{p.ports ? ` (${p.ports})` : ''}{p.allowed === false ? ' – raise max ports in Settings' : ''}</option>
            ))}
          </select>
        </Field>
        {profile === 'custom' && <Field label="Ports"><input className="inp w-56 mono" value={ports} onChange={(e) => setPorts(e.target.value)} placeholder="22,80,443,8000-8100" required /></Field>}
        <label className="flex items-center gap-1.5 text-[12.5px] pb-1.5"><input type="checkbox" checked={svc} onChange={(e) => setSvc(e.target.checked)} />Service &amp; version detection</label>
        <label className="flex items-center gap-1.5 text-[12.5px] pb-1.5" title={lim?.os_detection_allowed ? '' : 'Disabled by an administrator in Settings › Port scanning'}>
          <input type="checkbox" checked={os} disabled={!lim?.os_detection_allowed} onChange={(e) => setOs(e.target.checked)} />OS detection (nmap)
        </label>
        <button className="btn btn-primary" type="submit" disabled={busy || (!compact && !target.trim())}>{busy ? <Loader2 size={13} className="animate-spin" /> : <Play size={13} />}Scan</button>
      </form>
      <ErrorBox error={err} />
      {lim && !compact && (
        <div className="text-[11.5px] text-faint mt-2">
          TCP connect scan only (no SYN, UDP or exploit probes) · up to {lim.concurrency} parallel connections, {lim.rate_per_s}/s, {lim.timeout_ms} ms timeout ·
          {lim.allow_unlisted_private ? ' any private address' : ' targets must be in an IPAM subnet'}{lim.allow_public ? ', public targets allowed' : ', public targets blocked'}
        </div>
      )}
    </div>
  )
}

export function ScanStatus({ s }: { s: R }) {
  if (s.status === 'running') return <span className="inline-flex items-center gap-2"><Badge status="running" label={`${s.phase ?? 'running'} ${Math.round(s.progress ?? 0)}%`} /></span>
  return <Badge status={s.status === 'completed' ? 'ok' : s.status} label={s.status} />
}

export function ScanDetail({ id, onClose }: { id: number; onClose?: () => void }) {
  const { user } = useAuth()
  const toast = useToast()
  const [s, setS] = useState<R | null>(null)
  const [err, setErr] = useState<string | null>(null)
  useEffect(() => {
    let stop = false
    let timer: ReturnType<typeof setTimeout>
    const load = async () => {
      try { const r: R = await get(`/api/portscans/${id}`); if (stop) return; setS(r); if (['queued', 'running'].includes(r.status)) timer = setTimeout(load, 1500) } catch (e) { if (!stop) setErr((e as Error).message) }
    }
    load()
    return () => { stop = true; clearTimeout(timer) }
  }, [id])
  if (err) return <ErrorBox error={err} />
  if (!s) return <Loading />
  const live = ['queued', 'running'].includes(s.status)
  return (
    <Panel title={<span className="flex items-center gap-2">Scan #{s.id} · <Mono>{s.target}</Mono> <ScanStatus s={s} /></span>}
      subtitle={`${s.profile} profile · ${s.total_ports ?? '?'} ports · by ${s.triggered_by ?? 'scheduler'} · ${fmtTime(s.created_at)}`}
      actions={<>
        {live && can(user, 'operator') && <button className="btn btn-sm" onClick={async () => { await post(`/api/portscans/${s.id}/cancel`); toast('Cancel requested') }}><Ban size={12} />Cancel</button>}
        {onClose && <button className="btn btn-sm" onClick={onClose}>Close</button>}
      </>}>
      {live && (
        <div className="mb-3">
          <div className="h-1.5 rounded bg-panel2 border border-line overflow-hidden"><div className="h-full bg-accent transition-all" style={{ width: `${s.progress ?? 0}%` }} /></div>
          <div className="text-[12px] text-muted mt-1">{s.phase ?? 'waiting for the worker'} · {s.scanned_ports ?? 0} / {s.total_ports ?? '?'} ports · {s.open_ports ?? 0} open so far</div>
        </div>
      )}
      {s.error && <ErrorBox error={s.error} />}
      {(s.warnings ?? []).map((w: string) => <Note key={w} tone="warn">{w}</Note>)}
      {!live && (
        <div className="grid grid-cols-2 sm:grid-cols-5 gap-2 mb-3 text-[12.5px]">
          <div><span className="text-muted">Open</span> <b className="tabular">{s.open_ports ?? 0}</b></div>
          <div><span className="text-muted">Closed</span> <b className="tabular">{s.closed_ports ?? 0}</b></div>
          <div><span className="text-muted">Filtered</span> <b className="tabular">{s.filtered_ports ?? 0}</b></div>
          <div><span className="text-muted">Duration</span> <b>{s.started_at && s.finished_at ? fmtDuration((new Date(s.finished_at).getTime() - new Date(s.started_at).getTime()) / 1000) : '—'}</b></div>
          <div><span className="text-muted">OS guess</span> <b>{s.summary?.os?.name ? `${s.summary.os.name} (${s.summary.os.accuracy}%)` : '—'}</b></div>
        </div>
      )}
      <DataTable rows={s.results ?? []} rowKey={(r: R) => r.id} maxHeight={420} columns={[
        { key: 'port', label: 'Port', className: 'tabular', render: (r: R) => `${r.port}/${r.protocol}` },
        { key: 'state', label: 'State', render: (r: R) => <Badge status={r.state} /> },
        { key: 'service', label: 'Service', render: (r: R) => <span className="inline-flex items-center gap-1">{r.risky && <ShieldAlert size={12} className="text-warn" aria-label={r.risky} />}{svcLabel(r)}</span> },
        { key: 'method', label: 'Detected by', render: (r: R) => <span className="text-muted">{r.method ?? '—'}</span> },
        { key: 'extra', label: 'Details', render: (r: R) => <span className="text-muted text-[12px] truncate block max-w-[360px]" title={r.extra?.banner ?? ''}>{r.extra?.http?.title ?? r.extra?.http?.server ?? r.extra?.banner ?? (r.extra?.tls ? `TLS · ${r.extra.tls.subject ?? ''} · ${r.extra.tls.days_left !== undefined ? Math.floor(r.extra.tls.days_left) + ' days left' : ''}` : '—')}</span> },
        { key: 'response_ms', label: 'Connect', className: 'tabular', render: (r: R) => fmtMs(r.response_ms) },
      ]} empty={live ? <div className="p-4 text-muted">Results appear when the scan finishes.</div> : <Empty title="No open ports">Every scanned port was closed or filtered.</Empty>} />
      {(s.changes ?? []).length > 0 && (
        <div className="mt-3"><div className="lbl">Changes compared with the previous scan</div>
          <ul className="text-[12.5px] space-y-0.5">{s.changes.map((c: R) => <li key={c.id}><Badge status={c.change === 'opened' || c.change === 'reopened' ? 'warning' : 'info'} label={c.change} /> port {c.port} {c.new_service ?? c.old_service ?? ''}{c.in_baseline ? '' : <span className="text-warn"> · not in baseline</span>}</li>)}</ul>
        </div>
      )}
    </Panel>
  )
}

export function ScanList({ target, deviceId, onOpen, refreshKey }: { target?: string; deviceId?: number; onOpen: (id: number) => void; refreshKey?: number }) {
  const d = useApi<R>('/api/portscans', { target, device_id: deviceId, page_size: 50 }, { interval: 5000, deps: [refreshKey] })
  return (
    <>
      <ErrorBox error={d.error} onRetry={d.reload} />
      {!d.data ? <Loading /> : (
        <DataTable rows={d.data.items} rowKey={(r: R) => r.id} onRowClick={(r: R) => onOpen(r.id)} maxHeight={420} columns={[
          { key: 'id', label: '#', className: 'tabular' },
          { key: 'target', label: 'Target', render: (r: R) => <span><Mono>{r.target}</Mono>{r.device_name && <span className="text-muted ml-1">{r.device_name}</span>}</span> },
          { key: 'profile', label: 'Profile' },
          { key: 'status', label: 'Status', render: (r: R) => <ScanStatus s={r} /> },
          { key: 'open_ports', label: 'Open', className: 'tabular', render: (r: R) => r.open_ports ?? '—' },
          { key: 'total_ports', label: 'Ports', className: 'tabular', render: (r: R) => r.total_ports ?? '—' },
          { key: 'triggered_by', label: 'By', render: (r: R) => r.triggered_by ?? 'schedule' },
          { key: 'created_at', label: 'Started', render: (r: R) => <span title={fmtTime(r.created_at)}>{fmtAgo(r.created_at)}</span> },
        ]} empty={<Empty title="No scans yet" />} />
      )}
    </>
  )
}

export function ServiceTable({ rows, ip, onBaseline, showHost = true }: { rows: R[]; ip?: string; onBaseline?: () => void; showHost?: boolean }) {
  const { user } = useAuth()
  const toast = useToast()
  const accept = async (host: string, ports: number[] | null) => {
    await post('/api/services/baseline', { ip: host, ports }); toast('Baseline updated'); onBaseline?.()
  }
  const op = can(user, 'operator')
  return (
    <>
      {ip && op && rows.some((r) => !r.baseline && r.state === 'open') && (
        <div className="p-2 border-b border-line flex items-center gap-2 text-[12.5px]"><span className="text-warn">Some open ports are not in the accepted baseline.</span>
          <button className="btn btn-sm" onClick={() => accept(ip, null)}>Accept current ports as baseline</button></div>
      )}
      <DataTable rows={rows} rowKey={(r: R) => r.id} maxHeight={520} clientSort columns={[
        ...(showHost ? [{ key: 'ip', label: 'Host', sortable: true, render: (r: R) => <span><Mono>{r.ip}</Mono>{r.device_name && (r.device_id ? <Link className="text-accent ml-1" to={`/devices/${r.device_id}`} onClick={(e) => e.stopPropagation()}>{r.device_name}</Link> : <span className="text-muted ml-1">{r.device_name}</span>)}</span> }] : []),
        { key: 'port', label: 'Port', sortable: true, className: 'tabular', render: (r: R) => `${r.port}/${r.protocol}` },
        { key: 'state', label: 'State', render: (r: R) => <Badge status={r.state} /> },
        { key: 'service', label: 'Service', sortable: true, render: (r: R) => <span className="inline-flex items-center gap-1">{r.risky && <ShieldAlert size={12} className="text-warn" aria-label={r.risky} />}{svcLabel(r)}</span> },
        { key: 'banner', label: 'Banner / title', render: (r: R) => <span className="text-muted text-[12px] truncate block max-w-[280px]" title={r.banner ?? ''}>{r.banner ?? '—'}</span> },
        { key: 'tls', label: 'TLS', render: (r: R) => r.tls?.not_after ? <Badge status={r.tls.days_left < 0 ? 'critical' : r.tls.days_left < 14 ? 'warning' : 'ok'} label={`${Math.floor(r.tls.days_left)} d`} /> : '—' },
        { key: 'baseline', label: 'Baseline', render: (r: R) => r.baseline ? <span className="text-muted">accepted</span> : op && r.state === 'open'
          ? <button className="btn btn-sm" onClick={() => accept(r.ip, [r.port])}>Accept</button> : <Badge status="warning" label="new" /> },
        { key: 'first_seen', label: 'First seen', sortable: true, render: (r: R) => <span title={fmtTime(r.first_seen)}>{fmtAgo(r.first_seen)}</span> },
        { key: 'last_seen', label: 'Last seen', sortable: true, render: (r: R) => fmtAgo(r.last_seen) },
      ]} empty={<Empty title="No services recorded">Run a port scan to inventory open ports and services.</Empty>} />
    </>
  )
}

export function ChangeTable({ rows }: { rows: R[] }) {
  return (
    <DataTable rows={rows} rowKey={(c: R) => c.id} maxHeight={520} columns={[
      { key: 'ts', label: 'Time', render: (c: R) => fmtTime(c.ts) },
      { key: 'ip', label: 'Host', render: (c: R) => <Mono>{c.ip}</Mono> },
      { key: 'port', label: 'Port', className: 'tabular', render: (c: R) => `${c.port}/${c.protocol}` },
      { key: 'change', label: 'Change', render: (c: R) => <Badge status={['opened', 'reopened'].includes(c.change) ? 'warning' : c.change === 'service_changed' ? 'info' : 'unknown'} label={c.change.replace('_', ' ')} /> },
      { key: 'svc', label: 'Service', render: (c: R) => c.old_service && c.new_service && c.old_service !== c.new_service ? `${c.old_service} → ${c.new_service}` : c.new_service ?? c.old_service ?? '—' },
      { key: 'in_baseline', label: 'Baseline', render: (c: R) => c.in_baseline ? 'yes' : <span className="text-warn">no</span> },
    ]} empty={<Empty title="No port changes in this period" />} />
  )
}

