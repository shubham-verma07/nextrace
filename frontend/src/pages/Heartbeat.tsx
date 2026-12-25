import { useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { HeartbeatHistory } from '../components/HeartbeatChart'
import { rangeParams, TimeRangePicker, type RangeState } from '../components/TimeRange'
import { Badge, DataTable, Empty, ErrorBox, Loading, Mono, PageHeader, Panel, Stat, StatGrid, type Column } from '../components/ui'
import { fmtAgo, fmtDuration, fmtMs, fmtPct, fmtTime, typeLabel } from '../lib/format'
import { useApi } from '../lib/hooks'

/* eslint-disable @typescript-eslint/no-explicit-any */
type R = any

export default function Heartbeat() {
  const [range, setRange] = useState<RangeState>({ preset: '24h' })
  const [sp, setSp] = useSearchParams()
  const live = range.preset !== 'custom'
  const d = useApi<R>('/api/heartbeat/overview', rangeParams(range), { interval: live ? 15000 : undefined })
  const devices: R[] = d.data?.devices ?? []
  const selected = Number(sp.get('device')) || null
  const sel = devices.find((x) => x.id === selected)
  const mon = devices.filter((x) => x.monitor_enabled)
  const cols: Column<R>[] = [
    { key: 'status', label: 'Status', sortable: true, render: (r) => <Badge status={r.status} /> },
    { key: 'name', label: 'Device', sortable: true, render: (r) => <span className="font-medium">{r.name}</span> },
    { key: 'ip', label: 'IP', sortable: true, render: (r) => <Mono>{r.ip}</Mono>, sortValue: (r) => r.ip.split('.').map((x: string) => x.padStart(3, '0')).join('.') },
    { key: 'device_type', label: 'Type', sortable: true, render: (r) => typeLabel(r.device_type) },
    { key: 'method', label: 'Method', render: (r) => r.monitor_enabled ? `${r.method.toUpperCase()} / ${r.interval_s}s` : <span className="text-faint">disabled</span> },
    { key: 'last_latency_ms', label: 'Response', sortable: true, className: 'tabular', render: (r) => fmtMs(r.last_latency_ms) },
    { key: 'min_ms', label: 'Min', className: 'tabular', render: (r) => fmtMs(r.min_ms) },
    { key: 'avg_ms', label: 'Avg', sortable: true, className: 'tabular', render: (r) => fmtMs(r.avg_ms) },
    { key: 'max_ms', label: 'Max', className: 'tabular', render: (r) => fmtMs(r.max_ms) },
    { key: 'avg_loss_pct', label: 'Loss', sortable: true, className: 'tabular', render: (r) => fmtPct(r.avg_loss_pct) },
    { key: 'availability_pct', label: 'Availability', sortable: true, className: 'tabular', render: (r) => <span style={{ color: r.availability_pct !== null && r.availability_pct < 99 ? 'var(--warn)' : undefined }}>{fmtPct(r.availability_pct, 3)}</span> },
    { key: 'downtime_s', label: 'Downtime (range)', sortable: true, className: 'tabular', render: (r) => fmtDuration(r.downtime_s) },
    { key: 'total_downtime_s', label: 'Total downtime', sortable: true, className: 'tabular', render: (r) => fmtDuration(r.total_downtime_s) },
    { key: 'last_success', label: 'Last success', sortable: true, render: (r) => <span title={fmtTime(r.last_success)}>{fmtAgo(r.last_success)}</span> },
    { key: 'last_failure', label: 'Last failure', render: (r) => <span title={r.last_error ?? ''}>{r.last_failure ? fmtAgo(r.last_failure) : '—'}</span> },
    { key: 'last_downtime', label: 'Last downtime', render: (r) => r.last_downtime ? fmtTime(r.last_downtime.start) : '—' },
    { key: 'monitoring_since', label: 'Monitoring since', render: (r) => fmtTime(r.monitoring_since, false) },
  ]
  return (
    <div className="space-y-3">
      <PageHeader title="Device Heartbeat & Availability" subtitle="ICMP, TCP, HTTP and HTTPS checks. Availability counts only valid samples; monitoring errors and gaps are reported separately." actions={<TimeRangePicker value={range} onChange={setRange} />} />
      <ErrorBox error={d.error} onRetry={d.reload} />
      <StatGrid cols="grid-cols-2 sm:grid-cols-5">
        <Stat label="Monitored" value={mon.length} sub={`${devices.length - mon.length} disabled`} />
        <Stat label="Online" value={mon.filter((x) => x.status === 'online').length} tone="var(--ok)" />
        <Stat label="Warning" value={mon.filter((x) => x.status === 'warning').length} tone="var(--warn)" />
        <Stat label="Offline" value={mon.filter((x) => x.status === 'offline').length} tone="var(--crit)" />
        <Stat label="Unknown" value={mon.filter((x) => x.status === 'unknown').length} />
      </StatGrid>
      <Panel bodyClass="" title="Monitored devices" subtitle="Click a device to open its interactive history">
        {d.loading && !d.data ? <Loading /> : (
          <DataTable columns={cols} rows={devices} rowKey={(r) => r.id} clientSort onRowClick={(r) => setSp({ device: String(r.id) })} maxHeight={420}
            empty={<Empty title="No devices">Add devices to start heartbeat monitoring.</Empty>} />
        )}
      </Panel>
      {sel && (
        <Panel title={<span className="flex items-center gap-2">{sel.name} <Mono>{sel.ip}</Mono> <Badge status={sel.status} /></span>}
          actions={<Link className="btn btn-sm" to={`/devices/${sel.id}`}>Device details</Link>}>
          <HeartbeatHistory deviceId={sel.id} range={range} />
        </Panel>
      )}
    </div>
  )
}
