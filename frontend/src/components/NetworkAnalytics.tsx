import { Download } from 'lucide-react'
import { useState } from 'react'
import { TimeChart } from './charts'
import { rangeBounds, rangeParams, TimeRangePicker, type RangeState } from './TimeRange'
import { DataTable, Empty, ErrorBox, Loading, Meter, Mono, Panel } from './ui'
import { downloadBlob, fmtMs, fmtPct, typeLabel } from '../lib/format'
import { useApi } from '../lib/hooks'

/* eslint-disable @typescript-eslint/no-explicit-any */
type R = any

function toCsv(rows: R[]): string {
  if (!rows.length) return ''
  const cols = Object.keys(rows[0])
  const esc = (v: unknown) => { const s = v === null || v === undefined ? '' : String(v); return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s }
  return [cols.join(','), ...rows.map((r) => cols.map((c) => esc(r[c])).join(','))].join('\n')
}
const csvBtn = (name: string, rows: R[]) => <button className="btn btn-sm" disabled={!rows?.length} onClick={() => downloadBlob(`nextrace-${name}-${new Date().toISOString().slice(0, 10)}.csv`, toCsv(rows), 'text/csv')}><Download size={12} />CSV</button>

/** Horizontal magnitude bars: one hue, value labels in text colour. */
function Bars({ rows, label = (k: string) => k }: { rows: { key: string; count: number }[]; label?: (k: string) => string }) {
  if (!rows?.length) return <Empty title="No data" />
  const max = Math.max(...rows.map((r) => r.count)) || 1
  return (
    <div className="space-y-1.5">
      {rows.map((r) => (
        <div key={r.key} className="grid grid-cols-[minmax(0,160px)_1fr_40px] items-center gap-2 text-[12.5px]" title={`${label(r.key)}: ${r.count}`}>
          <span className="truncate">{label(r.key)}</span>
          <div className="h-3 rounded-r" style={{ width: `${Math.max(2, (100 * r.count) / max)}%`, background: 'var(--s1)', borderRadius: '0 4px 4px 0' }} />
          <span className="tabular text-right">{r.count}</span>
        </div>
      ))}
    </div>
  )
}

const FAMILY: Record<string, string> = {
  device_discovered: 'Devices', device_disappeared: 'Devices', neighbor_new: 'Devices', mac_changed: 'Address changes', neighbor_mac_changed: 'Address changes',
  ip_changed: 'Address changes', ip_conflict: 'Address changes', port_opened: 'Ports & services', port_closed: 'Ports & services', service_changed: 'Ports & services',
  snmp_unavailable: 'Service failures', dns_failure: 'Service failures',
}
const FAM_ORDER: [string, string][] = [['Devices', '--s1'], ['Address changes', '--s2'], ['Ports & services', '--s3'], ['Service failures', '--s4']]

export function NetworkAnalytics() {
  const [range, setRange] = useState<RangeState>({ preset: '7d' })
  const d = useApi<R>('/api/analytics/network', rangeParams(range), { interval: 120000 })
  const x = d.data
  const bucketTs = x ? [...new Set<number>(x.security.events.map((e: R) => new Date(e.ts).getTime()))].sort((a, b) => a - b) : []
  const series = FAM_ORDER.map(([fam, color]) => ({
    name: fam, color, type: 'bar' as const, stack: 'e',
    data: bucketTs.map((t) => [t, x.security.events.filter((e: R) => new Date(e.ts).getTime() === t && (FAMILY[e.type] ?? 'Devices') === fam).reduce((a: number, e: R) => a + e.count, 0)] as [number, number]),
  }))
  return (
    <div className="space-y-3">
      <div className="flex justify-end"><TimeRangePicker value={range} onChange={setRange} /></div>
      <ErrorBox error={d.error} onRetry={d.reload} />
      {!x ? <Loading /> : (
        <div className="grid grid-cols-1 lg:grid-cols-2 xl:grid-cols-3 gap-3">
          <Panel title="Devices by type" actions={csvBtn('devices-by-type', x.inventory.by_type)}><Bars rows={x.inventory.by_type} label={typeLabel} /></Panel>
          <Panel title="Devices by operating system" actions={csvBtn('devices-by-os', x.inventory.by_os)}><Bars rows={x.inventory.by_os} /></Panel>
          <Panel title="Devices by vendor" actions={csvBtn('devices-by-vendor', x.inventory.by_vendor)}><Bars rows={x.inventory.by_vendor.slice(0, 12)} /></Panel>
          <Panel title="Discovered addresses by type" actions={csvBtn('addresses-by-type', x.inventory.addresses_by_type)}><Bars rows={x.inventory.addresses_by_type} label={typeLabel} /></Panel>
          <Panel title="Classification confidence" subtitle="Devices below 60% stay Unknown"><Bars rows={x.inventory.classification_confidence} /></Panel>
          <Panel title="Open services" subtitle={`${x.security.open_alerts} open security alerts`} actions={csvBtn('open-services', x.security.open_services)}><Bars rows={x.security.open_services.slice(0, 12)} /></Panel>
          <Panel title="Security & change events" className="lg:col-span-2 xl:col-span-3" subtitle={`Grouped into four families · ${Math.round(x.security.bucket_s / 60)} min buckets`} actions={csvBtn('security-events', x.security.events)}>
            {bucketTs.length === 0 ? <Empty title="No security events in this range" /> : <TimeChart height={220} zoom={false} legend series={series} start={rangeBounds(range)[0]} end={rangeBounds(range)[1]} />}
          </Panel>
          <Panel title="IPAM utilization" className="lg:col-span-2" bodyClass="" actions={csvBtn('ipam-utilization', x.ipam)}>
            <DataTable rows={x.ipam} rowKey={(s: R) => s.cidr} columns={[
              { key: 'cidr', label: 'Subnet', render: (s: R) => <span><Mono>{s.cidr}</Mono> <span className="text-muted">{s.name}</span></span> },
              { key: 'used', label: 'Used', className: 'tabular', render: (s: R) => `${s.used} / ${s.usable_capacity}` },
              { key: 'online', label: 'Online', className: 'tabular' }, { key: 'static', label: 'Static / DHCP', className: 'tabular', render: (s: R) => `${s.static} / ${s.dhcp}` },
              { key: 'utilization_pct', label: 'Utilization', render: (s: R) => <div className="w-28"><div className="text-[11.5px] tabular">{fmtPct(s.utilization_pct, 1)}</div><Meter value={s.utilization_pct} /></div> },
            ]} empty={<Empty title="No subnets" />} />
          </Panel>
          <Panel title="DNS servers" bodyClass="" actions={csvBtn('dns-performance', x.performance.dns)}>
            <DataTable rows={x.performance.dns} rowKey={(r: R) => r.server} columns={[
              { key: 'server', label: 'Server', render: (r: R) => <Mono>{r.server}</Mono> }, { key: 'avg_ms', label: 'Avg', className: 'tabular', render: (r: R) => fmtMs(r.avg_ms, 1) },
              { key: 'availability_pct', label: 'Available', className: 'tabular', render: (r: R) => fmtPct(r.availability_pct, 2) },
            ]} empty={<Empty title="No DNS servers monitored" />} />
          </Panel>
          <Panel title="Device latency" className="lg:col-span-2 xl:col-span-3" bodyClass="" actions={csvBtn('device-latency', x.performance.latency)}>
            <DataTable rows={x.performance.latency} rowKey={(r: R) => r.device} clientSort maxHeight={400} columns={[
              { key: 'device', label: 'Device', sortable: true }, { key: 'avg_ms', label: 'Avg latency', sortable: true, className: 'tabular', render: (r: R) => fmtMs(r.avg_ms, 2) },
              { key: 'max_ms', label: 'Worst', sortable: true, className: 'tabular', render: (r: R) => fmtMs(r.max_ms, 1) },
              { key: 'avg_loss_pct', label: 'Avg loss', sortable: true, className: 'tabular', render: (r: R) => fmtPct(r.avg_loss_pct, 2) },
            ]} empty={<Empty title="No heartbeat samples in this range" />} />
          </Panel>
        </div>
      )}
    </div>
  )
}
