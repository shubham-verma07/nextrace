import { Download, FileJson } from 'lucide-react'
import { useState } from 'react'
import { rangeParams, TimeRangePicker, type RangeState } from '../components/TimeRange'
import { DataTable, Empty, ErrorBox, Loading, PageHeader, Panel } from '../components/ui'
import { download } from '../lib/api'
import { fmtDuration, fmtTime } from '../lib/format'
import { useApi } from '../lib/hooks'

/* eslint-disable @typescript-eslint/no-explicit-any */
type R = any

const DESCRIPTIONS: Record<string, string> = {
  devices: 'All devices with type, vendor, status and monitoring settings', 'ip-inventory': 'Every tracked IP with status, MAC, hostname and source',
  subnets: 'Capacity and utilization per subnet', conflicts: 'Suspected and confirmed IP conflicts', availability: 'Availability, downtime and latency per device for the period',
  uptime: 'Current up/down state and time since last change', gateway: 'Gateway latency, loss and availability', switches: 'SNMP switch and router health',
  interfaces: 'Per-interface throughput, utilization, errors and drops', traffic: 'Traffic totals per interface', bandwidth: 'Peak and average utilization per interface',
  system: 'Monitoring host CPU, memory, disk and network', outages: 'Every outage with start, end and duration', events: 'Network events in the period', alerts: 'Alerts raised in the period',
}

const fmtCell = (v: unknown, key = '') => {
  if (v === null || v === undefined) return '—'
  if (typeof v === 'number' && /(_s|_seconds)$/.test(key)) return fmtDuration(v)
  if (typeof v === 'number' && /_pct$/.test(key)) return `${v.toFixed(3).replace(/\.?0+$/, '')}%`
  if (typeof v === 'number') return Number.isInteger(v) ? v.toLocaleString() : v.toFixed(3)
  if (typeof v === 'string' && /^\d{4}-\d\d-\d\dT/.test(v)) return fmtTime(v)
  if (typeof v === 'object') return JSON.stringify(v)
  return String(v)
}

export default function Reports() {
  const list = useApi<R[]>('/api/reports')
  const [kind, setKind] = useState('availability')
  const [range, setRange] = useState<RangeState>({ preset: '7d' })
  const params = rangeParams(range)
  const p = useApi<R>(`/api/reports/${kind}`, { ...params, format: 'preview' })
  const cols = p.data?.items?.length ? Object.keys(p.data.items[0]) : []
  return (
    <div className="space-y-3">
      <PageHeader title="Reports" subtitle="Generated on demand from stored data. Download as CSV or JSON." actions={<TimeRangePicker value={range} onChange={setRange} />} />
      <div className="grid grid-cols-1 lg:grid-cols-[260px_1fr] gap-3">
        <Panel bodyClass="py-1" title="Report">
          {(list.data ?? []).map((r) => (
            <button key={r.id} onClick={() => setKind(r.id)} className={`block w-full text-left px-3 py-1.5 rounded ${kind === r.id ? 'bg-accentsoft text-accent font-medium' : 'hover:bg-hover'}`}>{r.name}</button>
          ))}
        </Panel>
        <Panel bodyClass="" title={p.data?.name ?? kind} subtitle={DESCRIPTIONS[kind]} actions={<div className="flex gap-1">
          <button className="btn btn-sm" onClick={() => download(`/api/reports/${kind}`, { ...params, format: 'csv' })}><Download size={12} />CSV</button>
          <button className="btn btn-sm" onClick={() => download(`/api/reports/${kind}`, { ...params, format: 'json' })}><FileJson size={12} />JSON</button>
        </div>}>
          <ErrorBox error={p.error} />
          {p.loading && !p.data ? <Loading /> : p.data && (
            <>
              <div className="px-3 py-2 text-[12px] text-muted border-b border-line">{p.data.rows} rows · {fmtTime(p.data.start)} – {fmtTime(p.data.end)}{p.data.rows > 200 ? ' · preview shows the first 200' : ''}</div>
              <DataTable rows={p.data.items} rowKey={(_r, i) => i} maxHeight={620} columns={cols.map((c) => ({ key: c, label: c.replace(/_/g, ' '), render: (r: R) => <span className="whitespace-nowrap">{fmtCell(r[c], c)}</span> }))} empty={<Empty title="No rows for this period" />} />
            </>
          )}
        </Panel>
      </div>
    </div>
  )
}
