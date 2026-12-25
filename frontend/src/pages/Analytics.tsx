import { useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { TimeChart, type Series } from '../components/charts'
import { rangeParams, TimeRangePicker, type RangeState } from '../components/TimeRange'
import { Badge, DataTable, Empty, ErrorBox, Loading, Mono, PageHeader, Panel, Stat, StatGrid } from '../components/ui'
import { fmtBps, fmtBytes, fmtDuration, fmtMs, fmtNum, fmtPct, fmtTime } from '../lib/format'
import { useApi, useLocalState } from '../lib/hooks'
import { TrafficCharts } from './Bandwidth'
import { NetworkAnalytics } from '../components/NetworkAnalytics'
import { Tabs } from '../components/ui'

/* eslint-disable @typescript-eslint/no-explicit-any */
type R = any
const ts = (p: R) => new Date(p.ts).getTime()
const pctAxis = (v: number) => `${v.toFixed(0)}%`
const msAxis = (v: number) => `${v.toFixed(0)} ms`

function OverviewAnalytics() {
  const [range, setRange] = useState<RangeState>({ preset: '24h' })
  const live = range.preset !== 'custom'
  const d = useApi<R>('/api/analytics/overview', rangeParams(range), { interval: live ? 60000 : undefined })
  const x = d.data
  const start = x ? new Date(x.start).getTime() : undefined
  const end = x ? new Date(x.end).getTime() : undefined
  const charts = useMemo(() => {
    if (!x) return null
    return {
      latency: [{ name: 'Average latency', color: '--s1', data: x.latency.map((p: R) => [ts(p), p.avg_ms]) }, { name: 'Worst latency', color: '--s3', dashed: true, data: x.latency.map((p: R) => [ts(p), p.max_ms]) }] as Series[],
      loss: [{ name: 'Packet loss', color: '--s8', area: true, data: x.latency.map((p: R) => [ts(p), p.loss_pct]) }] as Series[],
      checks: [{ name: 'Successful', color: '--ok', type: 'bar', stack: 'c', data: x.latency.map((p: R) => [ts(p), p.up]) }, { name: 'Failed', color: '--crit', type: 'bar', stack: 'c', data: x.latency.map((p: R) => [ts(p), p.down]) }, { name: 'Monitoring errors', color: '--off', type: 'bar', stack: 'c', data: x.latency.map((p: R) => [ts(p), p.errors]) }] as Series[],
      traffic: [{ name: 'Receive', color: '--s1', area: true, data: x.traffic.map((p: R) => [ts(p), p.rx_bps]) }, { name: 'Transmit', color: '--s3', area: true, data: x.traffic.map((p: R) => [ts(p), p.tx_bps]) }] as Series[],
      system: [{ name: 'CPU', color: '--s1', data: x.system.map((p: R) => [ts(p), p.cpu_pct]) }, { name: 'Memory', color: '--s2', data: x.system.map((p: R) => [ts(p), p.mem_pct]) }, { name: 'Disk', color: '--s3', data: x.system.map((p: R) => [ts(p), p.disk_pct]) }] as Series[],
      outages: [{ name: 'Outages started', color: '--s8', type: 'bar', data: x.outages.map((p: R) => [ts(p), p.count]) }] as Series[],
    }
  }, [x])
  return (
    <div className="space-y-3">
      <div className="flex justify-end"><TimeRangePicker value={range} onChange={setRange} /></div>
      <ErrorBox error={d.error} onRetry={d.reload} />
      {d.loading && !x ? <Loading /> : x && charts && (
        <>
          <StatGrid cols="grid-cols-2 sm:grid-cols-3 lg:grid-cols-6">
            <Stat label="Average availability" value={fmtPct(x.totals.avg_availability, 3)} sub="across monitored devices" />
            <Stat label="Outages" value={x.totals.outages} tone={x.totals.outages ? 'var(--crit)' : undefined} />
            <Stat label="Heartbeat samples" value={fmtNum(x.totals.samples)} sub={`${x.bucket_s}s buckets`} />
            <Stat label="Monitoring errors" value={fmtNum(x.monitoring_failures.error_samples)} sub="excluded from availability" />
            <Stat label="Gateway latency" value={fmtMs(x.gateway?.avg_ms)} sub={x.gateway ? x.gateway.name : 'no gateway set'} />
            <Stat label="Gateway availability" value={fmtPct(x.gateway?.availability_pct, 3)} sub={x.gateway ? `${fmtPct(x.gateway.avg_loss_pct)} loss` : ''} />
          </StatGrid>
          <div className="grid grid-cols-1 xl:grid-cols-2 gap-3">
            <Panel title="Latency trend (all monitored devices)">{x.latency.length ? <TimeChart series={charts.latency} start={start} end={end} yMin={0} yFormat={msAxis} legend /> : <Empty title="No heartbeat samples" />}</Panel>
            <Panel title="Packet loss trend">{x.latency.length ? <TimeChart series={charts.loss} start={start} end={end} yMin={0} yMax={100} yFormat={pctAxis} /> : <Empty title="No heartbeat samples" />}</Panel>
            <Panel title="Check results" subtitle="Monitoring errors are worker-side failures, not device failures">{x.latency.length ? <TimeChart series={charts.checks} start={start} end={end} yMin={0} legend /> : <Empty title="No heartbeat samples" />}</Panel>
            <Panel title="Outage frequency">{x.outages.length ? <TimeChart series={charts.outages} start={start} end={end} yMin={0} /> : <Empty title="No outages in this range" />}</Panel>
            <Panel title="Aggregate traffic (monitored interfaces)" subtitle="Measured interface counters only">{x.traffic.length ? <TimeChart series={charts.traffic} start={start} end={end} yMin={0} yFormat={(v) => fmtBps(v, 0)} legend /> : <Empty title="No traffic samples" />}</Panel>
            <Panel title="Monitoring host resources">{x.system.length ? <TimeChart series={charts.system} start={start} end={end} yMin={0} yMax={100} yFormat={pctAxis} legend /> : <Empty title="No system samples" />}</Panel>
          </div>
          <div className="grid grid-cols-1 xl:grid-cols-2 gap-3">
            <Panel bodyClass="" title="Availability ranking (lowest first)">
              <DataTable rows={x.availability} rowKey={(r: R) => r.id} maxHeight={420} columns={[
                { key: 'name', label: 'Device', render: (r: R) => <Link className="text-accent" to={`/devices/${r.id}`}>{r.name}</Link> }, { key: 'ip', label: 'IP', render: (r: R) => <Mono>{r.ip}</Mono> },
                { key: 'status', label: 'Now', render: (r: R) => <Badge status={r.status} /> }, { key: 'availability_pct', label: 'Availability', className: 'tabular', render: (r: R) => fmtPct(r.availability_pct, 3) },
                { key: 'downtime_s', label: 'Downtime', className: 'tabular', render: (r: R) => fmtDuration(r.downtime_s) }, { key: 'avg_ms', label: 'Avg latency', className: 'tabular', render: (r: R) => fmtMs(r.avg_ms) },
              ]} empty={<Empty title="No availability data" />} />
            </Panel>
            <Panel bodyClass="" title="Top interfaces by traffic">
              <DataTable rows={x.top_interfaces} rowKey={(r: R) => r.id} maxHeight={420} columns={[
                { key: 'name', label: 'Interface', render: (r: R) => <Link className="text-accent" to={`/interfaces/${r.id}`}>{r.device} · {r.name}</Link> },
                { key: 'rx_bytes', label: 'Received', className: 'tabular', render: (r: R) => fmtBytes(r.rx_bytes) }, { key: 'tx_bytes', label: 'Sent', className: 'tabular', render: (r: R) => fmtBytes(r.tx_bytes) },
                { key: 'util_peak', label: 'Peak util.', className: 'tabular', render: (r: R) => r.util_peak ? fmtPct(r.util_peak) : '—' }, { key: 'errors', label: 'Errors / drops', className: 'tabular', render: (r: R) => `${fmtNum(r.errors)} / ${fmtNum(r.drops)}` },
              ]} empty={<Empty title="No traffic recorded" />} />
            </Panel>
          </div>
          {x.spikes.length > 0 && <Panel bodyClass="" title="Bandwidth spikes"><DataTable rows={x.spikes} rowKey={(e: R) => e.id} columns={[{ key: 'ts', label: 'Time', render: (e: R) => fmtTime(e.ts) }, { key: 'message', label: 'Spike' }]} /></Panel>}
          <DeviceComparison range={range} devices={x.availability} />
          <InterfaceComparison range={range} />
          <Panel bodyClass="" title="Monitoring worker reliability" subtitle="Failures of NexTrace itself, reported separately from device health">
            <DataTable rows={x.monitoring_failures.jobs} rowKey={(j: R) => j.job} columns={[{ key: 'job', label: 'Job' }, { key: 'runs', label: 'Runs', className: 'tabular', render: (j: R) => fmtNum(j.runs) }, { key: 'failures', label: 'Failures', className: 'tabular', render: (j: R) => fmtNum(j.failures) }, { key: 'last_error', label: 'Last error', render: (j: R) => j.last_error ? `${fmtTime(j.last_error_at)}: ${j.last_error}` : '—' }]} />
          </Panel>
        </>
      )}
    </div>
  )
}

function DeviceComparison({ range, devices }: { range: RangeState; devices: R[] }) {
  const all = useApi<R>('/api/devices', { page_size: 500, sort: 'name' })
  const [ids, setIds] = useLocalState<number[]>('nextrace-cmp-devices', [])
  const list: R[] = (all.data?.items ?? []).filter((d: R) => d.monitor_enabled)
  const valid = ids.filter((i) => list.some((d) => d.id === i))
  const d = useApi<R>(valid.length ? '/api/analytics/compare-devices' : null, { ids: valid.join(','), ...rangeParams(range) })
  const series = useMemo(() => (d.data?.series ?? []).map((s: R) => ({ name: s.name, color: `--s${(valid.indexOf(s.device_id) % 8) + 1}`, data: s.points.map((p: R) => [ts(p), p.avg_ms]) })) as Series[], [d.data, valid])
  const loss = useMemo(() => (d.data?.series ?? []).map((s: R) => ({ name: s.name, color: `--s${(valid.indexOf(s.device_id) % 8) + 1}`, data: s.points.map((p: R) => [ts(p), p.loss_pct]) })) as Series[], [d.data, valid])
  void devices
  return (
    <Panel title="Device comparison" subtitle="Pick up to 8 monitored devices">
      <div className="flex flex-wrap gap-1.5 mb-3">
        {list.map((x) => {
          const on = valid.includes(x.id)
          return <button key={x.id} className={`btn btn-sm ${on ? 'btn-primary' : ''}`} disabled={!on && valid.length >= 8} onClick={() => setIds(on ? valid.filter((i) => i !== x.id) : [...valid, x.id])}>{x.name}</button>
        })}
        {!list.length && <span className="text-muted">No monitored devices.</span>}
      </div>
      {!valid.length ? <Empty title="Select devices to compare" /> : d.loading && !d.data ? <Loading /> : (
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
          <div><div className="text-[12px] text-muted mb-1">Latency</div><TimeChart series={series} yMin={0} yFormat={msAxis} legend /></div>
          <div><div className="text-[12px] text-muted mb-1">Packet loss</div><TimeChart series={loss} yMin={0} yMax={100} yFormat={pctAxis} legend /></div>
        </div>
      )}
    </Panel>
  )
}

function InterfaceComparison({ range }: { range: RangeState }) {
  const all = useApi<R[]>('/api/bandwidth/interfaces')
  const [ids, setIds] = useLocalState<number[]>('nextrace-cmp-ifaces', [])
  const list = (all.data ?? []).filter((i) => i.monitored)
  const valid = ids.filter((i) => list.some((x) => x.id === i))
  return (
    <Panel title="Interface comparison" subtitle="Measured counters only; per-device traffic is never inferred from ping or ARP">
      <div className="flex flex-wrap gap-1.5 mb-3">
        {list.map((x) => {
          const on = valid.includes(x.id)
          return <button key={x.id} className={`btn btn-sm ${on ? 'btn-primary' : ''}`} disabled={!on && valid.length >= 8} onClick={() => setIds(on ? valid.filter((i) => i !== x.id) : [...valid, x.id])}>{x.device_name} · {x.name}</button>
        })}
      </div>
      {valid.length ? <TrafficCharts ids={valid} range={range} view="traffic" /> : <Empty title="Select interfaces to compare" />}
    </Panel>
  )
}

export default function Analytics() {
  const [tab, setTab] = useLocalState('nt-analytics-tab', 'performance')
  return (
    <div className="space-y-3">
      <PageHeader title="Analytics" subtitle="Trends computed from stored samples only. Empty charts mean nothing was collected in the range." />
      <Tabs value={tab} onChange={setTab} tabs={[{ id: 'performance', label: 'Performance' }, { id: 'network', label: 'Inventory, security & IPAM' }]} />
      {tab === 'network' ? <NetworkAnalytics /> : <OverviewAnalytics />}
    </div>
  )
}
