import { NeighborIntel } from '../Neighbors'
import { Listening, WifiInfo } from './Extra'
import { useMemo, useState, type ReactNode } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { can, useAuth } from '../../App'
import { TimeChart, type Series } from '../../components/charts'
import { UTILITIES } from '../../components/Layout'
import { rangeParams, TimeRangePicker, type RangeState } from '../../components/TimeRange'
import { Badge, DataTable, Empty, ErrorBox, KV, Loading, Meter, Modal, Mono, Note, PageHeader, Panel, Stat, StatGrid, type Column } from '../../components/ui'
import { fmtAgo, fmtBps, fmtBytes, fmtDuration, fmtMs, fmtNum, fmtPct, fmtTime } from '../../lib/format'
import { useApi } from '../../lib/hooks'
import { DnsTool, PingTool, SubnetTool, TcpTool, TracerouteTool } from '../../tools/tools'
import { TrafficCharts } from '../Bandwidth'

/* eslint-disable @typescript-eslint/no-explicit-any */
type R = any
const pctAxis = (v: number) => `${v.toFixed(0)}%`
const ts = (p: R) => new Date(p.ts).getTime()

export default function Utilities() {
  const { page = 'overview' } = useParams()
  const title = UTILITIES.find((u) => u[0] === page)?.[1] ?? 'System & Network Utilities'
  const body: Record<string, ReactNode> = {
    overview: <SystemOverview />, 'cpu-memory': <CpuMemory />, storage: <Storage />, interfaces: <Interfaces />, connections: <Connections />,
    'network-config': <NetworkConfig />, routes: <Routes />, neighbors: <NeighborIntel />, listening: <Listening />, wifi: <WifiInfo />, dns: <DnsTool />, ping: <PingTool />,
    traceroute: <TracerouteTool />, tcp: <TcpTool />, subnet: <SubnetTool />, processes: <Processes />, docker: <Docker />,
  }
  return (
    <div className="space-y-3">
      <PageHeader title={title} subtitle="System & Network Utilities · data read live from the monitoring host" />
      {body[page] ?? <Empty title="Unknown utility" />}
    </div>
  )
}

function ScopeNote({ scope }: { scope?: string }) {
  if (scope === 'container') return <Note tone="warn">NexTrace is running inside a container without host mounts, so these values describe the container, not the host. See the deployment guide to enable host monitoring.</Note>
  return null
}

// ------------------------------------------------------------------ overview
function SystemOverview() {
  const d = useApi<R>('/api/system/overview', undefined, { interval: 15000 })
  const w = useApi<R[]>('/api/system/worker-status', undefined, { interval: 15000 })
  if (d.loading && !d.data) return <Loading />
  if (!d.data) return <ErrorBox error={d.error} onRetry={d.reload} />
  const x = d.data
  const v = x.virtualization ?? {}
  return (
    <div className="space-y-3">
      <ScopeNote scope={x.scope} />
      <StatGrid cols="grid-cols-2 sm:grid-cols-3 lg:grid-cols-6">
        <Stat label="CPU" value={fmtPct(x.cpu_pct)} sub={`${x.cpu_cores ?? '?'} cores / ${x.cpu_threads ?? '?'} threads`} />
        <Stat label="Load (1/5/15)" value={<span className="text-[15px]">{x.load_avg?.map((l: number) => l.toFixed(2)).join(' / ') ?? '—'}</span>} />
        <Stat label="Memory" value={fmtPct(x.mem_pct)} sub={`${fmtBytes(x.mem_used)} of ${fmtBytes(x.mem_total)}`} />
        <Stat label="Swap" value={x.swap_total ? fmtPct(x.swap_pct) : 'none'} sub={x.swap_total ? `${fmtBytes(x.swap_used)} of ${fmtBytes(x.swap_total)}` : ''} />
        <Stat label="Uptime" value={fmtDuration(x.uptime_s)} sub={`since ${fmtTime(x.boot_time, false)}`} />
        <Stat label="Monitoring scope" value={<span className="text-[15px]">{x.scope === 'host' ? 'Host' : 'Container'}</span>} sub={x.host_monitoring ? 'host /proc and /sys mounted' : 'local /proc'} />
      </StatGrid>
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
        <Panel title="System">
          <KV cols={1} items={[['Hostname', x.hostname], ['Operating system', x.os], ['Kernel', x.kernel], ['Architecture', x.architecture], ['CPU model', x.cpu_model],
            ['CPU frequency', x.cpu_freq?.current_mhz ? `${x.cpu_freq.current_mhz.toFixed(0)} MHz${x.cpu_freq.max_mhz ? ` (max ${x.cpu_freq.max_mhz.toFixed(0)})` : ''}` : '—'],
            ['Virtualization', v.hypervisor ?? (v.is_virtual === false ? 'Bare metal (no hypervisor detected)' : '—')], ['System vendor / product', [v.system_vendor, v.product_name].filter(Boolean).join(' ') || '—'],
            ['Board', [v.board_vendor, v.board_name].filter(Boolean).join(' ') || '—'], ['BIOS', v.bios_version], ['NexTrace in container', v.nextrace_in_container ? 'Yes' : 'No']]} />
        </Panel>
        <div className="space-y-3">
          <Panel title="Temperatures" bodyClass="">
            <DataTable rows={x.temperatures ?? []} rowKey={(t: R) => `${t.chip}-${t.label}`} columns={[
              { key: 'chip', label: 'Sensor' }, { key: 'label', label: 'Label' }, { key: 'current', label: 'Current', render: (t: R) => `${t.current?.toFixed(1)} °C` },
              { key: 'high', label: 'High / critical', render: (t: R) => `${t.high ?? '—'} / ${t.critical ?? '—'}` },
            ]} empty={<Empty title="No temperature sensors exposed">The kernel does not expose hwmon sensors here (common in virtual machines and containers). Nothing is estimated.</Empty>} />
          </Panel>
          {x.container_limits && <Panel title="Container limits (cgroup)"><KV cols={1} items={[['Memory limit', fmtBytes(x.container_limits.memory_max)], ['Memory in use', fmtBytes(x.container_limits.memory_current)], ['CPU quota', x.container_limits.cpu_quota_cores ? `${x.container_limits.cpu_quota_cores} cores` : 'unlimited']]} /></Panel>}
        </div>
      </div>
      <Panel title="Monitoring worker" subtitle="Worker job failures are monitoring problems and never mark devices offline" bodyClass="">
        <DataTable rows={w.data ?? []} rowKey={(j: R) => j.job} columns={[
          { key: 'job', label: 'Job', render: (j: R) => <span className="font-medium">{j.job}</span> },
          { key: 'state', label: 'State', render: (j: R) => j.last_error && j.last_error_at && (!j.last_success || j.last_error_at > j.last_success) ? <Badge status="failed" /> : <Badge status="ok" /> },
          { key: 'last_run', label: 'Last run', render: (j: R) => fmtAgo(j.last_run) }, { key: 'last_duration_ms', label: 'Duration', className: 'tabular', render: (j: R) => fmtMs(j.last_duration_ms, 0) },
          { key: 'runs', label: 'Runs / failures', className: 'tabular', render: (j: R) => `${fmtNum(j.runs)} / ${fmtNum(j.failures)}` },
          { key: 'last_error', label: 'Last error', render: (j: R) => j.last_error ? <span className="text-muted" title={j.last_error}>{fmtAgo(j.last_error_at)}: {j.last_error.slice(0, 80)}</span> : '—' },
        ]} empty={<Empty title="The worker has not reported yet">Start the worker service (python -m app.worker.main or the worker container).</Empty>} />
      </Panel>
    </div>
  )
}

// ------------------------------------------------------------------ cpu & memory
function CpuMemory() {
  const [range, setRange] = useState<RangeState>({ preset: '1h' })
  const live = range.preset !== 'custom'
  const cur = useApi<R>('/api/system/current', undefined, { interval: 5000 })
  const m = useApi<R>('/api/system/metrics', rangeParams(range), { interval: live ? 30000 : undefined })
  const pts: R[] = m.data?.points ?? []
  const start = m.data ? new Date(m.data.start).getTime() : undefined
  const end = m.data ? new Date(m.data.end).getTime() : undefined
  const c = cur.data
  return (
    <div className="space-y-3">
      <ErrorBox error={cur.error ?? m.error} />
      {c && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-3">
          <Panel title="CPU per core" subtitle={`Load ${c.load_avg?.map((l: number) => l.toFixed(2)).join(' / ')}`}>
            <div className="space-y-1.5">{c.per_core_pct.map((v: number, i: number) => (
              <div key={i} className="flex items-center gap-2 text-[12px]"><span className="w-12 text-muted">core {i}</span><div className="flex-1"><Meter value={v} /></div><span className="w-12 text-right tabular">{fmtPct(v)}</span></div>
            ))}</div>
          </Panel>
          <Panel title="Memory">
            <Meter value={c.memory.pct} />
            <KV cols={1} items={[['Total', fmtBytes(c.memory.total)], ['Used', `${fmtBytes(c.memory.used)} (${fmtPct(c.memory.pct)})`], ['Available', fmtBytes(c.memory.available)], ['Buffers', fmtBytes(c.memory.buffers)], ['Page cache', fmtBytes(c.memory.cached)]]} />
          </Panel>
          <Panel title="Latest sample">
            <KV cols={1} items={[['CPU', fmtPct(c.latest?.cpu_pct)], ['Swap', c.latest?.swap_total ? fmtPct(c.latest.swap_pct) : 'none configured'], ['Uptime', fmtDuration(c.uptime_s)], ['Scope', c.latest?.scope ?? '—'], ['Collected', fmtAgo(c.latest?.ts)]]} />
          </Panel>
        </div>
      )}
      <Panel title="History" subtitle={m.data ? `${m.data.bucket_s}s buckets` : undefined} actions={<TimeRangePicker value={range} onChange={setRange} />}>
        {m.loading && !m.data ? <Loading /> : !pts.length ? <Empty title="No samples in this range">The worker stores a system sample every 15 s by default.</Empty> : (
          <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
            <div><div className="text-[12px] text-muted mb-1">CPU utilization</div>
              <TimeChart start={start} end={end} yMin={0} yMax={100} yFormat={pctAxis} legend series={[{ name: 'Average', color: '--s1', area: true, data: pts.map((p) => [ts(p), p.cpu_pct]) }, { name: 'Peak', color: '--s3', dashed: true, data: pts.map((p) => [ts(p), p.cpu_max]) }]} /></div>
            <div><div className="text-[12px] text-muted mb-1">Load average</div>
              <TimeChart start={start} end={end} yMin={0} yFormat={(v) => v.toFixed(1)} legend series={[{ name: '1 min', color: '--s1', data: pts.map((p) => [ts(p), p.load1]) }, { name: '5 min', color: '--s2', data: pts.map((p) => [ts(p), p.load5 ?? null]) }, { name: '15 min', color: '--s3', data: pts.map((p) => [ts(p), p.load15 ?? null]) }]} /></div>
            <div><div className="text-[12px] text-muted mb-1">Memory and swap</div>
              <TimeChart start={start} end={end} yMin={0} yMax={100} yFormat={pctAxis} legend series={[{ name: 'Memory', color: '--s2', area: true, data: pts.map((p) => [ts(p), p.mem_pct]) }, { name: 'Swap', color: '--s4', data: pts.map((p) => [ts(p), p.swap_pct]) }]} /></div>
            <div><div className="text-[12px] text-muted mb-1">Host network throughput (all interfaces)</div>
              <TimeChart start={start} end={end} yMin={0} yFormat={(v) => fmtBps(v, 0)} legend series={[{ name: 'Receive', color: '--s1', data: pts.map((p) => [ts(p), p.net_rx_bps]) }, { name: 'Transmit', color: '--s3', data: pts.map((p) => [ts(p), p.net_tx_bps]) }]} /></div>
          </div>
        )}
      </Panel>
    </div>
  )
}

// ------------------------------------------------------------------ storage
function Storage() {
  const [range, setRange] = useState<RangeState>({ preset: '6h' })
  const d = useApi<R>('/api/system/storage', undefined, { interval: 30000 })
  const m = useApi<R>('/api/system/metrics', rangeParams(range), { interval: range.preset !== 'custom' ? 60000 : undefined })
  if (d.loading && !d.data) return <Loading />
  if (!d.data) return <ErrorBox error={d.error} onRetry={d.reload} />
  const x = d.data
  const pts: R[] = m.data?.points ?? []
  return (
    <div className="space-y-3">
      <ScopeNote scope={x.scope} />
      {x.io && <StatGrid cols="grid-cols-2 sm:grid-cols-4">
        <Stat label="Read" value={`${fmtBytes(x.io.read_bps)}/s`} /><Stat label="Write" value={`${fmtBytes(x.io.write_bps)}/s`} />
        <Stat label="Read IOPS" value={x.io.read_iops?.toFixed(1)} /><Stat label="Write IOPS" value={x.io.write_iops?.toFixed(1)} />
      </StatGrid>}
      <Panel title="Filesystems" bodyClass="">
        <DataTable rows={x.filesystems} rowKey={(f: R) => f.mountpoint} clientSort columns={[
          { key: 'mountpoint', label: 'Mount', sortable: true, render: (f: R) => <Mono>{f.mountpoint}</Mono> }, { key: 'device', label: 'Device', render: (f: R) => <span className="text-muted truncate block max-w-[260px]" title={f.device}>{f.device}</span> },
          { key: 'fstype', label: 'Type' }, { key: 'pct', label: 'Usage', sortable: true, render: (f: R) => <div className="w-40"><Meter value={f.pct} /></div> },
          { key: 'pct2', label: '%', className: 'tabular', render: (f: R) => fmtPct(f.pct) }, { key: 'used', label: 'Used', className: 'tabular', render: (f: R) => fmtBytes(f.used) },
          { key: 'free', label: 'Free', className: 'tabular', render: (f: R) => fmtBytes(f.free) }, { key: 'total', label: 'Size', sortable: true, className: 'tabular', render: (f: R) => fmtBytes(f.total) },
          { key: 'read_only', label: 'Mode', render: (f: R) => f.read_only ? 'read-only' : 'read-write' },
        ]} />
      </Panel>
      <Panel title="Physical disks" bodyClass="">
        <DataTable rows={x.disks} rowKey={(k: R) => k.name} columns={[
          { key: 'name', label: 'Disk', render: (k: R) => <Mono>{k.name}</Mono> }, { key: 'type', label: 'Type' }, { key: 'model', label: 'Model', render: (k: R) => [k.vendor, k.model].filter(Boolean).join(' ') || '—' },
          { key: 'serial', label: 'Serial', render: (k: R) => k.serial ?? '—' }, { key: 'size_bytes', label: 'Size', className: 'tabular', render: (k: R) => fmtBytes(k.size_bytes) },
          { key: 'state', label: 'State', render: (k: R) => k.state ?? '—' }, { key: 'partitions', label: 'Partitions', render: (k: R) => k.partitions?.length ? k.partitions.join(', ') : '—' },
          { key: 'io', label: 'Read / written', className: 'tabular', render: (k: R) => `${fmtBytes(k.read_bytes)} / ${fmtBytes(k.write_bytes)}` },
        ]} empty={<Empty title="No block devices visible" />} />
      </Panel>
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
        <Panel title="RAID">
          {x.raid?.available && x.raid.arrays.length ? <DataTable rows={x.raid.arrays} rowKey={(a: R) => a.name} columns={[{ key: 'name', label: 'Array' }, { key: 'level', label: 'Level' }, { key: 'state', label: 'State' }, { key: 'status', label: 'Status', render: (a: R) => a.degraded ? <Badge status="degraded" /> : <Badge status="ok" label={a.status} /> }, { key: 'members', label: 'Members', render: (a: R) => a.members?.join(', ') }]} />
            : <Empty title="No Linux software RAID (md) arrays detected">Hardware RAID controllers are not queried.</Empty>}
        </Panel>
        <Panel title="Disk health"><Note>{x.health_note}</Note></Panel>
      </div>
      <Panel title="Disk I/O history" actions={<TimeRangePicker value={range} onChange={setRange} />}>
        {!pts.length ? <Empty title="No samples in this range" /> : (
          <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
            <TimeChart yMin={0} legend yFormat={(v) => `${fmtBytes(v, 0)}/s`} series={[{ name: 'Read', color: '--s1', data: pts.map((p) => [ts(p), p.disk_read_bps]) }, { name: 'Write', color: '--s3', data: pts.map((p) => [ts(p), p.disk_write_bps]) }]} />
            <TimeChart yMin={0} yMax={100} legend yFormat={pctAxis} series={[{ name: 'Fullest monitored filesystem', color: '--s2', data: pts.map((p) => [ts(p), p.disk_pct]) }]} />
          </div>
        )}
      </Panel>
    </div>
  )
}

// ------------------------------------------------------------------ interfaces
function Interfaces() {
  const d = useApi<R[]>('/api/system/interfaces', { details: true }, { interval: 30000 })
  const bw = useApi<R[]>('/api/bandwidth/interfaces')
  const [sel, setSel] = useState<string | null>(null)
  const [range, setRange] = useState<RangeState>({ preset: '1h' })
  const hostIfs = useMemo(() => Object.fromEntries((bw.data ?? []).filter((i) => i.source === 'host').map((i) => [i.name, i])), [bw.data])
  if (d.loading && !d.data) return <Loading />
  if (!d.data) return <ErrorBox error={d.error} onRetry={d.reload} />
  const selIf = sel ? hostIfs[sel] : null
  return (
    <div className="space-y-3">
      <Panel bodyClass="" title="Interfaces on the monitoring host" subtitle="Click an interface for its traffic history">
        <DataTable rows={d.data} rowKey={(i: R) => i.name} onRowClick={(i: R) => setSel(i.name)} columns={[
          { key: 'name', label: 'Name', render: (i: R) => <span className="font-medium">{i.name}</span> }, { key: 'type', label: 'Type' },
          { key: 'status', label: 'Status', render: (i: R) => <Badge status={i.status} /> },
          { key: 'ipv4', label: 'IPv4', render: (i: R) => i.ipv4.map((a: R) => <div key={a.address}><Mono>{a.address}/{a.prefixlen}</Mono></div>) },
          { key: 'ipv6', label: 'IPv6', render: (i: R) => i.ipv6.length ? i.ipv6.map((a: R) => <div key={a.address}><Mono>{a.address}/{a.prefixlen}</Mono></div>) : '—' },
          { key: 'mac', label: 'MAC', render: (i: R) => <Mono>{i.mac}</Mono> }, { key: 'mtu', label: 'MTU', className: 'tabular' },
          { key: 'speed_mbps', label: 'Speed / duplex', render: (i: R) => i.speed_mbps ? `${i.speed_mbps} Mb/s ${i.duplex !== 'unknown' ? i.duplex : ''}` : '—' },
          { key: 'live', label: 'Rate in / out', className: 'tabular', render: (i: R) => hostIfs[i.name] ? `${fmtBps(hostIfs[i.name].rx_bps)} / ${fmtBps(hostIfs[i.name].tx_bps)}` : '—' },
          { key: 'bytes', label: 'Received / sent', className: 'tabular', render: (i: R) => `${fmtBytes(i.rx_bytes)} / ${fmtBytes(i.tx_bytes)}` },
          { key: 'err', label: 'Errors / drops', className: 'tabular', render: (i: R) => `${i.rx_errors + i.tx_errors} / ${i.rx_drops + i.tx_drops}` },
          { key: 'driver', label: 'Driver', render: (i: R) => i.ethtool?.driver ?? '—' },
        ]} />
      </Panel>
      {sel && (
        <Panel title={`${sel} traffic`} actions={<>{selIf && <Link className="btn btn-sm" to={`/interfaces/${selIf.id}`}>Interface page</Link>}<TimeRangePicker value={range} onChange={setRange} /></>}>
          {selIf ? <TrafficCharts ids={[selIf.id]} range={range} /> : <Empty title="No history for this interface yet">The worker records host interfaces every 30 s.</Empty>}
        </Panel>
      )}
    </div>
  )
}

// ------------------------------------------------------------------ connections
function Connections() {
  const d = useApi<R>('/api/system/connections', undefined, { interval: 15000 })
  const [q, setQ] = useState('')
  const [state, setState] = useState('')
  const [proto, setProto] = useState('')
  if (d.loading && !d.data) return <Loading />
  if (!d.data) return <ErrorBox error={d.error} onRetry={d.reload} />
  const items: R[] = d.data.items
  const states = [...new Set(items.map((c) => c.state).filter(Boolean))].sort()
  const rows = items.filter((c) => (!state || c.state === state) && (!proto || c.protocol === proto) &&
    (!q || [c.local_ip, c.local_port, c.remote_ip, c.remote_port, c.process, c.pid].some((v) => String(v ?? '').toLowerCase().includes(q.toLowerCase()))))
  const count = (s: string) => items.filter((c) => c.state === s).length
  return (
    <div className="space-y-3">
      <StatGrid cols="grid-cols-2 sm:grid-cols-4">
        <Stat label="Total sockets" value={items.length} /><Stat label="Established" value={count('ESTABLISHED')} />
        <Stat label="Listening" value={count('LISTEN')} /><Stat label="UDP" value={items.filter((c) => c.protocol === 'udp').length} />
      </StatGrid>
      {d.data.note && <Note>{d.data.note}</Note>}
      <Panel bodyClass="" title="Active connections" actions={<div className="flex gap-2">
        <input className="inp w-56" placeholder="Search IP, port, process" value={q} onChange={(e) => setQ(e.target.value)} />
        <select className="inp" value={proto} onChange={(e) => setProto(e.target.value)}><option value="">All protocols</option><option value="tcp">TCP</option><option value="udp">UDP</option></select>
        <select className="inp" value={state} onChange={(e) => setState(e.target.value)}><option value="">All states</option>{states.map((s) => <option key={s}>{s}</option>)}</select>
      </div>}>
        <DataTable rows={rows} rowKey={(c: R) => `${c.protocol}${c.local_ip}${c.local_port}${c.remote_ip}${c.remote_port}${c.pid}`} clientSort maxHeight={620} columns={[
          { key: 'protocol', label: 'Proto', sortable: true, render: (c: R) => `${c.protocol}${c.family === 'ipv6' ? '6' : ''}` },
          { key: 'local_ip', label: 'Local', sortable: true, render: (c: R) => <Mono>{c.local_ip}:{c.local_port}</Mono> },
          { key: 'remote_ip', label: 'Remote', sortable: true, render: (c: R) => c.remote_ip ? <Mono>{c.remote_ip}:{c.remote_port}</Mono> : <span className="text-faint">—</span> },
          { key: 'state', label: 'State', sortable: true, render: (c: R) => c.state ?? '—' },
          ...(d.data.process_info ? [{ key: 'process', label: 'Process', sortable: true, render: (c: R) => c.process ? `${c.process} (${c.pid})` : '—' } as Column<R>] : []),
        ]} empty={<Empty title="No matching connections" />} />
      </Panel>
    </div>
  )
}

// ------------------------------------------------------------------ network config / routes / neighbors
const routeCols: Column<R>[] = [
  { key: 'destination', label: 'Destination', render: (r) => <Mono>{r.destination}</Mono> }, { key: 'netmask', label: 'Netmask', render: (r) => <Mono>{r.netmask ?? '—'}</Mono> },
  { key: 'gateway', label: 'Gateway', render: (r) => r.gateway ? <Mono>{r.gateway}</Mono> : <span className="text-faint">on-link</span> }, { key: 'interface', label: 'Interface' },
  { key: 'metric', label: 'Metric', className: 'tabular', render: (r) => r.metric ?? '—' }, { key: 'protocol', label: 'Protocol', render: (r) => r.protocol ?? '—' },
  { key: 'scope', label: 'Scope', render: (r) => r.scope ?? '—' }, { key: 'source', label: 'Pref. source', render: (r) => <Mono>{r.source ?? '—'}</Mono> },
  { key: 'flags', label: 'Flags', render: (r) => [r.type !== 'unicast' ? r.type : null, ...r.flags].filter(Boolean).join(', ') || '—' },
]

function NetworkConfig() {
  const d = useApi<R>('/api/system/network-config', undefined, { interval: 60000 })
  if (d.loading && !d.data) return <Loading />
  if (!d.data) return <ErrorBox error={d.error} onRetry={d.reload} />
  const x = d.data
  return (
    <div className="space-y-3">
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
        <Panel title="Primary network">
          <KV cols={1} items={[['Hostname', x.hostname], ['FQDN', x.fqdn], ['Primary interface', x.primary?.interface], ['IP address', <Mono>{x.primary?.ip}</Mono>],
            ['Subnet', <Mono>{x.primary?.subnet}</Mono>], ['Netmask', <Mono>{x.primary?.netmask}</Mono>], ['Broadcast', <Mono>{x.primary?.broadcast}</Mono>],
            ['Default gateway', <Mono>{x.primary?.gateway}</Mono>]]} />
        </Panel>
        <Panel title="DNS configuration">
          <KV cols={1} items={[['Nameservers', x.dns.servers.map((s: string) => <div key={s}><Mono>{s}</Mono></div>)], ['Upstream (systemd-resolved)', x.dns.upstream_servers.length ? x.dns.upstream_servers.join(', ') : '—'],
            ['Search domains', x.dns.search_domains.join(', ') || '—'], ['Options', x.dns.options.join(' ') || '—'], ['Source', <Mono>{x.dns.source}</Mono>]]} />
        </Panel>
      </div>
      <Panel title="Local addresses" bodyClass="">
        <DataTable rows={x.local_addresses} rowKey={(a: R) => a.interface + a.address} columns={[{ key: 'interface', label: 'Interface' }, { key: 'address', label: 'Address', render: (a: R) => <Mono>{a.address}/{a.prefixlen}</Mono> }, { key: 'network', label: 'Network', render: (a: R) => <Mono>{a.network}</Mono> }, { key: 'netmask', label: 'Netmask', render: (a: R) => <Mono>{a.netmask}</Mono> }, { key: 'broadcast', label: 'Broadcast', render: (a: R) => <Mono>{a.broadcast ?? '—'}</Mono> }, { key: 'scope', label: 'Scope' }]} />
      </Panel>
      <Panel title="Default routes" bodyClass=""><DataTable rows={x.default_routes} rowKey={(r: R) => r.gateway + r.interface} columns={routeCols} empty={<Empty title="No default route" />} /></Panel>
    </div>
  )
}

function Routes() {
  const [table, setTable] = useState('main')
  const d = useApi<R[]>('/api/system/routes', { table }, { interval: 60000 })
  const [fam, setFam] = useState('')
  const rows = (d.data ?? []).filter((r) => !fam || r.family === fam)
  return (
    <Panel bodyClass="" title="Routing table" actions={<div className="flex gap-2">
      <select className="inp" value={fam} onChange={(e) => setFam(e.target.value)}><option value="">IPv4 + IPv6</option><option value="ipv4">IPv4</option><option value="ipv6">IPv6</option></select>
      <select className="inp" value={table} onChange={(e) => setTable(e.target.value)}><option value="main">main table</option><option value="local">local table</option><option value="all">all tables</option></select>
    </div>}>
      <ErrorBox error={d.error} />
      {d.loading && !d.data ? <Loading /> : <DataTable rows={rows} rowKey={(r: R) => `${r.table}${r.destination}${r.gateway}${r.interface}${r.metric}`} columns={[...routeCols, ...(table === 'all' ? [{ key: 'table', label: 'Table' }] : [])]} empty={<Empty title="No routes" />} />}
    </Panel>
  )
}

// ------------------------------------------------------------------ processes
function Processes() {
  const d = useApi<R>('/api/system/processes', undefined, { interval: 10000 })
  const [q, setQ] = useState('')
  if (d.loading && !d.data) return <Loading />
  if (!d.data) return <ErrorBox error={d.error} onRetry={d.reload} />
  const rows = d.data.items.filter((p: R) => !q || [p.name, p.pid, p.user, p.command].some((v) => String(v ?? '').toLowerCase().includes(q.toLowerCase())))
  return (
    <div className="space-y-3">
      <ScopeNote scope={d.data.scope} />
      <Panel bodyClass="" title={`Processes (${d.data.items.length})`} subtitle="Read-only. NexTrace cannot start, stop or signal processes." actions={<input className="inp w-64" placeholder="Search name, PID, user, command" value={q} onChange={(e) => setQ(e.target.value)} />}>
        <DataTable rows={rows} rowKey={(p: R) => p.pid} clientSort maxHeight={640} columns={[
          { key: 'pid', label: 'PID', sortable: true, className: 'tabular' }, { key: 'name', label: 'Name', sortable: true, render: (p: R) => <span className="font-medium">{p.name}</span> },
          { key: 'user', label: 'User', sortable: true }, { key: 'state', label: 'State', sortable: true },
          { key: 'cpu_pct', label: 'CPU', sortable: true, className: 'tabular', render: (p: R) => fmtPct(p.cpu_pct) }, { key: 'mem_pct', label: 'Memory', sortable: true, className: 'tabular', render: (p: R) => fmtPct(p.mem_pct, 2) },
          { key: 'rss', label: 'RSS', sortable: true, className: 'tabular', render: (p: R) => fmtBytes(p.rss) }, { key: 'threads', label: 'Threads', sortable: true, className: 'tabular' },
          { key: 'start_time', label: 'Started', sortable: true, render: (p: R) => fmtAgo(p.start_time) },
          ...(d.data.command_lines ? [{ key: 'command', label: 'Command', render: (p: R) => <span className="mono text-muted truncate block max-w-[420px]" title={p.command}>{p.command}</span> } as Column<R>] : []),
        ]} />
      </Panel>
    </div>
  )
}

// ------------------------------------------------------------------ docker
function Docker() {
  const { user } = useAuth()
  const nav = useNavigate()
  const d = useApi<R>(can(user, 'operator') ? '/api/system/docker' : null, undefined, { interval: 15000 })
  const [insp, setInsp] = useState<string | null>(null)
  if (!can(user, 'operator')) return <Note tone="warn">The Docker view requires the operator role.</Note>
  if (d.loading && !d.data) return <Loading />
  if (!d.data) return <ErrorBox error={d.error} onRetry={d.reload} />
  const x = d.data
  if (!x.enabled) return <Empty title="Docker integration disabled">{x.reason}. Set NEXTRACE_DOCKER_ENABLED=true and point NEXTRACE_DOCKER_URL at a read-only docker-socket-proxy.</Empty>
  if (x.error) return <ErrorBox error={`Docker API unavailable: ${x.error}`} onRetry={d.reload} />
  const i = x.info
  return (
    <div className="space-y-3">
      <Note>Read-only access through the Docker Engine API (only container list, stats and inspect). Environment variable values are never shown.</Note>
      <StatGrid cols="grid-cols-2 sm:grid-cols-3 lg:grid-cols-6">
        <Stat label="Engine" value={<span className="text-[15px]">{i.server_version}</span>} sub={`API ${i.api_version}`} /><Stat label="Containers" value={i.containers} sub={`${i.running} running`} />
        <Stat label="Stopped" value={i.stopped} tone={i.stopped ? 'var(--warn)' : undefined} /><Stat label="Images" value={i.images} />
        <Stat label="Storage driver" value={<span className="text-[15px]">{i.storage_driver}</span>} /><Stat label="Host" value={<span className="text-[15px]">{i.name}</span>} sub={`${i.cpus} CPUs · ${fmtBytes(i.memory)}`} />
      </StatGrid>
      <Panel bodyClass="" title="Containers" subtitle={can(user, 'admin') ? 'Click a container to inspect it' : undefined}>
        <DataTable rows={x.containers} rowKey={(c: R) => c.id} clientSort onRowClick={can(user, 'admin') ? (c: R) => setInsp(c.id) : undefined} columns={[
          { key: 'name', label: 'Name', sortable: true, render: (c: R) => <span className="font-medium">{c.name}</span> }, { key: 'image', label: 'Image', render: (c: R) => <Mono>{c.image}</Mono> },
          { key: 'state', label: 'State', sortable: true, render: (c: R) => <Badge status={c.state} /> }, { key: 'health', label: 'Health', render: (c: R) => c.health ? <Badge status={c.health} /> : '—' },
          { key: 'status', label: 'Status', render: (c: R) => <span className="text-muted">{c.status}</span> },
          { key: 'cpu_pct', label: 'CPU', sortable: true, className: 'tabular', render: (c: R) => fmtPct(c.cpu_pct) },
          { key: 'mem_usage', label: 'Memory', sortable: true, className: 'tabular', render: (c: R) => c.mem_usage !== null ? `${fmtBytes(c.mem_usage)}${c.mem_limit ? ` / ${fmtBytes(c.mem_limit)}` : ''}` : '—' },
          { key: 'net', label: 'Net rx / tx', className: 'tabular', render: (c: R) => `${fmtBytes(c.net_rx)} / ${fmtBytes(c.net_tx)}` },
          { key: 'ports', label: 'Ports', render: (c: R) => c.ports.map((p: R) => p.public ? `${p.ip || '0.0.0.0'}:${p.public}→${p.private}/${p.type}` : `${p.private}/${p.type}`).join(', ') || '—' },
          { key: 'networks', label: 'Networks', render: (c: R) => c.networks.join(', ') }, { key: 'restart_count', label: 'Restarts', sortable: true, className: 'tabular' },
          { key: 'created', label: 'Created', render: (c: R) => fmtAgo(c.created) },
        ]} empty={<Empty title="No containers" />} />
      </Panel>
      {insp && <DockerInspect id={insp} onClose={() => setInsp(null)} onNav={() => nav('/utilities/docker')} />}
    </div>
  )
}

function DockerInspect({ id, onClose }: { id: string; onClose: () => void; onNav: () => void }) {
  const d = useApi<R>(`/api/system/docker/${id}`)
  const x = d.data
  return (
    <Modal title={x ? `Container ${x.name}` : 'Container'} onClose={onClose} width={760}>
      {d.loading ? <Loading /> : !x ? <ErrorBox error={d.error} /> : (
        <div className="space-y-3">
          <KV cols={2} items={[['ID', <Mono>{x.id}</Mono>], ['Image', <Mono>{x.image}</Mono>], ['State', <Badge status={x.state?.Status} />], ['Started', fmtTime(x.state?.StartedAt)],
            ['Restart count', x.restart_count], ['Restart policy', x.host_config?.RestartPolicy?.Name || 'no'], ['Network mode', x.host_config?.NetworkMode], ['Privileged', x.host_config?.Privileged ? <span className="text-warn">yes</span> : 'no'],
            ['Added capabilities', (x.host_config?.CapAdd ?? []).join(', ') || 'none'], ['Command', <Mono>{[...(x.entrypoint ?? []), ...(x.command ?? [])].join(' ')}</Mono>]]} />
          <div><div className="lbl mb-1">Networks</div><DataTable rows={Object.entries(x.networks).map(([k, v]: [string, R]) => ({ name: k, ...v }))} rowKey={(n: R) => n.name} columns={[{ key: 'name', label: 'Network' }, { key: 'ip', label: 'IP', render: (n: R) => <Mono>{n.ip}</Mono> }, { key: 'gateway', label: 'Gateway', render: (n: R) => <Mono>{n.gateway}</Mono> }, { key: 'mac', label: 'MAC', render: (n: R) => <Mono>{n.mac}</Mono> }]} /></div>
          <div><div className="lbl mb-1">Mounts</div><DataTable rows={x.mounts} rowKey={(m: R) => m.destination} columns={[{ key: 'type', label: 'Type' }, { key: 'source', label: 'Source', render: (m: R) => <Mono>{m.source}</Mono> }, { key: 'destination', label: 'Destination', render: (m: R) => <Mono>{m.destination}</Mono> }, { key: 'rw', label: 'Mode', render: (m: R) => m.rw ? 'rw' : 'ro' }]} empty={<Empty title="No mounts" />} /></div>
          <div><div className="lbl mb-1">Environment variables (names only)</div><div className="flex flex-wrap gap-1">{x.env_names.map((e: string) => <span key={e} className="mono px-1.5 py-0.5 rounded bg-panel2 border border-line text-[11.5px]">{e}</span>)}</div></div>
        </div>
      )}
    </Modal>
  )
}

export type { Series }
