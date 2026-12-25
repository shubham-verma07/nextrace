import { Download } from 'lucide-react'
import { useMemo, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { TimeChart, type Series } from './charts'
import { rangeParams, TimeRangePicker, type RangeState } from './TimeRange'
import { Badge, DataTable, Empty, ErrorBox, Loading, Mono, Note, Panel, Stat, StatGrid, type Column } from './ui'
import { download } from '../lib/api'
import { fmtAgo, fmtBps, fmtBytes, fmtPct } from '../lib/format'
import { useApi, useLocalState } from '../lib/hooks'

/* eslint-disable @typescript-eslint/no-explicit-any */
type R = any
const bpsAxis = (v: number) => fmtBps(v, 0)
const SCOPE_LABEL: Record<string, string> = { total: 'Total', internet: 'Internet', lan: 'LAN', vpn: 'VPN', unclassified: 'Unclassified', localhost: 'Localhost', multicast: 'Multicast' }
const SCOPE_COLOR: Record<string, string> = { total: '--s7', internet: '--s1', lan: '--s2', vpn: '--s4', unclassified: '--s8', multicast: '--s5', localhost: '--s6' }

function NoAgents() {
  return <Empty title="No endpoint telemetry yet">Per-device bandwidth comes only from NexTrace endpoint agents, which measure each machine's own interfaces. Nothing is estimated from router totals. <Link className="link" to="/agents">Enroll an agent</Link> to start.</Empty>
}

function useRange(key: string): [RangeState, (r: RangeState) => void] {
  return useLocalState<RangeState>(`nt.ep.range.${key}`, { preset: '24h' })
}

function ScopeChart({ path, scopes, range, height = 240, perDir = false }: { path: string; scopes: string[]; range: RangeState; height?: number; perDir?: boolean }) {
  const d = useApi<R>(path, { scopes: scopes.join(','), ...rangeParams(range) }, { interval: range.preset !== 'custom' ? 60000 : undefined })
  const series = useMemo(() => {
    if (!d.data) return []
    const out: Series[] = []
    for (const sc of scopes) {
      const pts: R[] = d.data.series[sc] ?? []
      const ts = (p: R) => new Date(p.ts).getTime()
      if (perDir) {
        out.push({ name: `${SCOPE_LABEL[sc]} download`, color: SCOPE_COLOR[sc], area: true, data: pts.map((p) => [ts(p), p.rx_bps]) })
        out.push({ name: `${SCOPE_LABEL[sc]} upload`, color: SCOPE_COLOR[sc], dashed: true, data: pts.map((p) => [ts(p), p.tx_bps]) })
      } else {
        out.push({ name: SCOPE_LABEL[sc], color: SCOPE_COLOR[sc], area: sc === 'total', data: pts.map((p) => [ts(p), p.rx_bps + p.tx_bps]) })
      }
    }
    return out
  }, [d.data, scopes, perDir])
  if (d.loading && !d.data) return <Loading />
  if (!d.data) return <ErrorBox error={d.error} onRetry={d.reload} />
  if (!series.some((s) => s.data.length)) return <Empty title="No samples in this range" />
  return (
    <div>
      <TimeChart series={series} height={height} yFormat={bpsAxis} />
      <div className="text-[11.5px] text-faint mt-1">Average rate per {d.data.bucket_s}s bucket (from {d.data.granularity} rollups).</div>
    </div>
  )
}

const bytesCell = (v: R) => fmtBytes(v?.total_bytes)

export function EndpointOverview() {
  const ov = useApi<R>('/api/endpoint-traffic/overview', undefined, { interval: 30000 })
  const [range, setRange] = useRange('overview')
  const top = useApi<R[]>('/api/endpoint-traffic/top', { kind: 'devices', limit: 10, ...rangeParams(range) })
  const apps = useApi<R[]>('/api/endpoint-traffic/top', { kind: 'apps', limit: 10, ...rangeParams(range) })
  if (ov.loading && !ov.data) return <Loading />
  if (!ov.data) return <ErrorBox error={ov.error} onRetry={ov.reload} />
  const o = ov.data
  const t = o.today, m = o.month
  return (
    <div className="space-y-3">
      <StatGrid cols="grid-cols-2 sm:grid-cols-4 lg:grid-cols-8">
        <Stat label="Download now" value={fmtBps(o.current.rx_bps)} />
        <Stat label="Upload now" value={fmtBps(o.current.tx_bps)} />
        <Stat label="Internet now" value={fmtBps(o.internet_now.rx_bps + o.internet_now.tx_bps)} />
        <Stat label="LAN now" value={fmtBps(o.lan_now.rx_bps + o.lan_now.tx_bps)} />
        <Stat label="Total today" value={fmtBytes(t.total.total_bytes)} sub={`↓ ${fmtBytes(t.total.rx_bytes)} ↑ ${fmtBytes(t.total.tx_bytes)}`} />
        <Stat label="Internet today" value={fmtBytes(t.internet.total_bytes)} sub={`↓ ${fmtBytes(t.internet.rx_bytes)} ↑ ${fmtBytes(t.internet.tx_bytes)}`} />
        <Stat label="Month total" value={fmtBytes(m.total.total_bytes)} sub={`Internet ${fmtBytes(m.internet.total_bytes)}`} />
        <Stat label="Agents online" value={`${o.agents.online} / ${o.agents.enrolled}`} sub={`${o.agents.reporting} reporting`} />
      </StatGrid>
      {!o.has_data && <NoAgents />}
      <Note>{o.boundary} “Today” starts at midnight {o.period.timezone}. Internet, LAN, VPN and unclassified add up to the total; localhost is reported separately.</Note>
      <Panel title="Endpoint traffic by category" actions={<TimeRangePicker value={range} onChange={setRange} presets={['1h', '6h', '24h', '7d', '30d']} />}>
        <ScopeChart path="/api/endpoint-traffic/series" scopes={['total', 'internet', 'lan', 'vpn', 'unclassified']} range={range} height={280} />
      </Panel>
      <Panel title="Today by category" bodyClass="">
        <DataTable rows={['internet', 'lan', 'vpn', 'multicast', 'unclassified', 'total', 'localhost'].map((s) => ({ scope: s, ...t[s] }))} rowKey={(r: R) => r.scope} columns={[
          { key: 'scope', label: 'Category', render: (r: R) => <span className={r.scope === 'total' ? 'font-semibold' : ''}>{SCOPE_LABEL[r.scope]}{r.scope === 'localhost' ? ' (not in total)' : ''}</span> },
          { key: 'rx', label: 'Download', render: (r: R) => fmtBytes(r.rx_bytes) },
          { key: 'tx', label: 'Upload', render: (r: R) => fmtBytes(r.tx_bytes) },
          { key: 'tot', label: 'Total', render: (r: R) => fmtBytes(r.total_bytes) },
          { key: 'pct', label: 'Share of total', render: (r: R) => r.scope === 'total' || r.scope === 'localhost' || !t.total.total_bytes ? '—' : fmtPct((r.total_bytes / t.total.total_bytes) * 100) },
        ]} />
      </Panel>
      <div className="grid gap-3 lg:grid-cols-2">
        <Panel title="Top devices" bodyClass="">
          {top.data ? <DataTable rows={top.data} rowKey={(r: R) => r.agent_id} columns={[
            { key: 'hostname', label: 'Device', render: (r: R) => <Link className="link" to={`/bandwidth?tab=devices&agent=${r.agent_id}`}>{r.hostname}</Link> },
            { key: 'rx', label: 'Download', render: (r: R) => fmtBytes(r.rx_bytes) },
            { key: 'tx', label: 'Upload', render: (r: R) => fmtBytes(r.tx_bytes) },
            { key: 'total', label: 'Total', render: (r: R) => fmtBytes(r.total_bytes) },
          ]} empty={<Empty title="No data" />} /> : <Loading />}
        </Panel>
        <Panel title="Top applications" bodyClass="">
          {apps.data ? <DataTable rows={apps.data} rowKey={(r: R) => `${r.agent_id}:${r.app}`} columns={[
            { key: 'app', label: 'Application', render: (r: R) => r.unattributed ? <span className="text-muted">(unattributed)</span> : r.app },
            { key: 'hostname', label: 'Device' },
            { key: 'total', label: 'Total', render: (r: R) => fmtBytes(r.total_bytes) },
            { key: 'internet', label: 'Internet', render: (r: R) => fmtBytes(r.internet_bytes) },
          ]} empty={<Empty title="No data" />} /> : <Loading />}
        </Panel>
      </div>
    </div>
  )
}

function DeviceDetail({ agentId, range }: { agentId: number; range: RangeState }) {
  const apps = useApi<R>('/api/endpoint-traffic/applications', { agent_id: agentId, limit: 50, ...rangeParams(range) })
  const daily = useApi<R>('/api/endpoint-traffic/usage', { period: 'daily', count: 30, agent_id: agentId })
  return (
    <div className="space-y-3">
      <Panel title="Download and upload by category">
        <ScopeChart path={`/api/endpoint-traffic/devices/${agentId}/series`} scopes={['total', 'internet', 'lan']} range={range} perDir />
      </Panel>
      <Panel title="Applications on this device" bodyClass="">
        {apps.data ? <AppTable rows={apps.data.rows} showDevice={false} /> : <Loading />}
      </Panel>
      <Panel title="Daily usage (last 30 days)" bodyClass="">
        {daily.data ? <DataTable rows={[...daily.data.rows].reverse()} rowKey={(r: R) => r.period} maxHeight={320} columns={[
          { key: 'period', label: `Day (${daily.data.timezone})` },
          ...['total', 'internet', 'lan', 'vpn', 'unclassified'].map((s) => ({ key: s, label: SCOPE_LABEL[s], render: (r: R) => fmtBytes((r[s]?.rx_bytes ?? 0) + (r[s]?.tx_bytes ?? 0)) })),
        ]} empty={<Empty title="No daily rollups yet" />} /> : <Loading />}
      </Panel>
    </div>
  )
}

export function EndpointDevices() {
  const [sp, setSp] = useSearchParams()
  const agent = sp.get('agent') ? Number(sp.get('agent')) : null
  const [range, setRange] = useRange('devices')
  const d = useApi<R[]>('/api/endpoint-traffic/devices', rangeParams(range), { interval: 30000 })
  const cols: Column<R>[] = [
    { key: 'hostname', label: 'Device', sortable: true, render: (r) => <span className="font-medium">{r.hostname}</span> },
    { key: 'state', label: 'Agent', sortable: true, render: (r) => <Badge status={r.state === 'revoked' ? 'disabled' : r.state} label={r.state === 'revoked' ? 'Revoked' : undefined} /> },
    { key: 'ip', label: 'IP', render: (r) => <Mono>{r.ip ?? '—'}</Mono> },
    { key: 'mac', label: 'MAC', render: (r) => <Mono>{r.mac ?? '—'}</Mono> },
    { key: 'os', label: 'OS', render: (r) => r.os || r.platform },
    { key: 'interfaces', label: 'Active interfaces', render: (r) => r.interfaces ?? '—' },
    { key: 'rx_now', label: 'Download now', sortable: true, sortValue: (r) => r.current.rx_bps, render: (r) => fmtBps(r.current.rx_bps) },
    { key: 'tx_now', label: 'Upload now', sortable: true, sortValue: (r) => r.current.tx_bps, render: (r) => fmtBps(r.current.tx_bps) },
    { key: 'total', label: 'Total', sortable: true, sortValue: (r) => r.total.total_bytes, render: (r) => bytesCell(r.total) },
    { key: 'internet', label: 'Internet', sortable: true, sortValue: (r) => r.internet.total_bytes, render: (r) => bytesCell(r.internet) },
    { key: 'lan', label: 'LAN', sortable: true, sortValue: (r) => r.lan.total_bytes, render: (r) => bytesCell(r.lan) },
    { key: 'vpn', label: 'VPN', sortable: true, sortValue: (r) => r.vpn.total_bytes, render: (r) => bytesCell(r.vpn) },
    { key: 'top', label: 'Top apps', render: (r) => r.top_apps.map((a: R) => a.app).join(', ') || '—' },
    { key: 'last', label: 'Last metrics', sortable: true, sortValue: (r) => r.last_metrics_at, render: (r) => fmtAgo(r.last_metrics_at) },
  ]
  const sel = d.data?.find((r) => r.agent_id === agent)
  return (
    <div className="space-y-3">
      <Panel title="Endpoint devices" subtitle="Bytes in the selected range, measured by each device's own agent" bodyClass=""
        actions={<div className="flex gap-2"><TimeRangePicker value={range} onChange={setRange} presets={['1h', '6h', '24h', '7d', '30d']} />
          <button className="btn btn-sm" onClick={() => download('/api/endpoint-traffic/report.csv', { kind: 'devices', ...rangeParams(range) })}><Download size={13} /> CSV</button></div>}>
        {d.loading && !d.data ? <Loading /> : !d.data ? <ErrorBox error={d.error} onRetry={d.reload} /> :
          <DataTable columns={cols} rows={d.data} rowKey={(r) => r.agent_id} clientSort onRowClick={(r) => setSp({ tab: 'devices', agent: String(r.agent_id) })} empty={<NoAgents />} />}
      </Panel>
      {agent && (
        <div className="space-y-2">
          <div className="flex items-center justify-between">
            <div className="text-[14px] font-semibold">{sel?.hostname ?? `Agent #${agent}`}{sel?.device_id ? <> · <Link className="link font-normal text-[12.5px]" to={`/devices/${sel.device_id}`}>Device Inventory</Link></> : null} · <Link className="link font-normal text-[12.5px]" to={`/agents/${agent}`}>Agent</Link></div>
            <button className="btn btn-sm" onClick={() => setSp({ tab: 'devices' })}>Close</button>
          </div>
          <DeviceDetail agentId={agent} range={range} />
        </div>
      )}
    </div>
  )
}

function AppTable({ rows, showDevice = true }: { rows: R[]; showDevice?: boolean }) {
  const cols: Column<R>[] = [
    { key: 'app', label: 'Application', sortable: true, render: (r) => r.unattributed ? <span className="text-muted" title="Measured on the interface but not attributable to a process (for example short-lived sockets or kernel traffic)">(unattributed)</span> : <span title={r.exe_path ?? ''}>{r.app}</span> },
    ...(showDevice ? [{ key: 'hostname', label: 'Device', sortable: true } as Column<R>] : []),
    { key: 'rx', label: 'Download', sortable: true, sortValue: (r) => r.rx_bytes, render: (r) => fmtBytes(r.rx_bytes) },
    { key: 'tx', label: 'Upload', sortable: true, sortValue: (r) => r.tx_bytes, render: (r) => fmtBytes(r.tx_bytes) },
    { key: 'total', label: 'Total', sortable: true, sortValue: (r) => r.total_bytes, render: (r) => fmtBytes(r.total_bytes) },
    { key: 'internet', label: 'Internet', sortable: true, sortValue: (r) => r.internet_bytes, render: (r) => fmtBytes(r.internet_bytes) },
    { key: 'lan', label: 'LAN', sortable: true, sortValue: (r) => r.lan_bytes, render: (r) => fmtBytes(r.lan_bytes) },
    { key: 'vpn', label: 'VPN', sortable: true, sortValue: (r) => r.vpn_bytes, render: (r) => fmtBytes(r.vpn_bytes) },
    { key: 'protocols', label: 'Protocols', render: (r) => (r.protocols ?? []).join?.(', ') ?? r.protocols ?? '—' },
    { key: 'dest', label: 'Top destinations', render: (r) => <Mono>{(r.destinations ?? []).slice(0, 3).map((x: R) => (typeof x === 'string' ? x : x.addr ?? x.ip)).join(', ') || '—'}</Mono> },
    { key: 'confidence', label: 'Source', render: (r) => r.confidence ?? '—' },
  ]
  return <DataTable columns={cols} rows={rows} rowKey={(r) => `${r.agent_id}:${r.app}`} clientSort maxHeight={520} empty={<Empty title="No application data in this range">Application attribution needs an agent with app collection enabled.</Empty>} />
}

export function EndpointApplications() {
  const [range, setRange] = useRange('apps')
  const [cat, setCat] = useState('')
  const d = useApi<R>('/api/endpoint-traffic/applications', { category: cat || undefined, limit: 500, ...rangeParams(range) })
  return (
    <Panel title="Applications" subtitle={d.data?.note} bodyClass=""
      actions={<div className="flex gap-2">
        <select className="inp" value={cat} onChange={(e) => setCat(e.target.value)} aria-label="Category">
          <option value="">All categories</option>{['internet', 'lan', 'vpn', 'unclassified'].map((c) => <option key={c} value={c}>{SCOPE_LABEL[c]}</option>)}
        </select>
        <TimeRangePicker value={range} onChange={setRange} presets={['1h', '6h', '24h', '7d', '30d']} />
        <button className="btn btn-sm" onClick={() => download('/api/endpoint-traffic/report.csv', { kind: 'apps', ...rangeParams(range) })}><Download size={13} /> CSV</button>
      </div>}>
      {d.loading && !d.data ? <Loading /> : !d.data ? <ErrorBox error={d.error} onRetry={d.reload} /> : <AppTable rows={d.data.rows} />}
    </Panel>
  )
}

const CATEGORY_NOTE: Record<string, string> = {
  internet: 'Traffic each endpoint routed through its default gateway to a public address. LAN and VPN traffic are excluded.',
  lan: 'Traffic to addresses on directly connected subnets (or subnets listed in Settings › Endpoint agents). It never leaves the local network.',
  vpn: 'Traffic carried by VPN tunnel interfaces, measured on the tunnel. The encrypted outer packets on the physical uplink are not counted twice.',
}

export function EndpointCategory({ scope }: { scope: 'internet' | 'lan' | 'vpn' }) {
  const [range, setRange] = useRange(scope)
  const d = useApi<R[]>('/api/endpoint-traffic/devices', rangeParams(range))
  const apps = useApi<R>('/api/endpoint-traffic/applications', { category: scope, limit: 25, ...rangeParams(range) })
  const rows = (d.data ?? []).filter((r) => r[scope].total_bytes > 0).sort((a, b) => b[scope].total_bytes - a[scope].total_bytes)
  const sum = rows.reduce((a, r) => a + r[scope].total_bytes, 0)
  return (
    <div className="space-y-3">
      <Note>{CATEGORY_NOTE[scope]}</Note>
      <Panel title={`${SCOPE_LABEL[scope]} traffic`} actions={<TimeRangePicker value={range} onChange={setRange} presets={['1h', '6h', '24h', '7d', '30d']} />}>
        <ScopeChart path="/api/endpoint-traffic/series" scopes={[scope]} range={range} perDir />
      </Panel>
      <div className="grid gap-3 lg:grid-cols-2">
        <Panel title={`Devices · ${fmtBytes(sum)} in range`} bodyClass="">
          {d.data ? <DataTable rows={rows} rowKey={(r: R) => r.agent_id} columns={[
            { key: 'hostname', label: 'Device', render: (r: R) => <Link className="link" to={`/bandwidth?tab=devices&agent=${r.agent_id}`}>{r.hostname}</Link> },
            { key: 'rx', label: 'Download', render: (r: R) => fmtBytes(r[scope].rx_bytes) },
            { key: 'tx', label: 'Upload', render: (r: R) => fmtBytes(r[scope].tx_bytes) },
            { key: 'tot', label: 'Total', render: (r: R) => fmtBytes(r[scope].total_bytes) },
            { key: 'share', label: 'Share', render: (r: R) => sum ? fmtPct((r[scope].total_bytes / sum) * 100) : '—' },
          ]} empty={d.data.length ? <Empty title={`No ${SCOPE_LABEL[scope]} traffic in this range`} /> : <NoAgents />} /> : <Loading />}
        </Panel>
        <Panel title="Applications" bodyClass="">
          {apps.data ? <DataTable rows={apps.data.rows} rowKey={(r: R) => `${r.agent_id}:${r.app}`} columns={[
            { key: 'app', label: 'Application', render: (r: R) => r.unattributed ? <span className="text-muted">(unattributed)</span> : r.app },
            { key: 'hostname', label: 'Device' },
            { key: 'b', label: SCOPE_LABEL[scope], render: (r: R) => fmtBytes(r[`${scope}_bytes`]) },
          ]} empty={<Empty title="No data" />} /> : <Loading />}
        </Panel>
      </div>
    </div>
  )
}

export function EndpointInterfaces() {
  const d = useApi<R[]>('/api/endpoint-traffic/interfaces', undefined, { interval: 30000 })
  if (d.loading && !d.data) return <Loading />
  if (!d.data) return <ErrorBox error={d.error} onRetry={d.reload} />
  if (!d.data.length) return null
  return (
    <Panel title="Endpoint interfaces (agents)" subtitle="Only interfaces marked “counted” (physical uplinks) contribute to totals." bodyClass="">
      <DataTable rows={d.data} rowKey={(r: R) => `${r.agent_id}:${r.name}`} maxHeight={480} columns={[
        { key: 'hostname', label: 'Device', render: (r: R) => <Link className="link" to={`/agents/${r.agent_id}`}>{r.hostname}</Link> },
        { key: 'name', label: 'Interface', render: (r: R) => <span title={r.description ?? ''}>{r.name}{r.is_default_route ? <span className="ml-1 text-[11px] text-muted">(default)</span> : null}</span> },
        { key: 'if_type', label: 'Type' },
        { key: 'counted', label: 'Counted', render: (r: R) => r.counted ? 'Yes' : 'No' },
        { key: 'state', label: 'State', render: (r: R) => <Badge status={r.state} /> },
        { key: 'speed', label: 'Speed', render: (r: R) => r.speed_mbps ? `${r.speed_mbps} Mbps` : '—' },
        { key: 'rx', label: 'Download', render: (r: R) => r.rx_bps == null ? '—' : fmtBps(r.rx_bps) },
        { key: 'tx', label: 'Upload', render: (r: R) => r.tx_bps == null ? '—' : fmtBps(r.tx_bps) },
        { key: 'util', label: 'Utilization', render: (r: R) => r.utilization_pct == null ? '—' : fmtPct(r.utilization_pct) },
        { key: 'ts', label: 'Sample', render: (r: R) => fmtAgo(r.sample_ts) },
      ]} />
    </Panel>
  )
}

export function EndpointReports() {
  const [range, setRange] = useRange('reports')
  const [period, setPeriod] = useState<'daily' | 'monthly'>('daily')
  const u = useApi<R>('/api/endpoint-traffic/usage', { period, count: period === 'daily' ? 31 : 12 })
  const scopes = ['total', 'internet', 'lan', 'vpn', 'unclassified']
  return (
    <div className="space-y-3">
      <Panel title="Exports" actions={<TimeRangePicker value={range} onChange={setRange} presets={['24h', '7d', '30d']} />}>
        <div className="flex flex-wrap gap-2">
          <button className="btn btn-sm" onClick={() => download('/api/endpoint-traffic/report.csv', { kind: 'devices', ...rangeParams(range) })}><Download size={13} /> Per-device usage (CSV)</button>
          <button className="btn btn-sm" onClick={() => download('/api/endpoint-traffic/report.csv', { kind: 'apps', ...rangeParams(range) })}><Download size={13} /> Applications (CSV)</button>
          <button className="btn btn-sm" onClick={() => download('/api/endpoint-traffic/report.csv', { kind: 'daily' })}><Download size={13} /> Daily totals, 90 days (CSV)</button>
        </div>
        <div className="text-[12px] text-muted mt-2">Interface and flow reports for routers and switches are under <Link className="link" to="/reports">Reports</Link>.</div>
      </Panel>
      <Panel title={period === 'daily' ? 'Daily usage' : 'Monthly usage'} bodyClass=""
        actions={<select className="inp" value={period} onChange={(e) => setPeriod(e.target.value as 'daily' | 'monthly')} aria-label="Period"><option value="daily">Daily</option><option value="monthly">Monthly</option></select>}>
        {u.data ? <DataTable rows={[...u.data.rows].reverse()} rowKey={(r: R) => r.period} columns={[
          { key: 'period', label: `${period === 'daily' ? 'Day' : 'Month'} (${u.data.timezone})` },
          ...scopes.flatMap((s) => [{ key: `${s}`, label: SCOPE_LABEL[s], render: (r: R) => <span title={`↓ ${fmtBytes(r[s]?.rx_bytes ?? 0)} ↑ ${fmtBytes(r[s]?.tx_bytes ?? 0)}`}>{fmtBytes((r[s]?.rx_bytes ?? 0) + (r[s]?.tx_bytes ?? 0))}</span> }]),
        ]} empty={<NoAgents />} /> : <Loading />}
      </Panel>
    </div>
  )
}
