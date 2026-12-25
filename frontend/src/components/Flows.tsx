import { useState } from 'react'
import { Link } from 'react-router-dom'
import { can, useAuth } from '../App'
import { TimeChart, toPoints } from './charts'
import { rangeBounds, rangeParams, TimeRangePicker, type RangeState } from './TimeRange'
import { Badge, DataTable, Empty, ErrorBox, Loading, Mono, Note, Panel, Stat, StatGrid, Tabs } from './ui'
import { fmtAgo, fmtBps, fmtBytes, fmtNum } from '../lib/format'
import { useApi } from '../lib/hooks'

/* eslint-disable @typescript-eslint/no-explicit-any */
type R = any

const HEALTH: Record<string, { badge: string; label: string }> = {
  disabled: { badge: 'disabled', label: 'Disabled' },
  starting: { badge: 'pending', label: 'Starting' },
  listening: { badge: 'running', label: 'Listening (idle)' },
  waiting_for_exporters: { badge: 'info', label: 'Waiting for exporters' },
  receiving: { badge: 'ok', label: 'Receiving traffic' },
  error: { badge: 'failed', label: 'Error' },
  worker_not_reporting: { badge: 'warning', label: 'Worker not reporting' },
}

export function FlowsView() {
  const { user } = useAuth()
  const [range, setRange] = useState<RangeState>({ preset: '1h' })
  const [by, setBy] = useState('src')
  const [ip, setIp] = useState('')
  const [ipF, setIpF] = useState('')
  const st = useApi<R>('/api/flows/status', undefined, { interval: 10000 })
  const series = useApi<R>('/api/flows/series', { ...rangeParams(range), ip: ipF || undefined }, { interval: 60000 })
  const top = useApi<R[]>('/api/flows/top', { ...rangeParams(range), by, ip: ipF || undefined, limit: 50 }, { interval: 60000 })
  if (!st.data) return st.error ? <ErrorBox error={st.error} onRetry={st.reload} /> : <Loading />
  const s = st.data
  const rt = s.runtime ?? {}
  const h = HEALTH[s.health] ?? HEALTH.starting
  return (
    <div className="space-y-3">
      <Note>{s.explanation}</Note>
      <StatGrid cols="grid-cols-2 sm:grid-cols-3 lg:grid-cols-6">
        <Stat label="Flow collector" value={<Badge status={h.badge} label={h.label} />}
          sub={s.config.enabled ? `bind ${rt.bind_address ?? s.config.bind_address} · NetFlow/IPFIX udp/${s.config.netflow_port} · sFlow udp/${s.config.sflow_port}` : 'enable in Settings › Flow collection'} />
        <Stat label="Exporters seen" value={(rt.exporters ?? []).length || s.exporters.length} sub="since worker start / all time" />
        <Stat label="Last packet" value={<span className="text-[14px]">{rt.last_packet ? fmtAgo(rt.last_packet) : 'never'}</span>} sub={`last stored flow data ${s.last_data ? fmtAgo(s.last_data) : 'never'}`} />
        <Stat label="Datagrams received" value={fmtNum(rt.packets_total ?? 0)} sub={`${fmtNum(rt.records_total ?? 0)} flow records`} />
        <Stat label="Invalid / decode errors" value={`${fmtNum(rt.invalid_packets ?? 0)} / ${fmtNum(rt.decode_errors ?? 0)}`} tone={(rt.invalid_packets || rt.decode_errors) ? 'var(--warn)' : undefined}
          sub={rt.missing_template ? `${fmtNum(rt.missing_template)} data sets waited for a template` : rt.rejected_packets ? `${fmtNum(rt.rejected_packets)} from non-allowed exporters` : (rt.last_decode_error ?? '')} />
        <Stat label="Listener (re)starts" value={rt.restart_count ?? 0} sub={rt.updated_at ? `worker reported ${fmtAgo(rt.updated_at)}` : 'worker has not reported yet'} />
      </StatGrid>
      {s.health === 'waiting_for_exporters' && <Note>The collector is listening and healthy. No exporter has sent a datagram yet: configure NetFlow v5/v9, IPFIX or sFlow export on a router or switch to this server's IP. NexTrace does not assume the Airtel router or the D-Link switch can export flows.</Note>}
      {s.health === 'worker_not_reporting' && <Note tone="warn">The worker has not reported collector status for {Math.round(rt.age_s ?? 0)} s. Check <span className="mono">docker compose ps worker</span> and <span className="mono">docker compose logs worker</span>; this is a NexTrace worker problem, not an exporter problem.</Note>}
      {rt.last_error && s.config.enabled && <Note tone="warn"><b>Last error:</b> {rt.last_error}{rt.last_error_at ? ` (${fmtAgo(rt.last_error_at)})` : ''}{(rt.available_addresses ?? []).length > 0 && <> · addresses available to the worker: <span className="mono">{rt.available_addresses.slice(0, 8).join(', ')}</span></>}</Note>}
      {s.config.enabled && (rt.listeners ?? []).length > 0 && (
        <Panel title="Listeners" bodyClass="">
          <DataTable rows={rt.listeners} rowKey={(l: R) => l.kind} columns={[
            { key: 'protocols', label: 'Protocols' }, { key: 'port', label: 'Socket', render: (l: R) => <Mono>udp/{rt.bind_address}:{l.port}</Mono> },
            { key: 'state', label: 'State', render: (l: R) => <Badge status={(HEALTH[l.state] ?? HEALTH.starting).badge} label={(HEALTH[l.state] ?? HEALTH.starting).label} /> },
            { key: 'packets', label: 'Datagrams', className: 'tabular', render: (l: R) => fmtNum(l.packets) },
            { key: 'last_packet', label: 'Last packet', render: (l: R) => l.last_packet ? fmtAgo(l.last_packet) : 'never' },
            { key: 'since', label: 'Listening since', render: (l: R) => l.since ? fmtAgo(l.since) : '—' },
            { key: 'error', label: 'Error', render: (l: R) => l.error ? <span className="text-crit text-[12px]">{l.error}</span> : '—' },
          ]} />
        </Panel>
      )}
      {!s.config.enabled && <Note tone="warn">Flow collection is off. {can(user, 'admin') ? <Link className="text-accent" to="/settings/flows">Enable it in Settings</Link> : 'An administrator can enable it in Settings.'}, then point your router's NetFlow v5/v9, IPFIX or sFlow export at this server's IP (UDP 2055 for NetFlow/IPFIX, UDP 6343 for sFlow).</Note>}
      {s.exporters.length > 0 && (
        <Panel title="Exporters" bodyClass="">
          <DataTable rows={s.exporters} rowKey={(e: R) => e.id} columns={[
            { key: 'address', label: 'Exporter', render: (e: R) => <Mono>{e.address}</Mono> }, { key: 'protocol', label: 'Protocol' },
            { key: 'sampling_rate', label: 'Sampling', render: (e: R) => e.sampling_rate ? `1:${e.sampling_rate}` : 'unsampled / per record' },
            { key: 'packets', label: 'Datagrams', className: 'tabular', render: (e: R) => fmtNum(e.packets) }, { key: 'flows', label: 'Flow records', className: 'tabular', render: (e: R) => fmtNum(e.flows) },
            { key: 'last_seen', label: 'Last seen', render: (e: R) => fmtAgo(e.last_seen) },
          ]} />
        </Panel>
      )}
      <Panel title={ipF ? <span>Traffic for <Mono>{ipF}</Mono></span> : 'Total exported traffic'} subtitle="Byte counts from flow records, scaled by the exporter's sampling rate"
        actions={<>
          <form className="flex gap-1" onSubmit={(e) => { e.preventDefault(); setIpF(ip.trim()) }}><input className="inp w-40 mono" placeholder="Filter by IP" value={ip} onChange={(e) => setIp(e.target.value)} /><button className="btn btn-sm">Apply</button>{ipF && <button type="button" className="btn btn-sm" onClick={() => { setIp(''); setIpF('') }}>Clear</button>}</form>
          <TimeRangePicker value={range} onChange={setRange} />
        </>}>
        {!series.data ? <Loading /> : series.data.points.length === 0 ? <Empty title="No flow records in this range" /> : (
          <TimeChart height={240} start={rangeBounds(range)[0]} end={rangeBounds(range)[1]} yFormat={(v) => fmtBps(v, 0)} legend series={ipF ? [
            { name: 'Received', data: toPoints(series.data.points, (p: R) => p.ts, (p: R) => p.rx_bps), color: '--s1', area: true },
            { name: 'Sent', data: toPoints(series.data.points, (p: R) => p.ts, (p: R) => p.tx_bps), color: '--s2' },
          ] : [{ name: 'All flows', data: toPoints(series.data.points, (p: R) => p.ts, (p: R) => p.rx_bps), color: '--s1', area: true }]} />
        )}
      </Panel>
      <Panel bodyClass="" title="Top talkers" actions={<Tabs value={by} onChange={setBy} tabs={[{ id: 'src', label: 'Sources' }, { id: 'dst', label: 'Destinations' }, { id: 'port', label: 'Services' }, { id: 'conversation', label: 'Conversations' }]} />}>
        {!top.data ? <Loading /> : <DataTable rows={top.data} rowKey={(r: R) => r.key} maxHeight={480} columns={[
          { key: 'key', label: by === 'port' ? 'Protocol / port' : by === 'conversation' ? 'Conversation' : 'Address', render: (r: R) => <span className="mono text-[12px]">{r.key}</span> },
          { key: 'bytes', label: 'Bytes', className: 'tabular', render: (r: R) => fmtBytes(r.bytes) }, { key: 'packets', label: 'Packets', className: 'tabular', render: (r: R) => fmtNum(r.packets) },
          { key: 'flows', label: 'Flows', className: 'tabular', render: (r: R) => fmtNum(r.flows) },
        ]} empty={<Empty title="No flow records in this range" />} />}
      </Panel>
    </div>
  )
}
