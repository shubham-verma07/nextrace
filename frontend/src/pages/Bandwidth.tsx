import { Settings2 } from 'lucide-react'
import { useEffect, useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { can, useAuth } from '../App'
import { TimeChart, type Series } from '../components/charts'
import { rangeParams, TimeRangePicker, type RangeState } from '../components/TimeRange'
import { Badge, DataTable, Empty, ErrorBox, Field, Loading, Modal, Mono, Note, PageHeader, Panel, Stat, StatGrid, Tabs, useToast, type Column } from '../components/ui'
import { patch } from '../lib/api'
import { FlowsView } from '../components/Flows'
import { EndpointApplications, EndpointCategory, EndpointDevices, EndpointInterfaces, EndpointOverview, EndpointReports } from '../components/EndpointTraffic'
import { useSearchParams } from 'react-router-dom'
import { fmtAgo, fmtBps, fmtBytes, fmtNum, fmtPct, fmtTime } from '../lib/format'
import { useApi, useLocalState } from '../lib/hooks'

/* eslint-disable @typescript-eslint/no-explicit-any */
type R = any
const bpsAxis = (v: number) => fmtBps(v, 0)
const pctAxis = (v: number) => `${v.toFixed(0)}%`

export function TrafficCharts({ ids, range, view = 'split' }: { ids: number[]; range: RangeState; view?: string }) {
  const live = range.preset !== 'custom'
  const d = useApi<R>(ids.length ? '/api/bandwidth/series' : null, { ids: ids.join(','), ...rangeParams(range) }, { interval: live ? 30000 : undefined })
  const charts = useMemo(() => {
    if (!d.data) return null
    const series: R[] = d.data.series
    const ts = (p: R) => new Date(p.ts).getTime()
    const label = (s: R) => `${s.interface.device_name} · ${s.interface.name}`
    if (series.length === 1) {
      const s = series[0]
      return {
        traffic: [
          { name: 'Download (in)', color: '--s1', area: true, data: s.points.map((p: R) => [ts(p), p.rx_bps]) },
          { name: 'Upload (out)', color: '--s3', area: true, data: s.points.map((p: R) => [ts(p), p.tx_bps]) },
        ] as Series[],
        combined: [{ name: 'Combined', color: '--s7', area: true, data: s.points.map((p: R) => [ts(p), (p.rx_bps ?? 0) + (p.tx_bps ?? 0)]) }] as Series[],
        util: [{ name: 'Utilization', color: '--s2', data: s.points.map((p: R) => [ts(p), p.util_pct]) }] as Series[],
        errors: [
          { name: 'Errors', color: '--s8', type: 'bar', data: s.points.map((p: R) => [ts(p), p.errors]) },
          { name: 'Drops', color: '--s4', type: 'bar', data: s.points.map((p: R) => [ts(p), p.drops]) },
        ] as Series[],
      }
    }
    return {
      traffic: series.map((s, i) => ({ name: `${label(s)} in`, color: `--s${(i % 8) + 1}`, data: s.points.map((p: R) => [ts(p), p.rx_bps]) })) as Series[],
      combined: series.map((s, i) => ({ name: `${label(s)} out`, color: `--s${(i % 8) + 1}`, dashed: true, data: s.points.map((p: R) => [ts(p), p.tx_bps]) })) as Series[],
      util: series.map((s, i) => ({ name: label(s), color: `--s${(i % 8) + 1}`, data: s.points.map((p: R) => [ts(p), p.util_pct]) })) as Series[],
      errors: series.map((s, i) => ({ name: label(s), color: `--s${(i % 8) + 1}`, type: 'bar', data: s.points.map((p: R) => [ts(p), (p.errors ?? 0) + (p.drops ?? 0)]) })) as Series[],
    }
  }, [d.data])
  if (!ids.length) return <Empty title="Select one or more interfaces">Tick interfaces in the table to chart and compare them (up to 8).</Empty>
  if (d.loading && !d.data) return <Loading />
  if (!d.data || !charts) return <ErrorBox error={d.error} onRetry={d.reload} />
  const start = new Date(d.data.start).getTime()
  const end = new Date(d.data.end).getTime()
  const single = d.data.series.length === 1
  const anyUtil = d.data.series.some((s: R) => s.points.some((p: R) => p.util_pct !== null))
  const spikes = d.data.series.flatMap((s: R) => s.stats.spikes.map((x: R) => ({ ...x, iface: `${s.interface.device_name} · ${s.interface.name}` })))
  return (
    <div className="space-y-3">
      <div className="text-[12px] text-muted">Resolution {d.data.bucket_s}s buckets · source: {[...new Set(d.data.series.map((s: R) => s.interface.data_source))].join(', ')}</div>
      {(view === 'split' || view === 'traffic') && (
        <div>
          <div className="text-[12px] text-muted mb-1">{single ? 'Download / upload' : 'Incoming traffic (comparison)'}</div>
          <TimeChart series={charts.traffic} height={260} yFormat={bpsAxis} yMin={0} start={start} end={end}
            markers={spikes.slice(0, 50).map((s: R) => ({ ts: new Date(s.ts).getTime(), kind: 'spike' as const, label: `Spike ${fmtBps(s.bps)} (${s.factor}x avg) · ${s.iface}` }))} />
        </div>
      )}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
        <div><div className="text-[12px] text-muted mb-1">{single ? 'Combined traffic' : 'Outgoing traffic (comparison)'}</div><TimeChart series={charts.combined} height={190} zoom={false} yFormat={bpsAxis} yMin={0} start={start} end={end} /></div>
        <div><div className="text-[12px] text-muted mb-1">Utilization</div>
          {anyUtil ? <TimeChart series={charts.util} height={190} zoom={false} yFormat={pctAxis} yMin={0} start={start} end={end} /> : <Empty title="Interface speed unknown">Set a speed override to compute utilization.</Empty>}</div>
      </div>
      <div><div className="text-[12px] text-muted mb-1">Errors and drops per bucket</div><TimeChart series={charts.errors} height={140} zoom={false} yFormat={(v) => fmtNum(v)} yMin={0} start={start} end={end} /></div>
      <div className="border border-line rounded-md">
        <DataTable rows={d.data.series} rowKey={(s: R) => s.interface.id} columns={[
          { key: 'i', label: 'Interface', render: (s: R) => `${s.interface.device_name} · ${s.interface.name}` },
          { key: 'rxa', label: 'Avg in', className: 'tabular', render: (s: R) => fmtBps(s.stats.rx_avg) },
          { key: 'txa', label: 'Avg out', className: 'tabular', render: (s: R) => fmtBps(s.stats.tx_avg) },
          { key: 'rxp', label: 'Peak in', className: 'tabular', render: (s: R) => <span title={fmtTime(s.stats.rx_peak_ts)}>{fmtBps(s.stats.rx_peak)}</span> },
          { key: 'txp', label: 'Peak out', className: 'tabular', render: (s: R) => <span title={fmtTime(s.stats.tx_peak_ts)}>{fmtBps(s.stats.tx_peak)}</span> },
          { key: 'rxt', label: 'Received', className: 'tabular', render: (s: R) => fmtBytes(s.stats.rx_total) },
          { key: 'txt', label: 'Sent', className: 'tabular', render: (s: R) => fmtBytes(s.stats.tx_total) },
          { key: 'u', label: 'Peak util.', className: 'tabular', render: (s: R) => fmtPct(s.stats.util_peak) },
          { key: 'e', label: 'Errors / drops', className: 'tabular', render: (s: R) => `${fmtNum(s.stats.errors)} / ${fmtNum(s.stats.drops)}` },
          { key: 'sp', label: 'Spikes', className: 'tabular', render: (s: R) => s.stats.spikes.length },
        ]} />
      </div>
    </div>
  )
}

export function InterfaceSettings({ iface, onClose, onSaved }: { iface: R; onClose: () => void; onSaved: () => void }) {
  const [mon, setMon] = useState<boolean>(iface.monitored)
  const [thr, setThr] = useState<string>(iface.util_threshold_pct ?? '')
  const [spd, setSpd] = useState<string>(iface.speed_override_bps ? String(iface.speed_override_bps / 1e6) : '')
  const [err, setErr] = useState<string | null>(null)
  return (
    <Modal title={`Interface ${iface.name}`} onClose={onClose} width={440} footer={<><button className="btn" onClick={onClose}>Cancel</button><button className="btn btn-primary" onClick={async () => {
      try {
        await patch(`/api/bandwidth/interfaces/${iface.id}`, { monitored: mon, util_threshold_pct: thr === '' ? null : Number(thr), speed_override_bps: spd === '' ? null : Math.round(Number(spd) * 1e6) })
        onSaved()
      } catch (e) { setErr((e as Error).message) }
    }}>Save</button></>}>
      <label className="flex items-center gap-2 mb-3"><input type="checkbox" checked={mon} onChange={(e) => setMon(e.target.checked)} />Monitor this interface (alerts for down, errors, drops, utilization and spikes)</label>
      <div className="grid grid-cols-2 gap-3">
        <Field label="Utilization alert (%)" hint="Empty = global rule threshold"><input className="inp w-full" type="number" value={thr} onChange={(e) => setThr(e.target.value)} /></Field>
        <Field label="Speed override (Mbps)" hint={`Detected: ${iface.speed_bps ? fmtBps(iface.speed_bps, 0) : 'unknown'}`}><input className="inp w-full" type="number" value={spd} onChange={(e) => setSpd(e.target.value)} /></Field>
      </div>
      <ErrorBox error={err} />
    </Modal>
  )
}

function InterfacesView() {
  const { user } = useAuth()
  const toast = useToast()
  const [range, setRange] = useState<RangeState>({ preset: '1h' })
  const [source, setSource] = useState('')
  const [onlyMon, setOnlyMon] = useState(true)
  const [view, setView] = useState('split')
  const ifs = useApi<R[]>('/api/bandwidth/interfaces', { source }, { interval: 15000 })
  const summary = useApi<R>('/api/bandwidth/summary', undefined, { interval: 15000 })
  const [sel, setSel] = useLocalState<number[]>('nextrace-bw-sel', [])
  const [edit, setEdit] = useState<R | null>(null)
  const rows = (ifs.data ?? []).filter((i: R) => !onlyMon || i.monitored)
  useEffect(() => {
    if (ifs.data && !sel.length) {
      const first = ifs.data.find((i: R) => i.source === 'host' && i.name === summary.data?.primary_interface) ?? ifs.data.find((i: R) => i.monitored && i.if_type !== 'loopback')
      if (first) setSel([first.id])
    }
  }, [ifs.data, summary.data]) // eslint-disable-line react-hooks/exhaustive-deps
  const valid = sel.filter((id) => (ifs.data ?? []).some((i: R) => i.id === id))
  const toggle = (id: number) => setSel(valid.includes(id) ? valid.filter((x) => x !== id) : [...valid, id].slice(-8))
  const cols: Column<R>[] = [
    { key: 'sel', label: '', render: (i) => <input type="checkbox" checked={valid.includes(i.id)} onChange={() => toggle(i.id)} onClick={(e) => e.stopPropagation()} aria-label={`Select ${i.name}`} /> },
    { key: 'device_name', label: 'Device', sortable: true, render: (i) => <span>{i.device_name}{i.device_ip && <span className="text-faint mono"> {i.device_ip}</span>}</span> },
    { key: 'name', label: 'Interface', sortable: true, render: (i) => <Link to={`/interfaces/${i.id}`} className="hover:text-accent font-medium" onClick={(e) => e.stopPropagation()}>{i.name}</Link> },
    { key: 'description', label: 'Description', render: (i) => <span className="text-muted truncate block max-w-[180px]">{i.alias ?? i.description ?? '—'}</span> },
    { key: 'if_index', label: 'Index', className: 'tabular' },
    { key: 'oper_status', label: 'Status', sortable: true, render: (i) => <Badge status={i.oper_status} /> },
    { key: 'effective_speed_bps', label: 'Speed', sortable: true, className: 'tabular', render: (i) => fmtBps(i.effective_speed_bps, 0) },
    { key: 'rx_bps', label: 'In', sortable: true, className: 'tabular', render: (i) => fmtBps(i.rx_bps) },
    { key: 'tx_bps', label: 'Out', sortable: true, className: 'tabular', render: (i) => fmtBps(i.tx_bps) },
    { key: 'util_pct', label: 'Util.', sortable: true, className: 'tabular', render: (i) => fmtPct(i.util_pct) },
    { key: 'rx_bytes_24h', label: '24 h total', sortable: true, className: 'tabular', render: (i) => fmtBytes((Number(i.rx_bytes_24h) || 0) + (Number(i.tx_bytes_24h) || 0)), sortValue: (i) => (Number(i.rx_bytes_24h) || 0) + (Number(i.tx_bytes_24h) || 0) },
    { key: 'errors_24h', label: 'Err/Drop 24 h', className: 'tabular', render: (i) => `${fmtNum(i.errors_24h ?? 0)} / ${fmtNum(i.drops_24h ?? 0)}` },
    { key: 'last_polled', label: 'Collected', render: (i) => fmtAgo(i.last_polled) },
    { key: 'source', label: 'Source', render: (i) => <span className="text-muted" title={i.data_source}>{i.source === 'snmp' ? 'SNMP' : 'Host'}</span> },
    { key: 'cfg', label: '', render: (i) => can(user, 'operator') && <button className="btn btn-sm" onClick={(e) => { e.stopPropagation(); setEdit(i) }} aria-label="Interface settings"><Settings2 size={12} /></button> },
  ]
  return (
    <div className="space-y-3">
      <div className="flex justify-end"><TimeRangePicker value={range} onChange={setRange} presets={['15m', '30m', '1h', '6h', '12h', '24h', '7d', '30d']} /></div>
      <StatGrid cols="grid-cols-2 sm:grid-cols-4">
        <Stat label={`Download${summary.data?.primary_interface ? ` · ${summary.data.primary_interface}` : ''}`} value={fmtBps(summary.data?.download_bps)} sub={summary.data?.last_collection ? `collected ${fmtAgo(summary.data.last_collection)}` : 'no samples yet'} />
        <Stat label="Upload" value={fmtBps(summary.data?.upload_bps)} sub={summary.data?.source ?? ''} />
        <Stat label="Active interfaces" value={summary.data?.active_interfaces ?? '—'} sub={`${summary.data?.monitored_interfaces ?? 0} monitored`} />
        <Stat label="Selected for charting" value={valid.length} sub="up to 8 for comparison" />
      </StatGrid>
      <Panel bodyClass="" title="Interfaces" actions={<>
        <select className="inp" value={source} onChange={(e) => setSource(e.target.value)}><option value="">All sources</option><option value="host">Monitoring host</option><option value="snmp">SNMP devices</option></select>
        <label className="flex items-center gap-1.5 text-muted"><input type="checkbox" checked={onlyMon} onChange={(e) => setOnlyMon(e.target.checked)} />Monitored only</label>
      </>}>
        <ErrorBox error={ifs.error} />
        {ifs.loading && !ifs.data ? <Loading /> : <DataTable columns={cols} rows={rows} rowKey={(i) => i.id} clientSort onRowClick={(i) => toggle(i.id)} maxHeight={360}
          empty={<Empty title="No interfaces yet">The worker collects monitoring-host interfaces every 30 s. Add SNMP devices for switch/router ports.</Empty>} />}
      </Panel>
      <Panel title="Traffic history" actions={<Tabs tabs={[{ id: 'split', label: 'All charts' }, { id: 'traffic', label: 'Traffic only' }]} value={view} onChange={setView} />}>
        <TrafficCharts ids={valid} range={range} view={view} />
        <Note>Per-device (client) traffic is only shown when a reliable source exists, such as SNMP interface counters of the switch port a device is connected to. NexTrace never estimates it from ping or ARP data.</Note>
      </Panel>
      {edit && <InterfaceSettings iface={edit} onClose={() => setEdit(null)} onSaved={() => { setEdit(null); ifs.reload(); toast('Interface updated') }} />}
      <span className="hidden"><Mono>{''}</Mono></span>
    </div>
  )
}

const BW_TABS = [
  { id: 'overview', label: 'Overview' }, { id: 'interfaces', label: 'Interfaces' }, { id: 'devices', label: 'Devices' },
  { id: 'applications', label: 'Applications' }, { id: 'internet', label: 'Internet' }, { id: 'lan', label: 'LAN' }, { id: 'vpn', label: 'VPN' },
  { id: 'flows', label: 'Flows' }, { id: 'reports', label: 'Reports' },
]

export default function Bandwidth() {
  const [sp, setSp] = useSearchParams()
  const tab = BW_TABS.some((t) => t.id === sp.get('tab')) ? sp.get('tab')! : 'overview'
  return (
    <div className="space-y-3">
      <PageHeader title="Bandwidth & Traffic" subtitle="Per-device, per-application and Internet/LAN/VPN figures come from NexTrace endpoint agents measuring each machine's own interfaces. Router and switch rates come from SNMP or host counters, and per-host flows from NetFlow/IPFIX/sFlow where a device exports them. Nothing is estimated." />
      <Tabs value={tab} onChange={(t) => setSp(t === 'overview' ? {} : { tab: t })} tabs={BW_TABS} />
      {tab === 'overview' && <EndpointOverview />}
      {tab === 'interfaces' && <div className="space-y-3"><InterfacesView /><EndpointInterfaces /></div>}
      {tab === 'devices' && <EndpointDevices />}
      {tab === 'applications' && <EndpointApplications />}
      {(tab === 'internet' || tab === 'lan' || tab === 'vpn') && <EndpointCategory key={tab} scope={tab} />}
      {tab === 'flows' && <FlowsView />}
      {tab === 'reports' && <EndpointReports />}
    </div>
  )
}
