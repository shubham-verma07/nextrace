import { Download, Search } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router-dom'
import { TimeChart, toPoints } from '../components/charts'
import { rangeParams, TimeRangePicker, type RangeState } from '../components/TimeRange'
import { Badge, DataTable, Empty, ErrorBox, Field, Loading, Mono, Note, Panel, Stat, StatGrid, Tabs } from '../components/ui'
import { download } from '../lib/api'
import { fmtAgo, fmtTime } from '../lib/format'
import { useApi } from '../lib/hooks'

/* eslint-disable @typescript-eslint/no-explicit-any */
type R = any

const stateTone = (s: string) => (/REACHABLE|PERMANENT|COMPLETE/.test(s ?? '') ? 'ok' : /FAILED|INCOMPLETE/.test(s ?? '') ? 'failed' : 'unknown')

/** ARP / NDP intelligence: the live kernel table enriched with history, plus recorded pairs and changes over time. */
export function NeighborIntel() {
  const [tab, setTab] = useState('current')
  return (
    <div className="space-y-3">
      <Note>The neighbor table lists hosts on the monitoring host's own layer-2 segments that it exchanged packets with. It shows reachability, not physical cabling. Hosts behind a router only appear as the router's MAC.</Note>
      <Tabs value={tab} onChange={setTab} tabs={[{ id: 'current', label: 'Current table' }, { id: 'history', label: 'IP ↔ MAC history' }, { id: 'trend', label: 'Table size over time' }, { id: 'compare', label: 'Compare with earlier' }]} />
      {tab === 'current' && <Current />}
      {tab === 'history' && <History />}
      {tab === 'trend' && <Trend />}
      {tab === 'compare' && <Compare />}
    </div>
  )
}

function Current() {
  const [failed, setFailed] = useState(false)
  const [q, setQ] = useState('')
  const d = useApi<R>('/api/neighbors', { include_failed: failed || undefined }, { interval: 30000 })
  const rows: R[] = (d.data?.entries ?? []).filter((n: R) => !q || [n.ip, n.mac, n.vendor, n.hostname, n.interface].some((v) => String(v ?? '').toLowerCase().includes(q.toLowerCase())))
  return (
    <div className="space-y-3">
      <ErrorBox error={d.error} onRetry={d.reload} />
      {d.data?.duplicates?.length > 0 && (
        <Panel title="One MAC answering for several IPs" subtitle="Normal for routers, proxies and hosts with secondary addresses; suspicious otherwise (possible ARP spoofing)">
          <ul className="text-[12.5px] space-y-1">{d.data.duplicates.map((x: R) => <li key={x.mac}><Mono>{x.mac}</Mono> {x.vendor && <span className="text-muted">({x.vendor})</span>} → <span className="mono">{x.ips.join(', ')}</span></li>)}</ul>
        </Panel>
      )}
      <Panel bodyClass="" title={`Neighbors (${rows.length})`} actions={<>
        <div className="relative"><Search size={13} className="absolute left-2 top-2 text-faint" /><input className="inp pl-7 w-52" placeholder="IP, MAC, vendor, hostname" value={q} onChange={(e) => setQ(e.target.value)} /></div>
        <label className="flex items-center gap-1 text-[12px]"><input type="checkbox" checked={failed} onChange={(e) => setFailed(e.target.checked)} />Show failed lookups{d.data?.failed_hidden ? ` (${d.data.failed_hidden})` : ''}</label>
        <button className="btn btn-sm" onClick={() => download('/api/neighbors/export.csv')}><Download size={12} />CSV</button>
      </>}>
        {!d.data ? <Loading /> : <DataTable rows={rows} rowKey={(n: R) => `${n.ip}-${n.interface}`} clientSort maxHeight={640} columns={[
          { key: 'ip', label: 'IP address', sortable: true, render: (n: R) => <Mono>{n.ip}</Mono> },
          { key: 'mac', label: 'MAC', render: (n: R) => <Mono>{n.mac ?? '—'}</Mono> },
          { key: 'vendor', label: 'Vendor', sortable: true, render: (n: R) => n.vendor ?? '—' },
          { key: 'hostname', label: 'Device / hostname', render: (n: R) => n.device_id ? <Link className="text-accent" to={`/devices/${n.device_id}`}>{n.device_name ?? n.hostname ?? 'device'}</Link> : n.hostname ?? '—' },
          { key: 'interface', label: 'Interface', sortable: true },
          { key: 'state', label: 'State', sortable: true, render: (n: R) => <Badge status={stateTone(n.state)} label={n.state ?? '—'} /> },
          { key: 'type', label: 'Type', render: (n: R) => `${n.protocol} · ${n.type}${n.router ? ' · router' : ''}` },
          { key: 'first_seen', label: 'First seen', sortable: true, render: (n: R) => <span title={fmtTime(n.first_seen)}>{n.first_seen ? fmtAgo(n.first_seen) : 'new'}</span> },
          { key: 'macs_seen', label: 'MACs seen', className: 'tabular', render: (n: R) => n.macs_seen > 1 ? <span className="text-warn">{n.macs_seen}</span> : n.macs_seen || '—' },
          { key: 'in_ipam', label: 'IPAM', render: (n: R) => n.in_ipam ? (n.approved ? 'approved' : <span className="text-warn">not approved</span>) : <span className="text-faint">not tracked</span> },
        ]} empty={<Empty title="Neighbor table is empty" />} />}
      </Panel>
    </div>
  )
}

function History() {
  const [range, setRange] = useState<RangeState>({ preset: '7d' })
  const [ip, setIp] = useState('')
  const [mac, setMac] = useState('')
  const [f, setF] = useState<{ ip?: string; mac?: string }>({})
  const d = useApi<R>('/api/neighbors/history', { ...rangeParams(range), ...f, limit: 2000 })
  return (
    <div className="space-y-3">
      {d.data?.ips_with_multiple_macs?.length > 0 && <Note tone="warn">Addresses that were answered by more than one MAC: {d.data.ips_with_multiple_macs.map((x: R) => <button key={x.ip} className="mono text-accent mr-2" onClick={() => { setIp(x.ip); setF({ ip: x.ip }) }}>{x.ip} ({x.macs})</button>)}</Note>}
      <Panel bodyClass="" title="Recorded IP ↔ MAC pairs" actions={<>
        <form className="flex gap-1" onSubmit={(e) => { e.preventDefault(); setF({ ip: ip || undefined, mac: mac || undefined }) }}>
          <input className="inp w-36 mono" placeholder="IP" value={ip} onChange={(e) => setIp(e.target.value)} /><input className="inp w-40 mono" placeholder="MAC" value={mac} onChange={(e) => setMac(e.target.value)} /><button className="btn btn-sm">Filter</button>
        </form>
        <TimeRangePicker value={range} onChange={setRange} />
      </>}>
        <ErrorBox error={d.error} />
        {!d.data ? <Loading /> : <DataTable rows={d.data.entries} rowKey={(r: R) => r.id} maxHeight={600} columns={[
          { key: 'ip', label: 'IP', render: (r: R) => <Mono>{r.ip}</Mono> }, { key: 'mac', label: 'MAC', render: (r: R) => <Mono>{r.mac}</Mono> }, { key: 'vendor', label: 'Vendor', render: (r: R) => r.vendor ?? '—' },
          { key: 'interface', label: 'Interface' }, { key: 'state', label: 'Last state' }, { key: 'first_seen', label: 'First seen', render: (r: R) => fmtTime(r.first_seen) },
          { key: 'last_seen', label: 'Last seen', render: (r: R) => fmtTime(r.last_seen) }, { key: 'seen_count', label: 'Polls', className: 'tabular' },
        ]} empty={<Empty title="No pairs recorded in this period" />} />}
      </Panel>
    </div>
  )
}

function Trend() {
  const [range, setRange] = useState<RangeState>({ preset: '24h' })
  const d = useApi<R[]>('/api/neighbors/snapshots', rangeParams(range), { interval: 60000 })
  const last = d.data?.[d.data.length - 1]
  return (
    <div className="space-y-3">
      {last && <StatGrid cols="grid-cols-2 sm:grid-cols-5"><Stat label="Entries" value={last.total} /><Stat label="Reachable" value={last.reachable} /><Stat label="Stale" value={last.stale} /><Stat label="Failed" value={last.failed} /><Stat label="IPv4 / IPv6" value={`${last.ipv4} / ${last.ipv6}`} /></StatGrid>}
      <Panel title="Neighbor table size" actions={<TimeRangePicker value={range} onChange={setRange} />}>
        {!d.data ? <Loading /> : d.data.length === 0 ? <Empty title="No snapshots yet" /> : <TimeChart height={260} legend series={[
          { name: 'Reachable', data: toPoints(d.data, (r: R) => r.ts, (r: R) => r.reachable), color: '--s1' },
          { name: 'Stale', data: toPoints(d.data, (r: R) => r.ts, (r: R) => r.stale), color: '--s2' },
          { name: 'Failed', data: toPoints(d.data, (r: R) => r.ts, (r: R) => r.failed), color: '--s3' },
          { name: 'New pairs', data: toPoints(d.data, (r: R) => r.ts, (r: R) => r.new_pairs), color: '--s4', type: 'bar' },
        ]} />}
      </Panel>
    </div>
  )
}

function Compare() {
  const [at, setAt] = useState(() => { const d = new Date(Date.now() - 86400000); d.setSeconds(0, 0); return new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16) })
  const [q, setQ] = useState<string | null>(null)
  const d = useApi<R>(q ? '/api/neighbors/compare' : null, { at: q })
  return (
    <Panel title="What changed since…">
      <form className="flex items-end gap-2" onSubmit={(e) => { e.preventDefault(); setQ(new Date(at).toISOString()) }}>
        <Field label="Earlier point in time"><input className="inp" type="datetime-local" value={at} onChange={(e) => setAt(e.target.value)} /></Field>
        <button className="btn btn-primary">Compare with now</button>
      </form>
      <ErrorBox error={d.error} />
      {d.data && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-3 mt-3">
          <div><div className="lbl">Appeared ({d.data.appeared.length})</div><DataTable rows={d.data.appeared} rowKey={(r: R) => r.ip + r.mac} columns={[{ key: 'ip', label: 'IP', render: (r: R) => <Mono>{r.ip}</Mono> }, { key: 'mac', label: 'MAC', render: (r: R) => <Mono>{r.mac}</Mono> }, { key: 'vendor', label: 'Vendor', render: (r: R) => r.vendor ?? '—' }]} empty={<Empty title="Nothing new" />} /></div>
          <div><div className="lbl">Disappeared ({d.data.disappeared.length})</div><DataTable rows={d.data.disappeared} rowKey={(r: R) => r.ip + r.mac} columns={[{ key: 'ip', label: 'IP', render: (r: R) => <Mono>{r.ip}</Mono> }, { key: 'mac', label: 'MAC', render: (r: R) => <Mono>{r.mac}</Mono> }, { key: 'vendor', label: 'Vendor', render: (r: R) => r.vendor ?? '—' }]} empty={<Empty title="Nothing disappeared" />} /></div>
          <div className="text-[12px] text-muted">{d.data.unchanged} pairs present at both times.</div>
        </div>
      )}
    </Panel>
  )
}
