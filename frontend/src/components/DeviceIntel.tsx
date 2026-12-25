import { Lock, LockOpen } from 'lucide-react'
import { useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { can, useAuth } from '../App'
import { TimeChart, toPoints } from './charts'
import { ChangeTable, ScanDetail, ScanForm, ScanList, ServiceTable } from './PortScan'
import { rangeBounds, rangeParams, TimeRangePicker, type RangeState } from './TimeRange'
import { Badge, DataTable, Empty, KV, Loading, Meter, Mono, Note, Panel, Stat, StatGrid, useToast } from './ui'
import { patch } from '../lib/api'
import { fmtAgo, fmtBps, fmtBytes, fmtDuration, fmtPct, fmtTime, typeLabel, DEVICE_TYPES } from '../lib/format'
import { useApi } from '../lib/hooks'

/* eslint-disable @typescript-eslint/no-explicit-any */
type R = any

const SIGNAL_LABEL: Record<string, string> = { snmp: 'SNMP', mac: 'MAC vendor', oui: 'MAC vendor', hostname: 'Hostname', ports: 'Open ports', banner: 'Service banner', ttl: 'TTL', gateway: 'Routing', local: 'Local host', nmap: 'nmap OS detection' }

export function Classification({ x, intel, onChange }: { x: R; intel: R; onChange: () => void }) {
  const { user } = useAuth()
  const toast = useToast()
  const [type, setType] = useState('')
  const fp = intel?.fingerprint
  const op = can(user, 'operator')
  const cands = Object.entries((fp?.candidates ?? {}) as Record<string, number>).filter(([k]) => !k.startsWith('_')).sort((a, b) => b[1] - a[1]).slice(0, 5)
  const save = async (body: R, msg: string) => { await patch(`/api/devices/${x.id}`, body); toast(msg); onChange() }
  return (
    <Panel title="Classification & operating system" subtitle={x.type_locked ? 'Type set manually; automatic classification will not change it' : 'Combined from independent evidence; below 60% confidence the device stays Unknown'}
      actions={op && (x.type_locked
        ? <button className="btn btn-sm" onClick={() => save({ type_locked: false }, 'Automatic classification re-enabled')}><LockOpen size={12} />Unlock type</button>
        : <span className="flex gap-1"><select className="inp py-0.5 text-[12px]" value={type} onChange={(e) => setType(e.target.value)} aria-label="Set type manually"><option value="">Set type…</option>{DEVICE_TYPES.map((t) => <option key={t} value={t}>{typeLabel(t)}</option>)}</select>
          <button className="btn btn-sm" disabled={!type} onClick={() => save({ device_type: type }, 'Type saved and locked')}><Lock size={12} />Lock</button></span>)}>
      <KV cols={2} items={[
        ['Device type', <span>{typeLabel(x.device_type)} {x.type_locked ? <Badge status="info" label="manual" /> : x.type_confidence ? <span className="text-muted">({x.type_confidence}%)</span> : null}</span>],
        ['Type evidence', <span className="text-[12px]" title={x.type_source ?? ''}>{x.type_source ?? '—'}</span>],
        ['Operating system', x.os_name ? `${x.os_name}${x.os_version ? ` ${x.os_version}` : ''}` : x.os_family ?? 'Unknown'],
        ['OS evidence', x.os_source ? `${x.os_source}${x.os_confidence ? ` (${x.os_confidence}%)` : ''}` : '—'],
        ['Hostname', x.hostname], ['Vendor (OUI)', x.vendor],
      ]} />
      {!x.os_version && x.os_family && <div className="text-[11.5px] text-faint mt-1">An OS version is only shown when SNMP sysDescr, the host's own os-release, or nmap OS detection at 95% or higher states it.</div>}
      {fp?.evidence?.length > 0 && (
        <div className="mt-3">
          <div className="lbl">Evidence</div>
          <DataTable rows={fp.evidence} rowKey={(_: R, i: number) => i} columns={[
            { key: 'signal', label: 'Signal', render: (e: R) => e.signal ?? SIGNAL_LABEL[e.source] ?? e.source },
            { key: 'value', label: 'Observation', render: (e: R) => <span className="text-[12px]">{e.value}</span> },
            { key: 'suggests', label: 'Suggests', render: (e: R) => e.kind === 'os' ? `OS: ${e.suggests}` : typeLabel(e.suggests) },
            { key: 'weight', label: 'Weight', className: 'tabular', render: (e: R) => `${Math.round((e.weight ?? 0) * 100)}%` },
          ]} />
        </div>
      )}
      {cands.length > 0 && (
        <div className="mt-3"><div className="lbl">Candidate types</div>
          <div className="space-y-1">{cands.map(([k, v]) => <div key={k} className="grid grid-cols-[140px_1fr_44px] items-center gap-2 text-[12px]"><span>{typeLabel(k)}</span><Meter value={v} warn={101} crit={101} /><span className="tabular text-right">{v}%</span></div>)}</div>
        </div>
      )}
      {!fp && <div className="text-muted text-[12.5px] mt-2">No fingerprint yet. One is built after the next discovery scan, SNMP poll or port scan of this address.</div>}
    </Panel>
  )
}

export function PortsTab({ x, intel, reload }: { x: R; intel: R; reload: () => void }) {
  const { user } = useAuth()
  const toast = useToast()
  const [open, setOpen] = useState<number | null>(null)
  const [k, setK] = useState(0)
  const op = can(user, 'operator')
  return (
    <div className="space-y-3">
      <Panel title="Scan this device" subtitle={x.last_port_scan_at ? `Last scanned ${fmtAgo(x.last_port_scan_at)}` : 'Never scanned'}
        actions={op && <ScheduleControl x={x} onSaved={() => { toast('Schedule saved'); reload() }} />}>
        <ScanForm compact initialTarget={x.ip} onQueued={(s) => { setOpen(s.id); setK(k + 1) }} />
      </Panel>
      {open && <ScanDetail key={open} id={open} onClose={() => { setOpen(null); reload() }} />}
      <Panel title={`Open ports & services (${intel.services.filter((s: R) => s.state === 'open').length})`} bodyClass="">
        <ServiceTable rows={intel.services} ip={x.ip} showHost={false} onBaseline={reload} />
      </Panel>
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-3">
        <Panel title="Port changes" bodyClass=""><ChangeTable rows={intel.port_changes} /></Panel>
        <Panel title="Scan history" bodyClass=""><ScanList target={x.ip} onOpen={setOpen} refreshKey={k} /></Panel>
      </div>
    </div>
  )
}

function ScheduleControl({ x, onSaved }: { x: R; onSaved: () => void }) {
  const [p, setP] = useState(x.port_scan_profile ?? '')
  const [h, setH] = useState(x.port_scan_interval_h ?? 24)
  return (
    <span className="flex items-center gap-1 text-[12px]">
      <span className="text-muted">Scheduled:</span>
      <select className="inp py-0.5 text-[12px]" value={p} onChange={(e) => setP(e.target.value)} aria-label="Scheduled profile"><option value="">off</option><option value="common">common</option><option value="extended">extended</option></select>
      {p && <><span className="text-muted">every</span><input className="inp py-0.5 w-14 text-[12px]" type="number" min={1} max={720} value={h} onChange={(e) => setH(Number(e.target.value))} aria-label="Interval hours" /><span className="text-muted">h</span></>}
      <button className="btn btn-sm" onClick={async () => { await patch(`/api/devices/${x.id}`, { port_scan_profile: p || null, port_scan_interval_h: p ? h : null }); onSaved() }}>Save</button>
    </span>
  )
}

export function TrafficTab({ x, intel }: { x: R; intel: R }) {
  const nav = useNavigate()
  const [range, setRange] = useState<RangeState>({ preset: '24h' })
  const ts = intel.traffic_sources
  const flows = useApi<R>(ts.flow_bytes_24h > 0 ? '/api/flows/series' : null, { ip: x.ip, ...rangeParams(range) })
  const top = useApi<R[]>(ts.flow_bytes_24h > 0 ? '/api/flows/top' : null, { ip: x.ip, by: 'conversation', limit: 15, ...rangeParams(range) })
  const none = !ts.interfaces && !ts.flow_bytes_24h && !ts.is_monitoring_host
  return (
    <div className="space-y-3">
      {none && (
        <Note tone="warn">
          No traffic data source covers this device. NexTrace does not estimate per-device traffic. To measure it, either enable SNMP on the device (its own interface counters),
          or export NetFlow/IPFIX/sFlow from your router or switch to NexTrace (<Link className="text-accent" to="/bandwidth?tab=flows">Bandwidth › Flows</Link>).
        </Note>
      )}
      {ts.is_monitoring_host && <Note>This is the NexTrace host itself. Its interface traffic is measured directly: <Link className="text-accent" to="/bandwidth">open Bandwidth</Link>.</Note>}
      {ts.interfaces > 0 && (
        <Panel title="Interface traffic (SNMP counters)" bodyClass="">
          <DataTable rows={x.interfaces} rowKey={(i: R) => i.id} onRowClick={(i: R) => nav(`/interfaces/${i.id}`)} columns={[
            { key: 'name', label: 'Interface' }, { key: 'oper_status', label: 'Status', render: (i: R) => <Badge status={i.oper_status} /> },
            { key: 'speed_bps', label: 'Speed', render: (i: R) => fmtBps(i.speed_bps, 0) },
            { key: 'rx_bps', label: 'In', className: 'tabular', render: (i: R) => fmtBps(i.rx_bps) }, { key: 'tx_bps', label: 'Out', className: 'tabular', render: (i: R) => fmtBps(i.tx_bps) },
            { key: 'util', label: 'Utilization', render: (i: R) => i.speed_bps ? fmtPct((100 * Math.max(i.rx_bps ?? 0, i.tx_bps ?? 0)) / i.speed_bps, 1) : '—' },
          ]} />
        </Panel>
      )}
      {ts.flow_bytes_24h > 0 && (
        <Panel title="Traffic from flow records" subtitle={`${fmtBytes(ts.flow_bytes_24h)} in the last 24 h · as seen by your flow exporters (sampled exporters are scaled by their sampling rate)`} actions={<TimeRangePicker value={range} onChange={setRange} />}>
          {flows.data ? <TimeChart height={240} start={rangeBounds(range)[0]} end={rangeBounds(range)[1]} yFormat={(v) => fmtBps(v)} series={[
            { name: 'Received', data: toPoints(flows.data.points, (p: R) => p.ts, (p: R) => p.rx_bps), color: '--s1', area: true },
            { name: 'Sent', data: toPoints(flows.data.points, (p: R) => p.ts, (p: R) => p.tx_bps), color: '--s2' },
          ]} legend /> : <Loading />}
          {top.data && top.data.length > 0 && <div className="mt-3"><div className="lbl">Top conversations</div>
            <DataTable rows={top.data} rowKey={(r: R) => r.key} columns={[{ key: 'key', label: 'Conversation', render: (r: R) => <span className="mono text-[12px]">{r.key}</span> },
              { key: 'bytes', label: 'Bytes', className: 'tabular', render: (r: R) => fmtBytes(r.bytes) }, { key: 'packets', label: 'Packets', className: 'tabular' }]} /></div>}
        </Panel>
      )}
    </div>
  )
}

export function SystemTab({ x, intel }: { x: R; intel: R }) {
  const s = x.snmp_info
  const res = intel.snmp.resources
  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
      <Panel title="System">
        <KV cols={1} items={[
          ['Hostname', x.hostname], ['Operating system', x.os_name ? `${x.os_name} ${x.os_version ?? ''}` : '—'], ['Vendor', s?.vendor ?? x.vendor], ['Model', s?.model ?? x.model],
          ['Serial number', s?.serial], ['Uptime', s?.uptime_s ? fmtDuration(s.uptime_s) : '—'], ['Location', s?.location], ['Contact', s?.contact],
        ]} />
        {s?.descr && <div className="text-[12px] text-muted mt-2 break-words">{s.descr}</div>}
        {!s && <div className="text-[12px] text-muted mt-2">Hardware and system details need SNMP. Enable SNMP for this device in Edit to read them.</div>}
      </Panel>
      <Panel title="Resources" subtitle={res ? `SNMP ${res.source} · ${fmtAgo(res.ts)}` : 'From SNMP HOST-RESOURCES, UCD or Cisco MIBs'}>
        {res ? (
          <div className="space-y-3">
            <div><div className="flex justify-between text-[12.5px] mb-1"><span>CPU</span><span className="tabular">{fmtPct(res.cpu_pct, 1)}</span></div><Meter value={res.cpu_pct} /></div>
            <div><div className="flex justify-between text-[12.5px] mb-1"><span>Memory</span><span className="tabular">{fmtPct(res.mem_pct, 1)}{res.mem_total ? ` · ${fmtBytes(res.mem_used)} of ${fmtBytes(res.mem_total)}` : ''}</span></div><Meter value={res.mem_pct} /></div>
          </div>
        ) : <Empty title="No resource data">The device does not report CPU or memory over SNMP, or SNMP is not enabled. Values are never estimated.</Empty>}
      </Panel>
      {x.snmp_enabled && <SnmpMetricsChart id={x.id} />}
    </div>
  )
}

function SnmpMetricsChart({ id }: { id: number }) {
  const [range, setRange] = useState<RangeState>({ preset: '24h' })
  const d = useApi<R[]>(`/api/devices/${id}/snmp-metrics`, rangeParams(range))
  return (
    <Panel title="CPU & memory history" className="lg:col-span-2" actions={<TimeRangePicker value={range} onChange={setRange} />}>
      {!d.data ? <Loading /> : d.data.length === 0 ? <Empty title="No samples in this range" /> : (
        <TimeChart height={220} yMax={100} yMin={0} yFormat={(v) => `${v}%`} legend series={[
          { name: 'CPU', data: toPoints(d.data, (r: R) => r.ts, (r: R) => r.cpu_pct), color: '--s1' },
          { name: 'Memory', data: toPoints(d.data, (r: R) => r.ts, (r: R) => r.mem_pct), color: '--s3' },
        ]} />
      )}
    </Panel>
  )
}

export function DnsNetTab({ x, intel }: { x: R; intel: R }) {
  const n = intel.network
  const d = intel.dns
  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
      <Panel title="DNS">
        <KV cols={1} items={[
          ['Reverse DNS (PTR)', d.reverse ?? <span className="text-faint">no PTR record</span>],
          ['Hostname', d.hostname],
          ['Forward lookup', d.forward ? `${d.forward.status}${d.forward.records?.length ? ': ' + d.forward.records.map((r: R) => r.value).join(', ') : ''}` : '—'],
          ['Forward matches IP', d.hostname ? (d.forward_matches ? <Badge status="ok" label="yes" /> : <Badge status="warning" label="no" />) : '—'],
        ]} />
        <div className="mt-3 flex gap-2"><Link className="btn btn-sm" to={`/diagnostics/dns-compare?target=${encodeURIComponent(d.hostname ?? x.ip)}`}>Compare DNS servers</Link><Link className="btn btn-sm" to="/dns">DNS monitoring</Link></div>
      </Panel>
      <Panel title="Network">
        <KV cols={1} items={[
          ['IP address', <Mono>{x.ip}</Mono>], ['MAC address', <Mono>{x.mac}</Mono>], ['Vendor', n.vendor], ['Subnet', n.subnet ? `${n.subnet}${n.subnet_name ? ` (${n.subnet_name})` : ''}` : '—'],
          ['Gateway', <Mono>{n.gateway}</Mono>], ['VLAN', n.vlan], ['DNS servers', (n.dns_servers ?? []).join(', ') || '—'],
        ]} />
      </Panel>
      <Panel title="Switch port location" subtitle="From SNMP bridge forwarding tables of polled switches">
        {intel.switch_location.length === 0 ? <div className="text-muted text-[12.5px]">This MAC has not been seen in the forwarding table of any SNMP-polled switch.</div> : (
          <DataTable rows={intel.switch_location} rowKey={(_: R, i: number) => i} columns={[
            { key: 'switch', label: 'Switch', render: (l: R) => <Link className="text-accent" to={`/network-devices/${l.switch_id}`}>{l.switch}</Link> },
            { key: 'port', label: 'Port' }, { key: 'vlan', label: 'VLAN', render: (l: R) => l.vlan ?? '—' },
            { key: 'direct', label: 'Connection', render: (l: R) => l.direct ? <Badge status="ok" label="direct (only MAC on port)" /> : <Badge status="unknown" label={`shared (${l.macs_on_port} MACs)`} /> },
          ]} />
        )}
      </Panel>
      <Panel title="Topology links" actions={<Link className="text-accent text-[12px]" to="/topology">Open topology</Link>}>
        {intel.topology_links.length === 0 ? <div className="text-muted text-[12.5px]">No links recorded for this device.</div> : (
          <DataTable rows={intel.topology_links} rowKey={(l: R) => l.id} columns={[
            { key: 'peer_name', label: 'Peer' }, { key: 'local_port', label: 'Local port', render: (l: R) => l.local_port ?? '—' }, { key: 'peer_port', label: 'Peer port', render: (l: R) => l.peer_port ?? '—' },
            { key: 'confidence', label: 'Evidence', render: (l: R) => <Badge status={l.confidence === 'confirmed' ? 'ok' : 'unknown'} label={`${l.confidence} · ${l.kind}`} /> },
          ]} />
        )}
      </Panel>
      <Panel title="ARP / neighbor history" className="lg:col-span-2" bodyClass="">
        <DataTable rows={intel.neighbors} rowKey={(r: R) => r.id} maxHeight={300} columns={[
          { key: 'ip', label: 'IP', render: (r: R) => <Mono>{r.ip}</Mono> }, { key: 'mac', label: 'MAC', render: (r: R) => <Mono>{r.mac}</Mono> },
          { key: 'interface', label: 'Interface' }, { key: 'state', label: 'State' },
          { key: 'first_seen', label: 'First seen', render: (r: R) => fmtTime(r.first_seen) }, { key: 'last_seen', label: 'Last seen', render: (r: R) => fmtAgo(r.last_seen) },
        ]} empty={<Empty title="Not seen in the monitoring host's neighbor table">Only hosts on the same layer-2 segment as NexTrace appear here.</Empty>} />
      </Panel>
    </div>
  )
}

export function SnmpTab({ x, intel }: { x: R; intel: R }) {
  const s = x.snmp_info
  const sn = intel.snmp
  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
      <Panel title="SNMP status" actions={<Link className="btn btn-sm" to={`/network-devices/${x.id}`}>Open in Routers &amp; Switches</Link>}>
        <KV cols={1} items={[
          ['SNMP', x.snmp_enabled ? <Badge status={x.snmp_last_error ? 'warning' : 'ok'} label={x.snmp_last_error ? 'errors' : 'polling'} /> : <Badge status="disabled" label="disabled" />],
          ['Credential', x.snmp_credential ? `${x.snmp_credential.name} (v${x.snmp_credential.version})` : '—'], ['Interval', x.snmp_enabled ? `${x.snmp_interval_s} s` : '—'],
          ['Last poll', fmtTime(x.snmp_last_poll)], ['Last error', x.snmp_last_error], ['Consecutive failures', x.snmp_failures ?? 0],
        ]} />
        {s && <div className="mt-3"><KV cols={1} items={[['sysName', s.name], ['sysObjectID', <Mono>{s.object_id}</Mono>], ['sysDescr', <span className="text-[12px]">{s.descr}</span>]]} /></div>}
        <div className="mt-3"><Link className="btn btn-sm" to={`/diagnostics/snmp?target=${encodeURIComponent(x.ip)}`}>Run SNMP diagnostic</Link></div>
      </Panel>
      <Panel title="IP addresses (ipAddrTable)" bodyClass="">
        <DataTable rows={sn.ip_addresses ?? []} rowKey={(a: R) => a.ip} columns={[{ key: 'ip', label: 'Address', render: (a: R) => <Mono>{a.ip}</Mono> }, { key: 'network', label: 'Network', render: (a: R) => <Mono>{a.network}</Mono> }, { key: 'if_index', label: 'ifIndex', className: 'tabular' }]}
          empty={<Empty title="Not reported" />} />
      </Panel>
      <Panel title={`VLANs (${sn.vlans.length})`} bodyClass="">
        <DataTable rows={sn.vlans} rowKey={(v: R) => v.id} columns={[{ key: 'vlan_id', label: 'VLAN', className: 'tabular' }, { key: 'name', label: 'Name' }, { key: 'status', label: 'Status' },
          { key: 'untagged_ports', label: 'Untagged ports', render: (v: R) => <span className="text-[12px]">{(v.untagged_ports ?? []).join(', ') || '—'}</span> }, { key: 'source', label: 'MIB' }]}
          empty={<Empty title="No VLANs reported">Q-BRIDGE-MIB or Cisco VTP data is needed.</Empty>} />
      </Panel>
      <Panel title={`LLDP / CDP neighbors (${sn.neighbors.length})`} bodyClass="">
        <DataTable rows={sn.neighbors} rowKey={(n: R) => n.id} columns={[{ key: 'protocol', label: 'Proto' }, { key: 'local_port', label: 'Local port' }, { key: 'remote_name', label: 'Neighbor' }, { key: 'remote_port', label: 'Remote port' }, { key: 'remote_address', label: 'Mgmt IP', render: (n: R) => <Mono>{n.remote_address}</Mono> }]}
          empty={<Empty title="No neighbors reported" />} />
      </Panel>
    </div>
  )
}

export function HealthSummary({ x }: { x: R }) {
  return (
    <StatGrid cols="grid-cols-2 sm:grid-cols-4">
      <Stat label="Status" value={<Badge status={x.status} />} sub={x.status_changed_at ? `since ${fmtAgo(x.status_changed_at)}` : ''} />
      <Stat label="Consecutive failures" value={x.consecutive_failures ?? 0} sub={`threshold ${x.failure_threshold}`} />
      <Stat label="Next check" value={<span className="text-[14px]">{x.next_check ? fmtTime(x.next_check) : '—'}</span>} />
      <Stat label="Method" value={<span className="text-[14px]">{x.monitor_method?.toUpperCase()}</span>} sub={`every ${x.monitor_interval_s}s`} />
    </StatGrid>
  )
}

