import { ArrowLeft, EyeOff, Pencil, Radar, RefreshCw, Trash2 } from 'lucide-react'
import { useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { can, useAuth } from '../App'
import { DeviceForm } from '../components/DeviceForm'
import { Classification, DnsNetTab, HealthSummary, PortsTab, SnmpTab, SystemTab, TrafficTab } from '../components/DeviceIntel'
import { LivePing } from '../tools/tools2'
import { HeartbeatHistory } from '../components/HeartbeatChart'
import { TimeRangePicker, type RangeState } from '../components/TimeRange'
import { Badge, Confirm, DataTable, Empty, ErrorBox, KV, Loading, Mono, Note, PageHeader, Panel, Stat, StatGrid, Tabs, Tag, useToast } from '../components/ui'
import { del, patch, post } from '../lib/api'
import { fmtAgo, fmtBps, fmtDuration, fmtMs, fmtPct, fmtTime, typeLabel } from '../lib/format'
import { useApi } from '../lib/hooks'

/* eslint-disable @typescript-eslint/no-explicit-any */
type R = any

export default function DeviceDetail() {
  const { id } = useParams()
  const { user } = useAuth()
  const nav = useNavigate()
  const toast = useToast()
  const d = useApi<R>(`/api/devices/${id}`, undefined, { interval: 20000 })
  const intel = useApi<R>(`/api/devices/${id}/intel`, undefined, { interval: 60000 })
  const [tab, setTab] = useState('overview')
  const [range, setRange] = useState<RangeState>({ preset: '24h' })
  const [edit, setEdit] = useState(false)
  const [delOpen, setDelOpen] = useState(false)
  if (d.loading && !d.data) return <Loading />
  if (!d.data) return <ErrorBox error={d.error} onRetry={d.reload} />
  const x = d.data
  const op = can(user, 'operator')
  const nOpen = intel.data ? intel.data.services.filter((v: R) => v.state === 'open').length : null
  const tabs = [
    { id: 'overview', label: 'Overview' }, { id: 'health', label: `Network health${x.outages.length ? ` (${x.outages.length} outages)` : ''}` },
    { id: 'ports', label: `Ports & services${nOpen !== null ? ` (${nOpen})` : ''}` }, { id: 'interfaces', label: `Interfaces (${x.interfaces.length})` },
    { id: 'traffic', label: 'Traffic' }, { id: 'system', label: 'System information' }, { id: 'dns', label: 'DNS & network' },
    { id: 'snmp', label: 'SNMP' }, { id: 'history', label: 'History' }, { id: 'events', label: 'Events' },
  ]
  const reloadAll = () => { d.reload(); intel.reload() }
  const needIntel = ['ports', 'traffic', 'system', 'dns', 'snmp'].includes(tab)
  return (
    <div>
      <Link to="/devices" className="text-muted hover:text-fg inline-flex items-center gap-1 text-[12px] mb-2"><ArrowLeft size={13} />Devices</Link>
      <PageHeader
        title={<span className="flex items-center gap-2">{x.name} <Badge status={x.status} label={x.status_label} /></span>}
        subtitle={<span>{x.ip ? <Mono>{x.ip}</Mono> : 'no IP'} · {typeLabel(x.device_type)}{x.type_confidence && !x.type_locked ? ` (${x.type_confidence}%)` : ''} · {x.os_name ? `${x.os_name}${x.os_version ? ` ${x.os_version}` : ''} · ` : ''}{x.vendor ?? 'unknown vendor'}{x.is_gateway ? ' · gateway' : ''}{x.excluded ? ' · excluded from alerts' : ''}</span>}
        actions={<>
          {x.ip && ['ping', 'traceroute', 'mtr', 'tcp'].map((t) => <Link key={t} className="btn btn-sm" to={`/diagnostics/${t}?target=${encodeURIComponent(x.ip)}`}>{t === 'mtr' ? 'MTR' : t === 'tcp' ? 'TCP test' : t.charAt(0).toUpperCase() + t.slice(1)}</Link>)}
          {op && x.ip && <button className="btn btn-sm" onClick={() => { setTab('ports') }}><Radar size={12} />Scan ports</button>}
          {op && <button className="btn btn-sm" title="Excluded devices raise no new-device, MAC-change or disappearance alerts" onClick={async () => { await patch(`/api/devices/${x.id}`, { excluded: !x.excluded }); toast(x.excluded ? 'Device included again' : 'Device excluded from inventory alerts'); d.reload() }}><EyeOff size={12} />{x.excluded ? 'Include' : 'Exclude'}</button>}
          {op && x.monitor_enabled && !x.inventory_only && <button className="btn btn-sm" onClick={async () => { await post(`/api/devices/${x.id}/check-now`); toast('Check scheduled'); setTimeout(d.reload, 3000) }}><RefreshCw size={12} />Check now</button>}
          {op && <button className="btn btn-sm" onClick={() => setEdit(true)}><Pencil size={12} />Edit</button>}
          {op && <button className="btn btn-sm btn-danger" onClick={() => setDelOpen(true)}><Trash2 size={12} />Delete</button>}
        </>} />
      {x.inventory_only && <Note>Inventory only{x.management_mode === 'unmanaged' ? ' · unmanaged' : ''}: monitoring is <b>not supported</b> for this device, so it has no latency, availability or outages and never raises offline alerts. Attach discovered devices to it from the Topology page or Device Inventory.</Note>}
      {!x.inventory_only && <StatGrid cols="grid-cols-2 sm:grid-cols-4 xl:grid-cols-8">
        <Stat label="Current latency" value={fmtMs(x.last_latency_ms)} />
        <Stat label="Packet loss" value={fmtPct(x.last_loss_pct, 0)} />
        <Stat label="Availability 24 h" value={fmtPct(x.availability['24h'].availability_pct, 2)} />
        <Stat label="Availability 7 d" value={fmtPct(x.availability['7d'].availability_pct, 2)} />
        <Stat label="Availability 30 d" value={fmtPct(x.availability['30d'].availability_pct, 2)} />
        <Stat label="Total downtime" value={fmtDuration(x.total_downtime_s)} />
        <Stat label="Last success" value={<span className="text-[14px]">{fmtAgo(x.last_success)}</span>} sub={fmtTime(x.last_success)} />
        <Stat label="Last failure" value={<span className="text-[14px]">{fmtAgo(x.last_failure)}</span>} sub={x.last_error ?? ''} />
      </StatGrid>}
      <div className="mt-3"><Tabs tabs={tabs} value={tab} onChange={setTab} /></div>
      {tab === 'overview' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
          <Panel title="Device">
            <KV cols={1} items={[
              ['Name', x.name], ['IP address', x.ip ? <Mono>{x.ip}</Mono> : 'none'], ['MAC address', <span><Mono>{x.mac}</Mono>{x.mac_randomized && <span className="text-faint text-[11px]"> locally administered (randomized)</span>}</span>], ['Vendor', x.vendor], ['Model', x.model],
              ['Type', typeLabel(x.device_type)], ['Management', `${x.management_mode === 'unmanaged' ? 'Unmanaged' : 'Managed'}${x.inventory_only ? ' · inventory only' : ''}`],
              ['Monitoring capability', <span title={x.monitoring_capability?.detail}>{x.monitoring_capability?.label}</span>],
              ['Identity', `${x.identity_source === 'mac' ? 'MAC address' : x.identity_source === 'ip' ? 'IP address (temporary, until a MAC is seen)' : 'Manual'} · ${x.origin}`],
              ['Discovery source', (x.discovery_source ?? []).join(', ') || '—'], ['Location', x.location], ['Ports', x.port_count],
              ['Subnet', <Mono>{x.subnet}</Mono>], ['Interface', x.interface], ['VLAN', x.vlan], ['Connection', x.connection_type ?? 'Unknown'],
              ['First seen', fmtTime(x.first_seen)], ['Last seen', fmtTime(x.last_seen)], ['Tags', (x.tags ?? []).map((t: string) => <Tag key={t}>{t}</Tag>)],
            ]} />
            {x.notes && <div className="mt-3 p-2 rounded bg-panel2 border border-line whitespace-pre-wrap text-[12.5px]">{x.notes}</div>}
            {(x.manual_links ?? []).length > 0 && (
              <div className="mt-3">
                <div className="lbl">Topology associations</div>
                <ul className="text-[12.5px] space-y-0.5">
                  {x.manual_links.map((l: any) => <li key={l.id}>{l.role === 'child' ? 'Attached to' : 'Has attached'} <Link className="text-accent" to={`/devices/${l.peer_id}`}>{l.peer_name}</Link>{l.peer_ip ? <span className="mono text-muted"> {l.peer_ip}</span> : null} · <span className="text-muted">{l.verified ? 'physically verified' : 'manual, unverified (dashed)'}</span></li>)}
                </ul>
              </div>
            )}
          </Panel>
          <div className="lg:col-span-2 order-last">{intel.data ? <Classification x={x} intel={intel.data} onChange={reloadAll} /> : <Loading />}</div>
          <Panel title="Monitoring configuration">
            <KV cols={1} items={[
              ['Monitoring', x.monitoring_capability?.label ?? (x.monitor_enabled ? 'Enabled' : 'Disabled')],
              ['Method', `${x.monitor_method.toUpperCase()}${x.monitor_port ? ` port ${x.monitor_port}` : ''}${x.monitor_path ? ` ${x.monitor_path}` : ''}`],
              ['Interval', `${x.monitor_interval_s} s`], ['Timeout', `${x.monitor_timeout_ms} ms`], ['Retries', x.monitor_retries],
              ...(x.monitor_method === 'icmp' ? [['Packets per check', x.monitor_packets] as [string, unknown]] : []),
              ['Failure / recovery threshold', `${x.failure_threshold} / ${x.recovery_threshold} checks`],
              ['Latency threshold', x.latency_threshold_ms ? `${x.latency_threshold_ms} ms` : '—'], ['Loss threshold', x.loss_threshold_pct !== null ? `${x.loss_threshold_pct}%` : '—'],
              ['Monitoring since', fmtTime(x.monitoring_since)], ['Last check', fmtTime(x.last_check)],
              ['SNMP', x.snmp_enabled ? `${x.snmp_credential?.name ?? 'no credential'} · every ${x.snmp_interval_s}s` : 'Disabled'],
            ] as [string, any][]} />
          </Panel>
        </div>
      )}
      {needIntel && !intel.data && (intel.error ? <ErrorBox error={intel.error} onRetry={intel.reload} /> : <Loading />)}
      {tab === 'health' && (
        <div className="space-y-3">
          <HealthSummary x={x} />
          <Panel title="Heartbeat history" actions={<TimeRangePicker value={range} onChange={setRange} />}>
            <HeartbeatHistory deviceId={x.id} range={range} showOutages={false} />
          </Panel>
          {x.ip && <LivePing initial={x.ip} compact />}
        </div>
      )}
      {tab === 'health' && (
        <Panel title="Outages" bodyClass="" className="mt-3">
          <DataTable rows={x.outages} rowKey={(o) => o.id} columns={[
            { key: 'started_at', label: 'Started', render: (o) => fmtTime(o.started_at) }, { key: 'confirmed_at', label: 'Confirmed', render: (o) => fmtTime(o.confirmed_at) },
            { key: 'ended_at', label: 'Recovered', render: (o) => o.ended_at ? fmtTime(o.ended_at) : <Badge status="offline" label="Ongoing" /> },
            { key: 'duration_s', label: 'Duration', render: (o) => fmtDuration(o.duration_s) }, { key: 'cause', label: 'Cause', render: (o) => o.cause ?? '—' },
          ]} empty={<Empty title="No outages recorded" />} />
        </Panel>
      )}
      {tab === 'interfaces' && x.interfaces.length === 0 && <Panel><Empty title="No interfaces known">Interface tables are read over SNMP. Enable SNMP for this device to list its interfaces, speeds, errors and VLANs.</Empty></Panel>}
      {tab === 'interfaces' && x.interfaces.length > 0 && (
        <Panel bodyClass="">
          <DataTable rows={x.interfaces} rowKey={(i) => i.id} onRowClick={(i) => nav(`/interfaces/${i.id}`)} columns={[
            { key: 'if_index', label: 'Index' }, { key: 'name', label: 'Name' }, { key: 'alias', label: 'Description', render: (i) => i.alias ?? i.description ?? '—' },
            { key: 'oper_status', label: 'Status', render: (i) => <Badge status={i.oper_status} /> }, { key: 'speed_bps', label: 'Speed', render: (i) => fmtBps(i.speed_bps, 0) },
            { key: 'rx_bps', label: 'In', render: (i) => fmtBps(i.rx_bps) }, { key: 'tx_bps', label: 'Out', render: (i) => fmtBps(i.tx_bps) },
            { key: 'admin_status', label: 'Admin', render: (i) => i.admin_status ?? '—' }, { key: 'mtu', label: 'MTU', className: 'tabular', render: (i) => i.mtu ?? '—' },
            { key: 'mac', label: 'MAC', render: (i) => <Mono>{i.mac}</Mono> }, { key: 'vlan', label: 'VLAN (PVID)', render: (i) => x.snmp_info?.port_vlans?.[i.name] ?? '—' },
          ]} />
        </Panel>
      )}
      {tab === 'ports' && intel.data && <PortsTab x={x} intel={intel.data} reload={reloadAll} />}
      {tab === 'traffic' && intel.data && <TrafficTab x={x} intel={intel.data} />}
      {tab === 'system' && intel.data && <SystemTab x={x} intel={intel.data} />}
      {tab === 'dns' && intel.data && <DnsNetTab x={x} intel={intel.data} />}
      {tab === 'snmp' && intel.data && <SnmpTab x={x} intel={intel.data} />}
      {tab === 'history' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
          <Panel title="Device changes (status, IP, MAC, configuration)" bodyClass="">
            <DataTable rows={x.history} rowKey={(h) => h.id} maxHeight={480} columns={[
              { key: 'ts', label: 'Time', render: (h) => fmtTime(h.ts) }, { key: 'field', label: 'Field' },
              { key: 'old_value', label: 'Old', render: (h) => <Mono>{h.old_value}</Mono> }, { key: 'new_value', label: 'New', render: (h) => <Mono>{h.new_value}</Mono> }, { key: 'actor', label: 'By' },
            ]} empty={<Empty title="No changes" />} />
          </Panel>
          <Panel title="IP history (follows this device across addresses)" bodyClass="" actions={x.mac && <Link className="text-accent text-[12px]" to={`/ipam/history?mac=${encodeURIComponent(x.mac)}`}>Timeline</Link>}>
            <DataTable rows={x.ip_history} rowKey={(h) => h.id} maxHeight={480} columns={[
              { key: 'ts', label: 'Time', render: (h) => fmtTime(h.ts) }, { key: 'ip', label: 'IP', render: (h) => <Mono>{h.ip}</Mono> }, { key: 'change', label: 'Change' },
              { key: 'old_value', label: 'Old', render: (h) => <Mono>{h.old_value}</Mono> }, { key: 'new_value', label: 'New', render: (h) => <Mono>{h.new_value}</Mono> },
            ]} empty={<Empty title="No IP history" />} />
          </Panel>
        </div>
      )}
      {tab === 'events' && (
        <Panel bodyClass="" actions={<Link className="text-accent text-[12px]" to={`/events?device_id=${x.id}`}>All events</Link>}>
          <DataTable rows={x.events} rowKey={(e) => e.id} columns={[
            { key: 'ts', label: 'Time', render: (e) => fmtTime(e.ts) }, { key: 'severity', label: 'Severity', render: (e) => <Badge status={e.severity} /> },
            { key: 'type', label: 'Type' }, { key: 'message', label: 'Message' },
          ]} empty={<Empty title="No events" />} />
        </Panel>
      )}
      {edit && <DeviceForm device={x} onClose={() => setEdit(false)} onSaved={() => { setEdit(false); d.reload(); toast('Device saved') }} />}
      {delOpen && <Confirm title="Delete device" danger confirmLabel="Delete device" onClose={() => setDelOpen(false)}
        message={<>Permanently delete <b>{x.name}</b> ({x.ip}) with its heartbeat history, outages and interfaces? The IP record stays in IPAM.</>}
        onConfirm={async () => { await del(`/api/devices/${x.id}`, { confirm: true }); toast('Device deleted'); nav('/devices') }} />}
    </div>
  )
}
