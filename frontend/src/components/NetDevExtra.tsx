import { ArrowUpDown, Router } from 'lucide-react'
import { useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { TimeChart, toPoints } from './charts'
import { rangeParams, TimeRangePicker, type RangeState } from './TimeRange'
import { Badge, DataTable, Empty, ErrorBox, KV, Loading, Meter, Mono, Note, Panel, Stat, StatGrid } from './ui'
import { fmtAgo, fmtBps, fmtMs, fmtNum, fmtPct, typeLabel } from '../lib/format'
import { useApi } from '../lib/hooks'

/* eslint-disable @typescript-eslint/no-explicit-any */
type R = any

export function NetDashboard() {
  const nav = useNavigate()
  const d = useApi<R>('/api/network-devices/dashboard', undefined, { interval: 30000 })
  if (!d.data) return d.error ? <ErrorBox error={d.error} onRetry={d.reload} /> : <Loading />
  const x = d.data
  const g = x.gateway
  return (
    <div className="space-y-3">
      <StatGrid cols="grid-cols-2 sm:grid-cols-3 lg:grid-cols-6">
        <Stat label="Network devices" value={x.devices.length} sub={Object.entries(x.types).map(([k, v]) => `${v} ${typeLabel(k)}`).join(', ')} />
        <Stat label="SNMP polling" value={`${x.snmp.ok} / ${x.snmp.enabled}`} sub={x.snmp.failing ? `${x.snmp.failing} failing` : 'all answering'} tone={x.snmp.failing ? 'var(--warn)' : undefined} />
        <Stat label="Interfaces up" value={`${x.interfaces.up} / ${x.interfaces.total}`} />
        <Stat label="Interfaces down" value={x.interfaces.down.length} tone={x.interfaces.down.length ? 'var(--warn)' : undefined} sub="admin up, link down" />
        <Stat label="Busiest port" value={x.top_utilization[0] ? fmtPct(x.top_utilization[0].util_pct, 1) : '—'} sub={x.top_utilization[0] ? `${x.top_utilization[0].device_name} ${x.top_utilization[0].name}` : ''} />
        <Stat label="Ports with errors" value={x.top_errors.length} tone={x.top_errors.length ? 'var(--warn)' : undefined} />
      </StatGrid>
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-3">
        <Panel title={<span className="flex items-center gap-2"><Router size={14} />Default gateway</span>} subtitle={g?.detection}>
          {!g ? <Empty title="No default route on the monitoring host" /> : (
            <>
              <KV cols={1} items={[
                ['Address', <Mono>{g.ip}</Mono>], ['Status', g.status ? <Badge status={g.status} /> : '—'], ['Latency', fmtMs(g.latency_ms)], ['MAC', <Mono>{g.mac}</Mono>],
                ['Vendor', g.vendor], ['Model', g.model], ['Via interface', g.interface], ['SNMP', g.snmp ? 'polled' : 'not configured'],
              ]} />
              {g.sys_descr && <div className="text-[12px] text-muted mt-2">{g.sys_descr}</div>}
              {!g.snmp && <Note>Enable SNMP on the gateway to see its interfaces, CPU, memory, routes and neighbors.</Note>}
              {g.device_id ? <Link className="btn btn-sm mt-2" to={`/network-devices/${g.device_id}`}>Open gateway</Link> : <div className="text-[12px] text-muted mt-2">Not in the inventory yet. Add it from IPAM › Addresses.</div>}
            </>
          )}
        </Panel>
        <Panel title="Device health" className="xl:col-span-2" bodyClass="">
          <DataTable rows={x.devices} rowKey={(r: R) => r.id} onRowClick={(r: R) => nav(`/network-devices/${r.id}`)} columns={[
            { key: 'status', label: 'Status', render: (r: R) => <Badge status={r.status} /> },
            { key: 'name', label: 'Device', render: (r: R) => <span><span className="font-medium">{r.name}</span> <Mono>{r.ip}</Mono></span> },
            { key: 'type', label: 'Type', render: (r: R) => typeLabel(r.device_type) },
            { key: 'cpu', label: 'CPU', render: (r: R) => r.cpu_pct !== null ? <div className="w-24"><div className="text-[11.5px] tabular">{fmtPct(r.cpu_pct, 0)}</div><Meter value={r.cpu_pct} /></div> : <span className="text-faint">—</span> },
            { key: 'mem', label: 'Memory', render: (r: R) => r.mem_pct !== null ? <div className="w-24"><div className="text-[11.5px] tabular">{fmtPct(r.mem_pct, 0)}</div><Meter value={r.mem_pct} /></div> : <span className="text-faint">—</span> },
            { key: 'ports', label: 'Ports up', className: 'tabular', render: (r: R) => r.interfaces ? `${r.interfaces_up} / ${r.interfaces}` : '—' },
            { key: 'vlans', label: 'VLANs', className: 'tabular', render: (r: R) => r.vlans || '—' },
            { key: 'snmp', label: 'SNMP', render: (r: R) => !r.snmp_enabled ? <span className="text-faint">off</span> : r.snmp_last_error ? <Badge status="failed" label={`failing ×${r.snmp_failures}`} /> : <span className="text-muted">{fmtAgo(r.snmp_last_poll)}</span> },
          ]} empty={<Empty title="No routers or switches" />} />
        </Panel>
        <Panel title="Highest utilization" bodyClass="">
          <IfaceMini rows={x.top_utilization} value={(i: R) => fmtPct(i.util_pct, 1)} />
        </Panel>
        <Panel title="Interface errors & discards" bodyClass="">
          <IfaceMini rows={x.top_errors} value={(i: R) => `${fmtNum((i.counters?.rx_errors ?? 0) + (i.counters?.tx_errors ?? 0))} err / ${fmtNum((i.counters?.rx_drops ?? 0) + (i.counters?.tx_drops ?? 0))} drop`} empty="No interface errors reported" />
        </Panel>
        <Panel title="Interfaces down" bodyClass="">
          <IfaceMini rows={x.interfaces.down} value={() => <Badge status="down" />} empty="Every administratively enabled port has link" />
        </Panel>
      </div>
    </div>
  )
}

function IfaceMini({ rows, value, empty = 'No data' }: { rows: R[]; value: (i: R) => React.ReactNode; empty?: string }) {
  const nav = useNavigate()
  return <DataTable rows={rows} rowKey={(i: R) => i.id} maxHeight={300} onRowClick={(i: R) => nav(`/interfaces/${i.id}`)} columns={[
    { key: 'device_name', label: 'Device' }, { key: 'name', label: 'Port' }, { key: 'v', label: '', className: 'text-right', render: value },
  ]} empty={<Empty title={empty} />} />
}

export function PortMap({ id }: { id: number }) {
  const nav = useNavigate()
  const d = useApi<R[]>(`/api/network-devices/${id}/ports`, undefined, { interval: 60000 })
  const [onlyUp, setOnlyUp] = useState(false)
  if (!d.data) return d.error ? <ErrorBox error={d.error} onRetry={d.reload} /> : <Loading />
  const ports = d.data.filter((p) => p.if_type !== 'loopback' && (!onlyUp || p.oper_status === 'up'))
  return (
    <div className="space-y-3">
      <Panel title="Port map" subtitle="Port tiles show link state; hover for details. Connected hosts come from the switch's own forwarding table, not ARP."
        actions={<label className="flex items-center gap-1 text-[12px]"><input type="checkbox" checked={onlyUp} onChange={(e) => setOnlyUp(e.target.checked)} />Only ports with link</label>}>
        <div className="flex flex-wrap gap-1.5">
          {ports.map((p) => (
            <button key={p.id} onClick={() => nav(`/interfaces/${p.id}`)} title={`${p.name}${p.alias ? ` (${p.alias})` : ''}\n${p.oper_status} · ${fmtBps(p.effective_speed_bps, 0)}${p.access_vlan ? ` · VLAN ${p.access_vlan}` : ''}\n${p.mac_count} MAC(s)${p.lldp.length ? `\nLLDP: ${p.lldp.map((l: R) => l.name).join(', ')}` : ''}`}
              className="w-[58px] h-[46px] rounded border text-[10.5px] flex flex-col items-center justify-center leading-tight hover:ring-2 hover:ring-accent"
              style={{ borderColor: p.oper_status === 'up' ? 'var(--ok)' : 'var(--line)', background: p.oper_status === 'up' ? 'color-mix(in srgb, var(--ok) 12%, transparent)' : 'var(--panel-2)', color: p.admin_status === 'down' ? 'var(--faint)' : undefined }}>
              <span className="font-medium truncate max-w-[54px]">{p.name.replace(/^(GigabitEthernet|FastEthernet|TenGigabitEthernet|Ethernet)/i, (m: string) => m.slice(0, 2))}</span>
              <span className="text-faint">{p.uplink ? <ArrowUpDown size={10} /> : p.mac_count ? `${p.mac_count}` : ''}{p.access_vlan ? ` v${p.access_vlan}` : ''}</span>
            </button>
          ))}
        </div>
        <div className="text-[11.5px] text-faint mt-2">Green = link up · grey = down · ↕ = uplink (LLDP neighbor or several MACs) · number = MACs learned · vN = access VLAN (PVID)</div>
      </Panel>
      <Panel bodyClass="" title="Ports and connected hosts">
        <DataTable rows={ports} rowKey={(p: R) => p.id} maxHeight={560} columns={[
          { key: 'name', label: 'Port', render: (p: R) => <span className="font-medium">{p.name}</span> },
          { key: 'oper_status', label: 'Link', render: (p: R) => <Badge status={p.oper_status} /> },
          { key: 'speed', label: 'Speed', render: (p: R) => fmtBps(p.effective_speed_bps, 0) },
          { key: 'access_vlan', label: 'VLAN', render: (p: R) => p.access_vlan ?? '—' },
          { key: 'util_pct', label: 'Util.', className: 'tabular', render: (p: R) => fmtPct(p.util_pct, 1) },
          { key: 'connected', label: 'Connected', render: (p: R) => p.lldp.length ? <span>{p.lldp.map((l: R) => `${l.name ?? l.address} (${l.port ?? '?'})`).join(', ')} <Badge status="ok" label={p.lldp[0].protocol} /></span>
            : p.mac_count === 1 ? <span>{p.connected[0].device_id ? <Link className="text-accent" to={`/devices/${p.connected[0].device_id}`} onClick={(e) => e.stopPropagation()}>{p.connected[0].name}</Link> : p.connected[0].name ?? <Mono>{p.connected[0].mac}</Mono>} {p.connected[0].ip && <Mono>{p.connected[0].ip}</Mono>}</span>
            : p.mac_count > 1 ? <span className="text-muted">{p.mac_count} MACs (switch, AP or hypervisor behind this port)</span> : <span className="text-faint">—</span> },
        ]} empty={<Empty title="No interfaces polled yet" />} />
      </Panel>
    </div>
  )
}

export function ResourcesPanel({ id, resources }: { id: number; resources: R }) {
  const [range, setRange] = useState<RangeState>({ preset: '24h' })
  const d = useApi<R[]>(`/api/network-devices/${id}/metrics`, rangeParams(range), { interval: 60000 })
  return (
    <Panel title="CPU & memory" subtitle={resources ? `${resources.source} · ${fmtAgo(resources.ts)}` : 'Not reported over SNMP'} actions={<TimeRangePicker value={range} onChange={setRange} />}>
      {!resources ? <Empty title="No CPU or memory data">The device does not expose HOST-RESOURCES, UCD-SNMP or Cisco process/memory MIBs. Values are never estimated.</Empty> : (
        <div className="grid grid-cols-1 lg:grid-cols-[220px_1fr] gap-4">
          <div className="space-y-3">
            <div><div className="flex justify-between text-[12.5px] mb-1"><span>CPU</span><span className="tabular">{fmtPct(resources.cpu_pct, 1)}</span></div><Meter value={resources.cpu_pct} /></div>
            <div><div className="flex justify-between text-[12.5px] mb-1"><span>Memory</span><span className="tabular">{fmtPct(resources.mem_pct, 1)}</span></div><Meter value={resources.mem_pct} /></div>
          </div>
          {d.data && d.data.length > 0 ? <TimeChart height={180} yMin={0} yMax={100} yFormat={(v) => `${v}%`} legend series={[
            { name: 'CPU', data: toPoints(d.data, (r: R) => r.ts, (r: R) => r.cpu_pct), color: '--s1' },
            { name: 'Memory', data: toPoints(d.data, (r: R) => r.ts, (r: R) => r.mem_pct), color: '--s3' },
          ]} /> : <div className="text-muted text-[12.5px]">No samples in this range.</div>}
        </div>
      )}
    </Panel>
  )
}
