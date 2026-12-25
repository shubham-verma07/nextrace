import { ArrowLeft, RefreshCw } from 'lucide-react'
import { useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { can, useAuth } from '../App'
import { PortMap, ResourcesPanel } from '../components/NetDevExtra'
import { Badge, DataTable, Empty, ErrorBox, KV, Loading, Mono, Note, PageHeader, Panel, Tabs, useToast } from '../components/ui'
import { post } from '../lib/api'
import { fmtAgo, fmtBps, fmtDuration, fmtNum, fmtPct, fmtTime } from '../lib/format'
import { useApi } from '../lib/hooks'

/* eslint-disable @typescript-eslint/no-explicit-any */
type R = any

export default function NetworkDeviceDetail() {
  const { id } = useParams()
  const { user } = useAuth()
  const nav = useNavigate()
  const toast = useToast()
  const d = useApi<R>(`/api/network-devices/${id}`, undefined, { interval: 30000 })
  const [tab, setTab] = useState('ports')
  const [polling, setPolling] = useState(false)
  const [q, setQ] = useState('')
  if (d.loading && !d.data) return <Loading />
  if (!d.data) return <ErrorBox error={d.error} onRetry={d.reload} />
  const dev = d.data.device
  const info = dev.snmp_info ?? {}
  const macs = d.data.mac_table.filter((m: R) => !q || m.mac.includes(q.toLowerCase()) || (m.if_name ?? '').toLowerCase().includes(q.toLowerCase()) || String(m.vlan ?? '').includes(q))
  return (
    <div className="space-y-3">
      <Link to="/network-devices" className="text-muted hover:text-fg inline-flex items-center gap-1 text-[12px]"><ArrowLeft size={13} />Routers &amp; Switches</Link>
      <PageHeader title={<span className="flex items-center gap-2">{dev.name} <Badge status={dev.status} /></span>} subtitle={<span><Mono>{dev.ip}</Mono> · {info.vendor ?? dev.vendor ?? 'unknown vendor'} {dev.model ?? ''}</span>}
        actions={<>
          <Link className="btn btn-sm" to={`/devices/${dev.id}`}>Device &amp; heartbeat</Link>
          {can(user, 'operator') && <button className="btn btn-sm btn-primary" disabled={polling} onClick={async () => {
            setPolling(true)
            try { const r = await post<R>(`/api/network-devices/${dev.id}/poll`); r.error ? toast(r.error, 'error') : toast(`Polled: ${r.interfaces} interfaces, ${r.mac_entries} MAC entries, ${r.neighbors} neighbors`); d.reload() } catch (e) { toast((e as Error).message, 'error') } finally { setPolling(false) }
          }}><RefreshCw size={12} className={polling ? 'animate-spin' : ''} />Poll now</button>}
        </>} />
      {!dev.snmp_credential_id && <Note tone="warn">No SNMP credential is assigned to this device. Edit the device to assign one and enable SNMP polling.</Note>}
      {dev.snmp_last_error && <ErrorBox error={`Last SNMP poll failed: ${dev.snmp_last_error}`} />}
      <Panel title="System">
        <KV cols={2} items={[['Hostname (sysName)', info.name], ['Management IP', <Mono>{dev.ip}</Mono>], ['Vendor', info.vendor ?? dev.vendor], ['Model', info.model ?? dev.model],
          ['Serial', info.serial], ['Uptime', fmtDuration(info.uptime_s)], ['Location', info.location], ['Contact', info.contact],
          ['sysObjectID', <Mono>{info.object_id}</Mono>], ['Credential', d.data.snmp_credential ? `${d.data.snmp_credential.name} (v${d.data.snmp_credential.version})` : '—'],
          ['Last poll', `${fmtTime(dev.snmp_last_poll)} (${fmtAgo(dev.snmp_last_poll)})`], ['Poll interval', `${dev.snmp_interval_s}s`]]} />
        {info.descr && <div className="mt-2 text-[12px] text-muted break-words">{info.descr}</div>}
      </Panel>
      <ResourcesPanel id={dev.id} resources={d.data.resources} />
      <Tabs tabs={[{ id: 'ports', label: 'Port map' }, { id: 'interfaces', label: `Interfaces (${d.data.interfaces.length})` }, { id: 'vlans', label: `VLANs (${d.data.vlans?.length ?? 0})` }, { id: 'mac', label: `MAC table (${d.data.mac_table.length})` }, { id: 'neighbors', label: `LLDP / CDP neighbors (${d.data.neighbors.length})` }]} value={tab} onChange={setTab} />
      {tab === 'interfaces' && (
        <Panel bodyClass="">
          <DataTable rows={d.data.interfaces} rowKey={(i) => i.id} clientSort onRowClick={(i) => nav(`/interfaces/${i.id}`)} columns={[
            { key: 'if_index', label: 'ifIndex', sortable: true, className: 'tabular' },
            { key: 'name', label: 'Name', sortable: true, render: (i) => <span className="font-medium">{i.name}</span> },
            { key: 'alias', label: 'Description', render: (i) => <span className="text-muted">{i.alias ?? i.description ?? '—'}</span> },
            { key: 'admin_status', label: 'Admin', render: (i) => <Badge status={i.admin_status} /> },
            { key: 'oper_status', label: 'Port state', sortable: true, render: (i) => <Badge status={i.oper_status} /> },
            { key: 'effective_speed_bps', label: 'Speed', sortable: true, render: (i) => fmtBps(i.effective_speed_bps, 0) },
            { key: 'rx_bps', label: 'In', sortable: true, className: 'tabular', render: (i) => fmtBps(i.rx_bps) },
            { key: 'tx_bps', label: 'Out', sortable: true, className: 'tabular', render: (i) => fmtBps(i.tx_bps) },
            { key: 'util_pct', label: 'Util.', sortable: true, className: 'tabular', render: (i) => fmtPct(i.util_pct) },
            { key: 'err', label: 'Errors in/out', className: 'tabular', render: (i) => `${fmtNum(i.counters?.rx_errors)} / ${fmtNum(i.counters?.tx_errors)}` },
            { key: 'drops', label: 'Discards in/out', className: 'tabular', render: (i) => `${fmtNum(i.counters?.rx_drops)} / ${fmtNum(i.counters?.tx_drops)}` },
            { key: 'mac', label: 'MAC', render: (i) => <Mono>{i.mac}</Mono> },
          ]} empty={<Empty title="No interfaces polled yet" />} />
        </Panel>
      )}
      {tab === 'ports' && <PortMap id={dev.id} />}
      {tab === 'vlans' && (
        <Panel bodyClass="" title="VLANs" subtitle="From Q-BRIDGE-MIB (dot1qVlanStaticTable) or Cisco VTP">
          <DataTable rows={d.data.vlans ?? []} rowKey={(v) => v.id} columns={[
            { key: 'vlan_id', label: 'VLAN', className: 'tabular' }, { key: 'name', label: 'Name' }, { key: 'status', label: 'Status' },
            { key: 'untagged_ports', label: 'Untagged ports', render: (v) => <span className="text-[12px]">{(v.untagged_ports ?? []).join(', ') || '—'}</span> },
            { key: 'source', label: 'Source' }, { key: 'seen_at', label: 'Polled', render: (v) => fmtAgo(v.seen_at) },
          ]} empty={<Empty title="No VLANs reported">The device does not expose Q-BRIDGE-MIB or Cisco VTP VLAN tables.</Empty>} />
        </Panel>
      )}
      {tab === 'mac' && (
        <Panel bodyClass="" actions={<input className="inp w-56" placeholder="Filter MAC, port or VLAN" value={q} onChange={(e) => setQ(e.target.value)} />} title="Forwarding database (BRIDGE-MIB / Q-BRIDGE-MIB)">
          <DataTable rows={macs} rowKey={(m) => m.id} clientSort maxHeight={560} columns={[
            { key: 'mac', label: 'MAC', sortable: true, render: (m) => <Mono>{m.mac}</Mono> }, { key: 'vendor', label: 'Vendor', render: (m) => m.vendor ?? '—' },
            { key: 'vlan', label: 'VLAN', sortable: true }, { key: 'if_name', label: 'Port', sortable: true, render: (m) => m.if_name ?? (m.bridge_port ? `bridge port ${m.bridge_port}` : '—') },
            { key: 'entry_status', label: 'Type', render: (m) => m.entry_status ?? '—' }, { key: 'seen_at', label: 'Polled', render: (m) => fmtAgo(m.seen_at) },
          ]} empty={<Empty title="No MAC entries">The device did not return a bridge forwarding table (routers usually do not have one).</Empty>} />
        </Panel>
      )}
      {tab === 'neighbors' && (
        <Panel bodyClass="" title="Neighbor tables" subtitle="As reported by the device; these feed the confirmed links on the Topology page">
          <DataTable rows={d.data.neighbors} rowKey={(n) => n.id} columns={[
            { key: 'protocol', label: 'Protocol', render: (n) => n.protocol.toUpperCase() }, { key: 'local_port', label: 'Local port' },
            { key: 'remote_name', label: 'Neighbor' }, { key: 'remote_port', label: 'Neighbor port' }, { key: 'remote_address', label: 'Address', render: (n) => <Mono>{n.remote_address}</Mono> },
            { key: 'remote_platform', label: 'Platform', render: (n) => <span className="text-muted truncate block max-w-[300px]" title={n.remote_platform}>{n.remote_platform ?? '—'}</span> },
          ]} empty={<Empty title="No LLDP/CDP neighbors">The device returned no LLDP-MIB or CISCO-CDP-MIB entries.</Empty>} />
        </Panel>
      )}
    </div>
  )
}
