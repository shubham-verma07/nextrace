import { CheckCheck, ShieldAlert, ShieldCheck, SlidersHorizontal } from 'lucide-react'
import { useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { can, useAuth } from '../App'
import { TimeChart } from '../components/charts'
import { Badge, Confirm, DataTable, Empty, ErrorBox, Loading, Mono, Note, PageHeader, Pagination, Panel, Stat, StatGrid, Tabs, useToast } from '../components/ui'
import { post } from '../lib/api'
import { fmtAgo, fmtTime, typeLabel } from '../lib/format'
import { useApi } from '../lib/hooks'

/* eslint-disable @typescript-eslint/no-explicit-any */
type R = any

// Four event families keep the timeline readable (fixed colour order).
const FAMILIES: [string, string[], string][] = [
  ['Devices appeared / disappeared', ['device_discovered', 'device_disappeared', 'neighbor_new'], '--s1'],
  ['Address changes', ['mac_changed', 'neighbor_mac_changed', 'ip_changed', 'ip_conflict'], '--s2'],
  ['Port & service changes', ['port_opened', 'port_closed', 'service_changed'], '--s3'],
  ['Service failures', ['snmp_unavailable', 'dns_failure'], '--s4'],
]

const ALERT_LABEL: Record<string, string> = {
  new_device: 'New device', unknown_device: 'Unknown device', duplicate_ip: 'Duplicate IP', mac_changed: 'MAC address changed', ip_changed: 'IP changed',
  new_port: 'New open port', port_closed: 'Port closed', unexpected_service: 'Unexpected service', device_disappeared: 'Device disappeared',
  new_neighbor: 'New neighbor', ssl_expiry: 'Certificate expiring',
}

export default function Security() {
  const nav = useNavigate()
  const [tab, setTab] = useState('overview')
  const s = useApi<R>('/api/security/summary', undefined, { interval: 30000 })
  const x = s.data
  return (
    <div className="space-y-3">
      <PageHeader title="Security & Exposure" subtitle="Inventory changes, open services and certificates measured against your accepted baseline. Nothing here is probed beyond the scans you schedule."
        actions={<Link className="btn" to="/alerts/rules"><SlidersHorizontal size={13} />Alert rules</Link>} />
      <ErrorBox error={s.error} onRetry={s.reload} />
      {!x ? <Loading /> : (
        <>
          <StatGrid cols="grid-cols-2 sm:grid-cols-4 xl:grid-cols-8">
            <Stat label="Online addresses" value={x.inventory.online} onClick={() => nav('/ipam/addresses?status=online')} />
            <Stat label="Not approved" value={x.inventory.unapproved} tone={x.inventory.unapproved ? 'var(--warn)' : undefined} onClick={() => setTab('unapproved')} />
            <Stat label="Unknown type" value={x.inventory.unknown_type} sub="below 60% confidence" onClick={() => nav('/devices?unknown=1')} />
            <Stat label="New in 24 h" value={x.inventory.new_24h} sub={`${x.inventory.new_7d} in 7 days`} />
            <Stat label="Active IP conflicts" value={x.inventory.active_conflicts} tone={x.inventory.active_conflicts ? 'var(--crit)' : undefined} onClick={() => nav('/ipam/conflicts')} />
            <Stat label="Open ports" value={x.exposure.open_ports} sub={`${x.exposure.hosts_scanned} hosts scanned`} onClick={() => nav('/ports/services')} />
            <Stat label="Not in baseline" value={x.exposure.not_in_baseline} tone={x.exposure.not_in_baseline ? 'var(--warn)' : undefined} onClick={() => nav('/ports/services?baseline=0')} />
            <Stat label="Risky services" value={x.exposure.risky_services.length} tone={x.exposure.risky_services.length ? 'var(--warn)' : undefined} />
          </StatGrid>
          <Tabs value={tab} onChange={setTab} tabs={[{ id: 'overview', label: 'Overview' }, { id: 'unapproved', label: `Approval queue (${x.inventory.unapproved})` }, { id: 'events', label: 'Security events' }]} />
          {tab === 'overview' && <Overview x={x} />}
          {tab === 'unapproved' && <Unapproved onChange={s.reload} />}
          {tab === 'events' && <Events />}
        </>
      )}
    </div>
  )
}

function Overview({ x }: { x: R }) {
  const days = [...new Set<string>(x.timeline.map((r: R) => r.day))].sort()
  const series = FAMILIES.map(([name, types, color]) => ({
    name, color, type: 'bar' as const, stack: 'ev',
    data: days.map((d) => [new Date(d).getTime(), x.timeline.filter((r: R) => r.day === d && types.includes(r.type)).reduce((a: number, r: R) => a + r.count, 0)] as [number, number]),
  }))
  const c = x.changes_7d
  return (
    <div className="grid grid-cols-1 xl:grid-cols-3 gap-3">
      <Panel title="Changes in the last 7 days" className="xl:col-span-1">
        <div className="grid grid-cols-2 gap-x-4 gap-y-2 text-[12.5px]">
          {([['New devices', c.new_devices], ['Disappeared', c.disappeared], ['MAC changes', c.mac_changes], ['IP changes', c.ip_changes],
            ['Ports opened', c.new_ports], ['Ports closed', c.closed_ports], ['Service changes', c.service_changes], ['New ARP neighbors', c.new_neighbors]] as [string, number][]).map(([k, v]) => (
            <div key={k} className="flex justify-between border-b border-line/60 py-1"><span className="text-muted">{k}</span><span className="tabular font-medium">{v}</span></div>
          ))}
        </div>
        <div className="lbl mt-4">Open security alerts</div>
        {x.open_alerts.length === 0 ? <div className="flex items-center gap-2 text-[12.5px] text-muted"><ShieldCheck size={14} className="text-ok" />No open security alerts</div> : (
          <ul className="space-y-1 text-[12.5px]">
            {x.open_alerts.map((a: R) => (
              <li key={a.type + a.severity} className="flex items-center justify-between border-b border-line/60 py-1">
                <Link to={`/alerts?type=${a.type}`} className="hover:text-accent">{ALERT_LABEL[a.type] ?? a.type}</Link>
                <span className="flex items-center gap-2"><Badge status={a.severity} /><span className="tabular">{a.count}</span></span>
              </li>
            ))}
          </ul>
        )}
      </Panel>
      <Panel title="Security events per day (30 days)" className="xl:col-span-2" subtitle="Events grouped into four families">
        {days.length === 0 ? <Empty title="No security events in 30 days" /> : <TimeChart series={series} height={260} zoom={false} legend start={Date.now() - 30 * 86400000} end={Date.now()} />}
      </Panel>
      <Panel title="Risky services exposed" subtitle="Plain-text or remotely exploitable protocols found by port scans" bodyClass="" className="xl:col-span-2">
        <DataTable rows={x.exposure.risky_services} rowKey={(r: R) => r.id} maxHeight={360} columns={[
          { key: 'ip', label: 'Host', render: (r: R) => <span><Mono>{r.ip}</Mono>{r.hostname && <span className="text-muted ml-1">{r.hostname}</span>}</span> },
          { key: 'port', label: 'Port', className: 'tabular', render: (r: R) => `${r.port}/${r.protocol}` },
          { key: 'label', label: 'Risk', render: (r: R) => <span className="inline-flex items-center gap-1"><ShieldAlert size={13} className="text-warn" />{r.label}</span> },
          { key: 'service', label: 'Detected', render: (r: R) => [r.service, r.product, r.version].filter(Boolean).join(' ') || '—' },
          { key: 'baseline', label: 'Baseline', render: (r: R) => r.baseline ? <Badge status="ok" label="accepted" /> : <Badge status="warning" label="new" /> },
          { key: 'last_seen', label: 'Last seen', render: (r: R) => fmtAgo(r.last_seen) },
        ]} empty={<Empty title="No risky services found">Only hosts you have port-scanned are covered.</Empty>} />
      </Panel>
      <Panel title="TLS certificates" subtitle="From HTTPS and TLS port probes" bodyClass="">
        <DataTable rows={x.certificates} rowKey={(r: R) => `${r.ip}:${r.port}`} maxHeight={360} columns={[
          { key: 'ip', label: 'Endpoint', render: (r: R) => <Mono>{`${r.ip}:${r.port}`}</Mono> },
          { key: 'subject', label: 'Subject', render: (r: R) => <span className="truncate block max-w-[140px]" title={r.subject}>{r.subject ?? '—'}</span> },
          { key: 'days_left', label: 'Expires', render: (r: R) => <Badge status={r.days_left < 0 ? 'critical' : r.days_left < 14 ? 'warning' : 'ok'} label={r.days_left < 0 ? 'expired' : `${Math.floor(r.days_left)} days`} /> },
        ]} empty={<Empty title="No certificates seen yet" />} />
      </Panel>
    </div>
  )
}

function Unapproved({ onChange }: { onChange: () => void }) {
  const { user } = useAuth()
  const toast = useToast()
  const [page, setPage] = useState(1)
  const [sel, setSel] = useState<Set<string>>(new Set())
  const [confirmAll, setConfirmAll] = useState(false)
  const d = useApi<R>('/api/security/unapproved', { page, page_size: 50 })
  const op = can(user, 'operator')
  const approve = async (body: R) => {
    const r: R = await post('/api/security/approve', { approved: true, ...body })
    toast(`${r.updated} address${r.updated === 1 ? '' : 'es'} approved`); setSel(new Set()); d.reload(); onChange()
  }
  const items: R[] = d.data?.items ?? []
  return (
    <Panel bodyClass="" title="Addresses awaiting approval" subtitle="Approving records the device as known. New or changed devices raise alerts until they are approved."
      actions={op && <>
        <button className="btn btn-sm" disabled={!sel.size} onClick={() => approve({ ips: [...sel] })}><CheckCheck size={12} />Approve selected ({sel.size})</button>
        <button className="btn btn-sm" onClick={() => setConfirmAll(true)}>Approve all online</button>
      </>}>
      <ErrorBox error={d.error} onRetry={d.reload} />
      {d.loading && !d.data ? <Loading /> : (
        <DataTable rows={items} rowKey={(r: R) => r.ip} columns={[
          ...(op ? [{ key: 'sel', label: <input type="checkbox" aria-label="Select all" checked={items.length > 0 && items.every((r) => sel.has(r.ip))} onChange={(e) => setSel(e.target.checked ? new Set(items.map((r) => r.ip)) : new Set())} />,
            render: (r: R) => <input type="checkbox" aria-label={`Select ${r.ip}`} checked={sel.has(r.ip)} onChange={(e) => { const n = new Set(sel); if (e.target.checked) n.add(r.ip); else n.delete(r.ip); setSel(n) }} /> }] : []),
          { key: 'ip', label: 'IP', render: (r: R) => <Mono>{r.ip}</Mono> },
          { key: 'hostname', label: 'Hostname', render: (r: R) => r.hostname ?? '—' },
          { key: 'mac', label: 'MAC', render: (r: R) => <Mono>{r.mac}</Mono> },
          { key: 'vendor', label: 'Vendor', render: (r: R) => r.vendor ?? '—' },
          { key: 'device_type', label: 'Type', render: (r: R) => `${typeLabel(r.device_type)}${r.type_confidence ? ` · ${r.type_confidence}%` : ''}` },
          { key: 'first_seen', label: 'First seen', render: (r: R) => <span title={fmtTime(r.first_seen)}>{fmtAgo(r.first_seen)}</span> },
          ...(op ? [{ key: 'act', label: '', render: (r: R) => <button className="btn btn-sm" onClick={(e) => { e.stopPropagation(); approve({ ips: [r.ip] }) }}>Approve</button> }] : []),
        ]} empty={<Empty title="Every online address is approved" />} />
      )}
      <Pagination page={page} pageSize={50} total={d.data?.total ?? 0} onPage={setPage} />
      {confirmAll && <Confirm title="Approve all online addresses" confirmLabel="Approve all" onClose={() => setConfirmAll(false)}
        message="Every address currently online will be marked as a known, approved device and its new-device alerts resolved. Only do this when you have checked the inventory."
        onConfirm={() => approve({ all_online: true })} />}
      {!op && <div className="p-3"><Note>Approving devices needs the operator role.</Note></div>}
    </Panel>
  )
}

function Events() {
  const d = useApi<R[]>('/api/security/events', { range: '7d', limit: 1000 })
  return (
    <Panel bodyClass="" title="Security events (7 days)" actions={<Link className="text-accent text-[12px]" to="/events">All events</Link>}>
      <ErrorBox error={d.error} onRetry={d.reload} />
      {!d.data ? <Loading /> : (
        <DataTable rows={d.data} rowKey={(e: R) => e.id} maxHeight={600} columns={[
          { key: 'ts', label: 'Time', render: (e: R) => fmtTime(e.ts) }, { key: 'severity', label: 'Severity', render: (e: R) => <Badge status={e.severity} /> },
          { key: 'type', label: 'Type' }, { key: 'message', label: 'Message' },
          { key: 'device_id', label: '', render: (e: R) => e.device_id ? <Link className="text-accent text-[12px]" to={`/devices/${e.device_id}`}>device</Link> : null },
        ]} empty={<Empty title="No security events in 7 days" />} />
      )}
    </Panel>
  )
}
