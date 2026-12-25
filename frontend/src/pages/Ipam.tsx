import { Download, Pencil, Play, Plus, RefreshCw, Search, Trash2, Wand2, X } from 'lucide-react'
import { useEffect, useMemo, useState } from 'react'
import { useNavigate, useParams, useSearchParams } from 'react-router-dom'
import { can, useAuth } from '../App'
import { Badge, Confirm, DataTable, Empty, ErrorBox, Field, KV, Loading, Meter, Modal, Mono, Note, PageHeader, Pagination, Panel, Tabs, Tag, useToast, type Column } from '../components/ui'
import { del, download, get, patch, post } from '../lib/api'
import { DEVICE_TYPES, fmtAgo, fmtMs, fmtPct, fmtTime, typeLabel } from '../lib/format'
import { useApi } from '../lib/hooks'

/* eslint-disable @typescript-eslint/no-explicit-any */
type R = any

const TABS = [
  { id: 'subnets', label: 'Subnets' }, { id: 'addresses', label: 'IP Addresses' }, { id: 'discovery', label: 'Discovery' },
  { id: 'reservations', label: 'Reservations' }, { id: 'conflicts', label: 'IP Conflicts' }, { id: 'history', label: 'IP History' },
  { id: 'dhcp', label: 'DHCP Leases' },
]

export default function Ipam() {
  const { tab = 'subnets' } = useParams()
  const nav = useNavigate()
  return (
    <div>
      <PageHeader title="IP Address Management" subtitle="Subnets, address inventory, discovery, reservations and conflict detection" />
      <Tabs tabs={TABS} value={tab} onChange={(t) => nav(`/ipam/${t}`)} />
      {tab === 'subnets' && <Subnets />}
      {tab === 'addresses' && <Addresses />}
      {tab === 'discovery' && <Discovery />}
      {tab === 'reservations' && <Reservations />}
      {tab === 'conflicts' && <Conflicts />}
      {tab === 'history' && <History />}
      {tab === 'dhcp' && <DhcpLeases />}
    </div>
  )
}

// ------------------------------------------------------------------ subnets
function Subnets() {
  const { user } = useAuth()
  const toast = useToast()
  const nav = useNavigate()
  const subs = useApi<R[]>('/api/ipam/subnets', undefined, { interval: 30000 })
  const host = useApi<R>('/api/ipam/host-network')
  const sugg = useApi<R[]>('/api/ipam/subnet-suggestions')
  const [edit, setEdit] = useState<R | null>(null)
  const [delS, setDelS] = useState<R | null>(null)
  const op = can(user, 'operator')

  const scan = async (s: R) => {
    try {
      const r = await post<R>('/api/discovery/scans', { subnet_id: s.id })
      toast(`Scan #${r.id} queued for ${s.cidr}`)
      nav(`/ipam/discovery?scan=${r.id}`)
    } catch (e) { toast((e as Error).message, 'error') }
  }

  const cols: Column<R>[] = [
    { key: 'name', label: 'Subnet', sortable: true, render: (s) => <div><div className="font-medium">{s.name}</div><Mono>{s.cidr}</Mono>{s.vlan && <Tag>VLAN {s.vlan}</Tag>}</div> },
    { key: 'subnet_mask', label: 'Mask / Broadcast', render: (s) => <div className="mono text-muted">{s.subnet_mask}<br />{s.broadcast_address ?? '—'}</div> },
    { key: 'usable_capacity', label: 'Capacity', sortable: true, className: 'tabular', render: (s) => <div>{s.usable_capacity.toLocaleString()}<div className="text-faint text-[11px]">{s.total_capacity.toLocaleString()} total</div></div> },
    { key: 'detected_devices', label: 'Devices', className: 'tabular', sortable: true },
    { key: 'used', label: 'Used', className: 'tabular', sortable: true, render: (s) => <span>{s.used}<span className="text-faint"> ({s.online} online)</span></span> },
    { key: 'reserved', label: 'Reserved', className: 'tabular', sortable: true },
    { key: 'assign', label: 'Static / DHCP', className: 'tabular', render: (s) => <span title={s.dhcp_range_size ? `DHCP range ${s.dhcp_start} – ${s.dhcp_end} (${s.dhcp_range_size} addresses)` : 'No DHCP range recorded'}>{s.static ?? 0} / {s.dhcp ?? 0}{s.dhcp_range_size ? <div className="text-faint text-[11px]">pool {s.dhcp_range_size}</div> : null}</span> },
    { key: 'available', label: 'Available', className: 'tabular', render: (s) => s.available_reliable ? s.available : <span className="text-faint" title={s.available_note}>not verified</span> },
    { key: 'utilization_pct', label: 'Utilization', sortable: true, render: (s) => <div className="w-28"><div className="tabular text-[12px] mb-0.5">{fmtPct(s.utilization_pct)}</div><Meter value={s.utilization_pct} /></div> },
    { key: 'last_scan_at', label: 'Last scan', sortable: true, render: (s) => <span title={fmtTime(s.last_scan_at)}>{fmtAgo(s.last_scan_at)}{s.scan_interval_minutes ? <div className="text-faint text-[11px]">every {s.scan_interval_minutes} min</div> : null}</span> },
    { key: 'status', label: 'Status', render: (s) => <Badge status={s.status} /> },
    { key: 'actions', label: '', render: (s) => op && (
      <div className="flex gap-1 justify-end" onClick={(e) => e.stopPropagation()}>
        <button className="btn btn-sm" title="Scan now" onClick={() => scan(s)}><Play size={12} />Scan</button>
        <button className="btn btn-sm" title="Edit" onClick={() => setEdit(s)}><Pencil size={12} /></button>
        <button className="btn btn-sm btn-danger" title="Delete" onClick={() => setDelS(s)}><Trash2 size={12} /></button>
      </div>
    ) },
  ]
  const p = host.data?.primary
  return (
    <div className="space-y-3">
      <Panel title="Monitoring host network (auto-detected)" actions={op && (
        <button className="btn btn-sm" onClick={async () => {
          try { const r = await post<R>('/api/ipam/subnets/auto-detect'); toast(r.created.length ? `Added ${r.created.join(', ')}` : 'No new connected subnets'); subs.reload() } catch (e) { toast((e as Error).message, 'error') }
        }}><Wand2 size={13} />Add connected subnets</button>
      )}>
        {host.loading ? <Loading /> : p ? (
          <KV cols={3} items={[
            ['Host IP', <Mono>{p.ip}</Mono>], ['Interface', p.interface], ['Subnet', <Mono>{p.subnet}</Mono>], ['Subnet mask', <Mono>{p.netmask}</Mono>],
            ['Network address', <Mono>{p.network_address}</Mono>], ['Broadcast', <Mono>{p.broadcast}</Mono>], ['Default gateway', <Mono>{p.gateway}</Mono>],
            ['DNS servers', (p.dns_servers ?? []).join(', ') || '—'], ['Connected subnets', (host.data.connected_subnets ?? []).map((c: R) => c.cidr).join(', ') || '—'],
          ]} />
        ) : <ErrorBox error={host.error ?? 'Could not detect host network'} />}
      </Panel>
      <Panel title="Subnets" bodyClass="" actions={op && <button className="btn btn-sm btn-primary" onClick={() => setEdit({})}><Plus size={13} />Add subnet</button>}>
        <ErrorBox error={subs.error} onRetry={subs.reload} />
        {subs.loading && !subs.data ? <Loading /> : (
          <DataTable columns={cols} rows={subs.data ?? []} rowKey={(s) => s.id} clientSort onRowClick={(s) => nav(`/ipam/addresses?subnet_id=${s.id}`)}
            empty={<Empty title="No subnets yet">Use “Add connected subnets” to import the monitoring host’s networks, or add a CIDR manually.</Empty>} />
        )}
      </Panel>
      {(sugg.data ?? []).length > 0 && (
        <Panel title="Subnets seen but not managed" subtitle="Reported by SNMP routers (ipAddrTable) or by the monitoring host's interfaces" bodyClass="">
          <DataTable rows={sugg.data ?? []} rowKey={(x: R) => x.cidr} columns={[
            { key: 'cidr', label: 'Subnet', render: (x: R) => <Mono>{x.cidr}</Mono> }, { key: 'gateway', label: 'Router address', render: (x: R) => <Mono>{x.gateway}</Mono> },
            { key: 'source', label: 'Seen via' },
            { key: 'add', label: '', render: (x: R) => op && <button className="btn btn-sm" onClick={() => setEdit({ cidr: x.cidr, gateway: x.gateway ?? '', name: x.cidr })}><Plus size={12} />Add to IPAM</button> },
          ]} />
        </Panel>
      )}
      {edit && <SubnetForm subnet={edit} onClose={() => setEdit(null)} onSaved={() => { setEdit(null); subs.reload(); sugg.reload() }} />}
      {delS && <Confirm title="Delete subnet" danger confirmLabel="Delete" message={<>Delete <b>{delS.cidr}</b>? IP records stay in the inventory and are re-attached to any other matching subnet.</>}
        onConfirm={async () => { await del(`/api/ipam/subnets/${delS.id}`); subs.reload(); toast('Subnet deleted') }} onClose={() => setDelS(null)} />}
    </div>
  )
}

const METHODS: [string, string][] = [['arp', 'ARP sweep'], ['icmp', 'ICMP ping'], ['tcp', 'TCP probes'], ['dns', 'Reverse DNS'], ['mdns', 'mDNS'], ['nmap', 'Nmap'], ['snmp', 'SNMP'], ['dhcp', 'DHCP leases']]

function SubnetForm({ subnet, onClose, onSaved }: { subnet: R; onClose: () => void; onSaved: () => void }) {
  const isNew = !subnet.id
  const [f, setF] = useState<R>({
    name: subnet.name ?? '', cidr: subnet.cidr ?? '', vlan: subnet.vlan ?? '', gateway: subnet.gateway ?? '', dns_servers: (subnet.dns_servers ?? []).join(', '),
    description: subnet.description ?? '', discovery_enabled: subnet.discovery_enabled ?? true, scan_interval_minutes: subnet.scan_interval_minutes ?? '',
    scan_methods: subnet.scan_methods ?? null, dhcp_start: subnet.dhcp_start ?? '', dhcp_end: subnet.dhcp_end ?? '', dhcp_server: subnet.dhcp_server ?? '', domain: subnet.domain ?? '',
  })
  const [err, setErr] = useState<string | null>(null)
  const set = (k: string, v: unknown) => setF({ ...f, [k]: v })
  const save = async () => {
    const body: R = {
      name: f.name, vlan: f.vlan === '' ? null : Number(f.vlan), gateway: f.gateway || null,
      dns_servers: f.dns_servers ? f.dns_servers.split(',').map((x: string) => x.trim()).filter(Boolean) : null,
      description: f.description || null, discovery_enabled: f.discovery_enabled,
      scan_interval_minutes: f.scan_interval_minutes === '' ? null : Number(f.scan_interval_minutes), scan_methods: f.scan_methods,
      dhcp_start: f.dhcp_start || null, dhcp_end: f.dhcp_end || null, dhcp_server: f.dhcp_server || null, domain: f.domain || null,
    }
    try {
      if (isNew) await post('/api/ipam/subnets', { ...body, cidr: f.cidr })
      else await patch(`/api/ipam/subnets/${subnet.id}`, body)
      onSaved()
    } catch (e) { setErr((e as Error).message) }
  }
  return (
    <Modal title={isNew ? 'Add subnet' : `Edit ${subnet.cidr}`} onClose={onClose} footer={<><button className="btn" onClick={onClose}>Cancel</button><button className="btn btn-primary" onClick={save}>Save</button></>}>
      <div className="grid grid-cols-2 gap-3">
        <Field label="Name"><input className="inp w-full" value={f.name} onChange={(e) => set('name', e.target.value)} /></Field>
        <Field label="CIDR" hint="e.g. 192.168.1.0/24, 10.0.0.0/24, 172.16.0.0/16"><input className="inp w-full mono" value={f.cidr} disabled={!isNew} onChange={(e) => set('cidr', e.target.value)} /></Field>
        <Field label="Gateway"><input className="inp w-full mono" value={f.gateway} onChange={(e) => set('gateway', e.target.value)} /></Field>
        <Field label="VLAN"><input className="inp w-full" type="number" value={f.vlan} onChange={(e) => set('vlan', e.target.value)} /></Field>
        <Field label="DNS servers" className="col-span-2" hint="Comma separated"><input className="inp w-full mono" value={f.dns_servers} onChange={(e) => set('dns_servers', e.target.value)} /></Field>
        <Field label="DHCP range start" hint="Addresses in the range are treated as DHCP-assigned"><input className="inp w-full mono" value={f.dhcp_start} onChange={(e) => set('dhcp_start', e.target.value)} /></Field>
        <Field label="DHCP range end"><input className="inp w-full mono" value={f.dhcp_end} onChange={(e) => set('dhcp_end', e.target.value)} /></Field>
        <Field label="DHCP server"><input className="inp w-full mono" value={f.dhcp_server} onChange={(e) => set('dhcp_server', e.target.value)} /></Field>
        <Field label="DNS domain"><input className="inp w-full mono" value={f.domain} onChange={(e) => set('domain', e.target.value)} placeholder="office.lan" /></Field>
        <Field label="Description" className="col-span-2"><input className="inp w-full" value={f.description} onChange={(e) => set('description', e.target.value)} /></Field>
        <Field label="Scheduled discovery" hint="Minutes between scans; empty = manual only (min 5)"><input className="inp w-full" type="number" min={5} value={f.scan_interval_minutes} onChange={(e) => set('scan_interval_minutes', e.target.value)} /></Field>
        <Field label="Discovery enabled"><label className="flex items-center gap-2 mt-1.5"><input type="checkbox" checked={f.discovery_enabled} onChange={(e) => set('discovery_enabled', e.target.checked)} /> Allow scans of this subnet</label></Field>
        <div className="col-span-2">
          <span className="lbl">Scan methods (empty = global defaults)</span>
          <div className="flex flex-wrap gap-x-4 gap-y-1">
            {METHODS.map(([id, l]) => (
              <label key={id} className="flex items-center gap-1.5"><input type="checkbox" checked={(f.scan_methods ?? []).includes(id)}
                onChange={(e) => { const cur = new Set<string>(f.scan_methods ?? []); if (e.target.checked) cur.add(id); else cur.delete(id); set('scan_methods', cur.size ? [...cur] : null) }} />{l}</label>
            ))}
          </div>
        </div>
      </div>
      <ErrorBox error={err} />
    </Modal>
  )
}

// ------------------------------------------------------------------ addresses
function Addresses() {
  const { user } = useAuth()
  const toast = useToast()
  const [sp, setSp] = useSearchParams()
  const [page, setPage] = useState(1)
  const [sort, setSort] = useState<{ key: string; order: 'asc' | 'desc' }>({ key: 'ip', order: 'asc' })
  const [q, setQ] = useState(sp.get('q') ?? '')
  const subnets = useApi<R[]>('/api/ipam/subnets')
  const filters = {
    subnet_id: sp.get('subnet_id') ?? '', status: sp.get('status') ?? '', device_type: sp.get('device_type') ?? '', vendor: sp.get('vendor') ?? '',
    assignment: sp.get('assignment') ?? '', q: sp.get('q') ?? '', include_free: sp.get('include_free') === '1' ? 'true' : '',
  }
  const params = { ...filters, sort: sort.key, order: sort.order, page, page_size: 50 }
  const data = useApi<R>('/api/ipam/addresses', params, { interval: 30000 })
  const [edit, setEdit] = useState<R | null>(null)
  const [hist, setHist] = useState<string | null>(null)
  const setFilter = (k: string, v: string) => { const n = new URLSearchParams(sp); if (v) n.set(k, v); else n.delete(k); setSp(n); setPage(1) }
  useEffect(() => { const t = setTimeout(() => { if (q !== (sp.get('q') ?? '')) setFilter('q', q) }, 350); return () => clearTimeout(t) }) // debounce
  const op = can(user, 'operator')
  const cols: Column<R>[] = [
    { key: 'ip', label: 'IP address', sortable: true, render: (r) => <button className="mono hover:text-accent" onClick={() => r.id && setHist(r.ip)}>{r.ip}</button> },
    { key: 'status', label: 'Status', sortable: true, render: (r) => <Badge status={r.status} /> },
    { key: 'hostname', label: 'Hostname', sortable: true, render: (r) => r.hostname ?? <span className="text-faint">—</span> },
    { key: 'mac', label: 'MAC', sortable: true, render: (r) => <Mono>{r.mac}</Mono> },
    { key: 'vendor', label: 'Vendor', sortable: true, render: (r) => <span className="truncate block max-w-[180px]" title={r.vendor}>{r.vendor ?? '—'}</span> },
    { key: 'device_type', label: 'Type', sortable: true, render: (r) => typeLabel(r.device_type) },
    { key: 'assignment', label: 'Assignment', render: (r) => r.assignment ? <span className={r.assignment === 'unknown' ? 'text-faint' : ''} title={r.assignment_source ?? ''}>{r.assignment}</span> : '—' },
    { key: 'reserved', label: 'Reserved', render: (r) => r.reserved ? <span title={r.reservation_note ?? ''}><Badge status="reserved" label="Reserved" /></span> : '' },
    { key: 'last_seen', label: 'Last seen', sortable: true, render: (r) => <span title={fmtTime(r.last_seen)}>{r.id ? fmtAgo(r.last_seen) : ''}</span> },
    { key: 'response_ms', label: 'RTT', render: (r) => fmtMs(r.response_ms) },
    { key: 'tags', label: 'Tags', render: (r) => (r.tags ?? []).map((t: string) => <Tag key={t}>{t}</Tag>) },
    { key: 'actions', label: '', render: (r) => op && <button className="btn btn-sm" onClick={() => setEdit(r)}>{r.id ? <Pencil size={12} /> : <><Plus size={12} />Record</>}</button> },
  ]
  return (
    <Panel bodyClass="" title="IP address inventory" subtitle="Status is derived from discovery evidence; a missed ping alone never marks an address available"
      actions={<>
        <button className="btn btn-sm" onClick={() => download('/api/ipam/addresses/export.csv', filters)}><Download size={13} />CSV</button>
        {op && <button className="btn btn-sm btn-primary" onClick={() => setEdit({ id: null })}><Plus size={13} />Add record</button>}
      </>}>
      <div className="flex flex-wrap gap-2 p-3 border-b border-line">
        <div className="relative"><Search size={13} className="absolute left-2 top-2 text-faint" /><input className="inp pl-7 w-56" placeholder="Search IP, hostname, MAC, notes…" value={q} onChange={(e) => setQ(e.target.value)} /></div>
        <select className="inp" value={filters.subnet_id} onChange={(e) => setFilter('subnet_id', e.target.value)}>
          <option value="">All subnets</option>{(subnets.data ?? []).map((s: R) => <option key={s.id} value={s.id}>{s.cidr} {s.name !== s.cidr ? `· ${s.name}` : ''}</option>)}
        </select>
        <select className="inp" value={filters.status} onChange={(e) => setFilter('status', e.target.value)}>
          <option value="">Any status</option>{['online', 'offline', 'reserved', 'available', 'unknown'].map((s) => <option key={s}>{s}</option>)}
        </select>
        <select className="inp" value={filters.device_type} onChange={(e) => setFilter('device_type', e.target.value)}>
          <option value="">Any type</option>{DEVICE_TYPES.map((t) => <option key={t} value={t}>{typeLabel(t)}</option>)}
        </select>
        <select className="inp" value={filters.assignment} onChange={(e) => setFilter('assignment', e.target.value)}>
          <option value="">DHCP/static</option><option value="dhcp">DHCP</option><option value="static">Static</option><option value="unknown">Unknown</option>
        </select>
        <input className="inp w-36" placeholder="Vendor" defaultValue={filters.vendor} onKeyDown={(e) => e.key === 'Enter' && setFilter('vendor', (e.target as HTMLInputElement).value)} />
        <label className="flex items-center gap-1.5 text-muted" title="Show every address of the selected subnet, including unused ones">
          <input type="checkbox" disabled={!filters.subnet_id} checked={!!filters.include_free} onChange={(e) => setFilter('include_free', e.target.checked ? '1' : '')} />Full address plan
        </label>
        {(Object.values(filters).some(Boolean)) && <button className="btn btn-sm" onClick={() => { setSp(new URLSearchParams()); setQ('') }}><X size={12} />Clear</button>}
      </div>
      <ErrorBox error={data.error} onRetry={data.reload} />
      {data.data?.available_reliable === false && filters.include_free && <div className="px-3"><Note tone="warn">This subnet has no ARP-verified scan yet, so unused addresses are shown as <b>unknown</b> rather than available.</Note></div>}
      {data.loading && !data.data ? <Loading /> : (
        <DataTable columns={cols} rows={data.data?.items ?? []} rowKey={(r, i) => r.id ?? `free-${i}-${r.ip}`} sort={sort} onSort={(s) => { setSort(s); setPage(1) }}
          empty={<Empty title="No addresses match">Run a discovery scan or add records manually.</Empty>} />
      )}
      <Pagination page={page} pageSize={50} total={data.data?.total ?? 0} onPage={setPage} />
      {edit && <AddressForm rec={edit} onClose={() => setEdit(null)} onSaved={() => { setEdit(null); data.reload(); toast('Saved') }} />}
      {hist && <AddressHistory ip={hist} onClose={() => setHist(null)} />}
    </Panel>
  )
}

function AddressForm({ rec, onClose, onSaved }: { rec: R; onClose: () => void; onSaved: () => void }) {
  const isNew = !rec.id
  const [f, setF] = useState<R>({
    ip: rec.ip ?? '', hostname: rec.hostname ?? '', mac: rec.mac ?? '', device_type: rec.device_type ?? 'unknown', vlan: rec.vlan ?? '',
    assignment: rec.assignment ?? 'unknown', reserved: rec.reserved ?? false, reservation_note: rec.reservation_note ?? '', notes: rec.notes ?? '',
    tags: (rec.tags ?? []).join(', '), approved: rec.approved ?? false, excluded: rec.excluded ?? false,
  })
  const [err, setErr] = useState<string | null>(null)
  const set = (k: string, v: unknown) => setF({ ...f, [k]: v })
  const save = async () => {
    const body: R = {
      hostname: f.hostname || null, mac: f.mac || null, device_type: f.device_type, vlan: f.vlan === '' ? null : Number(f.vlan), assignment: f.assignment,
      reserved: f.reserved, reservation_note: f.reservation_note || null, notes: f.notes || null,
      tags: f.tags ? f.tags.split(',').map((t: string) => t.trim()).filter(Boolean) : null,
      ...(isNew ? {} : { approved: f.approved, excluded: f.excluded }),
    }
    try {
      if (isNew) await post('/api/ipam/addresses', { ...body, ip: f.ip })
      else await patch(`/api/ipam/addresses/${rec.ip}`, body)
      onSaved()
    } catch (e) { setErr((e as Error).message) }
  }
  return (
    <Modal title={isNew ? 'Add IP record / reservation' : `Edit ${rec.ip}`} onClose={onClose} footer={<>
      {!isNew && <button className="btn btn-danger mr-auto" onClick={async () => { if (window.confirm(`Remove ${rec.ip} from the inventory?`)) { await del(`/api/ipam/addresses/${rec.ip}`); onSaved() } }}><Trash2 size={13} />Delete</button>}
      <button className="btn" onClick={onClose}>Cancel</button><button className="btn btn-primary" onClick={save}>Save</button></>}>
      <div className="grid grid-cols-2 gap-3">
        <Field label="IP address"><input className="inp w-full mono" value={f.ip} disabled={!isNew} onChange={(e) => set('ip', e.target.value)} /></Field>
        <Field label="Hostname"><input className="inp w-full" value={f.hostname} onChange={(e) => set('hostname', e.target.value)} /></Field>
        <Field label="MAC address"><input className="inp w-full mono" value={f.mac} onChange={(e) => set('mac', e.target.value)} /></Field>
        <Field label="Device type"><select className="inp w-full" value={f.device_type} onChange={(e) => set('device_type', e.target.value)}>{DEVICE_TYPES.map((t) => <option key={t} value={t}>{typeLabel(t)}</option>)}</select></Field>
        <Field label="Assignment"><select className="inp w-full" value={f.assignment} onChange={(e) => set('assignment', e.target.value)}><option value="unknown">Unknown</option><option value="static">Static</option><option value="dhcp">DHCP</option></select></Field>
        <Field label="VLAN"><input className="inp w-full" type="number" value={f.vlan} onChange={(e) => set('vlan', e.target.value)} /></Field>
        <Field label="Reservation" className="col-span-2">
          <div className="flex items-center gap-2"><label className="flex items-center gap-1.5 shrink-0"><input type="checkbox" checked={f.reserved} onChange={(e) => set('reserved', e.target.checked)} />Reserved</label>
            <input className="inp flex-1" placeholder="Reservation note (purpose, owner)" value={f.reservation_note} onChange={(e) => set('reservation_note', e.target.value)} /></div>
        </Field>
        {!isNew && <Field label="Inventory" className="col-span-2">
          <div className="flex flex-wrap gap-4"><label className="flex items-center gap-1.5"><input type="checkbox" checked={f.approved} onChange={(e) => set('approved', e.target.checked)} />Approved (known device)</label>
            <label className="flex items-center gap-1.5" title="No new-device, MAC-change or disappearance alerts"><input type="checkbox" checked={f.excluded} onChange={(e) => set('excluded', e.target.checked)} />Excluded from inventory alerts</label></div>
        </Field>}
        <Field label="Tags" className="col-span-2" hint="Comma separated"><input className="inp w-full" value={f.tags} onChange={(e) => set('tags', e.target.value)} /></Field>
        <Field label="Notes" className="col-span-2"><textarea className="inp w-full" rows={3} value={f.notes} onChange={(e) => set('notes', e.target.value)} /></Field>
      </div>
      <ErrorBox error={err} />
    </Modal>
  )
}

function AddressHistory({ ip, onClose }: { ip: string; onClose: () => void }) {
  const d = useApi<R>(`/api/ipam/addresses/${ip}`)
  return (
    <Modal title={`History · ${ip}`} onClose={onClose} width={720}>
      {d.loading ? <Loading /> : d.data ? (
        <>
          <KV cols={2} items={[['MAC', <Mono>{d.data.mac}</Mono>], ['Hostname', d.data.hostname], ['Vendor', d.data.vendor], ['Status', <Badge status={d.data.status} />],
            ['First seen', fmtTime(d.data.first_seen)], ['Last seen', fmtTime(d.data.last_seen)], ['Last response', fmtTime(d.data.last_response)], ['Sources', (d.data.discovery_sources ?? []).join(', ')]]} />
          <h4 className="font-semibold mt-4 mb-1">Changes</h4>
          <DataTable maxHeight={300} rows={d.data.history} rowKey={(h) => h.id} columns={[
            { key: 'ts', label: 'Time', render: (h) => fmtTime(h.ts) }, { key: 'change', label: 'Change' },
            { key: 'old_value', label: 'Old', render: (h) => <Mono>{h.old_value}</Mono> }, { key: 'new_value', label: 'New', render: (h) => <Mono>{h.new_value}</Mono> },
            { key: 'source', label: 'Source' },
          ]} empty={<Empty title="No changes recorded" />} />
          {d.data.conflicts.length > 0 && <Note tone="warn">{d.data.conflicts.length} conflict record(s) for this address — see IP Conflicts.</Note>}
        </>
      ) : <ErrorBox error={d.error} />}
    </Modal>
  )
}

// ------------------------------------------------------------------ discovery
function Discovery() {
  const { user } = useAuth()
  const toast = useToast()
  const [sp, setSp] = useSearchParams()
  const scans = useApi<R[]>('/api/discovery/scans', undefined, { interval: 4000 })
  const caps = useApi<R>('/api/discovery/capabilities')
  const subnets = useApi<R[]>('/api/ipam/subnets')
  const selected = sp.get('scan') ?? (scans.data?.[0]?.id ? String(scans.data[0].id) : null)
  const scan = useApi<R>(selected ? `/api/discovery/scans/${selected}` : null, undefined, { interval: 3000 })
  const [target, setTarget] = useState('')
  const [methods, setMethods] = useState<string[] | null>(null)
  const [pick, setPick] = useState<Set<number>>(new Set())
  const [importType, setImportType] = useState('')
  const op = can(user, 'operator')
  const defaults: string[] = caps.data?.settings?.default_methods ?? []
  const m = methods ?? defaults

  const start = async () => {
    try {
      const sub = (subnets.data ?? []).find((s: R) => String(s.id) === target)
      const r = await post<R>('/api/discovery/scans', sub ? { subnet_id: sub.id, methods: m } : { cidr: target, methods: m })
      setSp({ scan: String(r.id) })
      scans.reload()
      toast(`Scan #${r.id} queued`)
    } catch (e) { toast((e as Error).message, 'error') }
  }
  const s = scan.data
  const hosts: R[] = s?.hosts ?? []
  const running = s && ['queued', 'running'].includes(s.status)
  const capsNote = useMemo(() => {
    if (!caps.data) return null
    const miss = []
    if (!caps.data.arp_raw_socket) miss.push('raw-socket ARP (needs CAP_NET_RAW)')
    if (!caps.data.nmap) miss.push('nmap')
    if (!caps.data.snmp_credentials_selected) miss.push('SNMP credentials for discovery (Settings > Discovery)')
    if (!caps.data.dhcp_lease_files.length) miss.push('DHCP lease files (NEXTRACE_DHCP_LEASE_FILES)')
    return miss
  }, [caps.data])
  const scanNow = async (mode: string) => {
    try { const r: R = await post('/api/discovery/scan-now', { mode }); toast(r.message ?? 'Scan queued', r.duplicate ? 'error' : 'ok'); setSp({ scan: String(r.id) }); scans.reload() } catch (e) { toast((e as Error).message, 'error') }
  }
  return (
    <div className="space-y-3">
    <DiscoveryHealth onScan={op ? scanNow : undefined} />
    <div className="grid grid-cols-1 xl:grid-cols-[340px_1fr] gap-3">
      <div className="space-y-3">
        {op && (
          <Panel title="New scan">
            <Field label="Target"><select className="inp w-full" value={target} onChange={(e) => setTarget(e.target.value)}>
              <option value="">Select a subnet…</option>{(subnets.data ?? []).map((x: R) => <option key={x.id} value={x.id}>{x.cidr} · {x.name}</option>)}
            </select></Field>
            <Field label="…or CIDR" className="mt-2" hint={`Private ranges only unless allowed in Settings; max ${caps.data?.settings?.max_hosts ?? '…'} addresses`}>
              <input className="inp w-full mono" placeholder="192.168.1.0/24" value={(subnets.data ?? []).some((x: R) => String(x.id) === target) ? '' : target} onChange={(e) => setTarget(e.target.value)} />
            </Field>
            <span className="lbl mt-2">Methods</span>
            <div className="grid grid-cols-2 gap-1">
              {METHODS.map(([id, l]) => <label key={id} className="flex items-center gap-1.5"><input type="checkbox" checked={m.includes(id)} onChange={(e) => setMethods(e.target.checked ? [...m, id] : m.filter((x) => x !== id))} />{l}</label>)}
            </div>
            <div className="text-[11px] text-faint mt-2">Rate limit {caps.data?.settings?.rate_per_s}/s, concurrency {caps.data?.settings?.concurrency}.</div>
            <button className="btn btn-primary w-full justify-center mt-3" disabled={!target || !m.length} onClick={start}><Play size={13} />Start scan</button>
            {capsNote && capsNote.length > 0 && <Note>Unavailable here: {capsNote.join('; ')}.</Note>}
          </Panel>
        )}
        <Panel title="Scan history" bodyClass="" actions={<button className="btn btn-sm" onClick={() => scans.reload()}><RefreshCw size={12} /></button>}>
          <ul className="divide-y divide-line max-h-[460px] overflow-y-auto">
            {(scans.data ?? []).map((x: R) => (
              <li key={x.id} className={`px-3 py-2 cursor-pointer hover:bg-hover ${String(x.id) === selected ? 'bg-accentsoft' : ''}`} onClick={() => setSp({ scan: String(x.id) })}>
                <div className="flex justify-between items-center"><span className="mono">{x.targets}</span><Badge status={x.status} /></div>
                <div className="text-[11.5px] text-muted">#{x.id} · {x.mode ?? 'full'} · {fmtAgo(x.created_at)} · {x.found_hosts} hosts · {x.triggered_by}{x.attempt > 1 ? ` · attempt ${x.attempt}` : ''}</div>
              </li>
            ))}
            {!scans.data?.length && <Empty title="No scans yet" />}
          </ul>
        </Panel>
      </div>
      <Panel bodyClass="" title={s ? `Scan #${s.id} · ${s.targets}` : 'Scan results'} subtitle={s && `${s.methods.join(', ')} · started ${fmtTime(s.started_at)}${s.finished_at ? ` · finished ${fmtTime(s.finished_at)}` : ''}`}
        actions={s && <>
          {running && op && <button className="btn btn-sm btn-danger" onClick={async () => { await post(`/api/discovery/scans/${s.id}/cancel`); scan.reload() }}><X size={12} />Cancel</button>}
          <Badge status={s.status} />
        </>}>
        {!s ? <Empty title="Select or start a scan" /> : (
          <>
            {running && (
              <div className="p-3 border-b border-line">
                <div className="flex justify-between text-[12px] mb-1"><span>{s.phase ?? 'queued'}</span><span className="tabular">{s.progress.toFixed(0)}% · {s.found_hosts} found</span></div>
                <Meter value={s.progress} warn={101} crit={101} />
              </div>
            )}
            {s.summary && (
              <div className="flex flex-wrap gap-4 px-3 py-2 border-b border-line text-[12px]">
                <span><b className="tabular">{s.summary.responding}</b> responding</span><span><b className="tabular">{s.summary.new}</b> new</span>
                <span><b className="tabular">{s.summary.ip_changes ?? 0}</b> IP changes</span><span><b className="tabular">{s.summary.conflicts}</b> conflicts</span>
                <span><b className="tabular">{s.summary.marked_offline ?? 0}</b> marked offline</span>{s.interface && <span className="text-muted">via {s.interface}</span>}
              </div>
            )}
            {s.error && <div className="px-3"><ErrorBox error={s.error} /></div>}
            {(s.warnings ?? []).map((w: string) => <div key={w} className="px-3"><Note tone="warn">{w}</Note></div>)}
            {op && hosts.length > 0 && (
              <div className="flex flex-wrap items-center gap-2 p-3 border-b border-line">
                <span className="text-muted">{pick.size} selected</span>
                <button className="btn btn-sm" onClick={() => setPick(new Set(hosts.filter((h) => !h.imported && !h.device_id).map((h) => h.id)))}>Select new</button>
                <select className="inp" value={importType} onChange={(e) => setImportType(e.target.value)}><option value="">Keep detected type</option>{DEVICE_TYPES.map((t) => <option key={t} value={t}>Import as {typeLabel(t)}</option>)}</select>
                <button className="btn btn-sm btn-primary" disabled={!pick.size} onClick={async () => {
                  try { const r = await post<R>(`/api/discovery/scans/${s.id}/import`, { host_ids: [...pick], device_type: importType || null }); toast(`Imported ${r.created.length}, skipped ${r.skipped.length} existing`); setPick(new Set()); scan.reload() } catch (e) { toast((e as Error).message, 'error') }
                }}>Import into inventory</button>
              </div>
            )}
            <DataTable rows={hosts} rowKey={(h) => h.id} clientSort columns={[
              { key: 'sel', label: '', render: (h) => op && <input type="checkbox" checked={pick.has(h.id)} disabled={h.imported || !!h.device_id} onChange={(e) => { const n = new Set(pick); if (e.target.checked) n.add(h.id); else n.delete(h.id); setPick(n) }} /> },
              { key: 'ip', label: 'IP', sortable: true, render: (h) => <Mono>{h.ip}</Mono> },
              { key: 'mac', label: 'MAC', render: (h) => <div><Mono>{h.mac}</Mono>{(h.extra_macs ?? []).length > 0 && <div className="text-crit text-[11px]">+{h.extra_macs.join(', ')} (conflict)</div>}</div> },
              { key: 'hostname', label: 'Hostname', sortable: true, render: (h) => h.hostname ? <span>{h.hostname} <span className="text-faint text-[11px]">({h.hostname_source})</span></span> : '—' },
              { key: 'vendor', label: 'Vendor', sortable: true, render: (h) => <span className="truncate block max-w-[170px]" title={h.vendor}>{h.vendor ?? '—'}</span> },
              { key: 'device_type', label: 'Type', sortable: true, render: (h) => <span title={h.type_reason ?? 'Not enough evidence to identify the device type'}>{typeLabel(h.device_type)}</span> },
              { key: 'response_ms', label: 'Response', sortable: true, render: (h) => fmtMs(h.response_ms) },
              { key: 'open_ports', label: 'Open ports', render: (h) => <Mono>{(h.open_ports ?? []).join(', ') || '—'}</Mono> },
              { key: 'sources', label: 'Sources', render: (h) => (h.sources ?? []).map((x: string) => <Tag key={x}>{x}</Tag>) },
              { key: 'imported', label: 'Inventory', render: (h) => h.device_id ? <a className="text-accent" href={`/devices/${h.device_id}`}>In inventory</a> : <span className="text-faint">new</span> },
            ]} empty={<Empty title={running ? 'Scanning…' : 'No responding hosts'} />} />
            {(s.log ?? []).length > 0 && (
              <details className="border-t border-line" open={running || s.status === 'failed'}>
                <summary className="px-3 py-2 cursor-pointer text-[12.5px] font-medium">Scan log ({s.log.length})</summary>
                <pre className="mono text-[11px] px-3 pb-3 max-h-64 overflow-auto whitespace-pre-wrap">{s.log.map((l: R) => `${l.ts.slice(11, 19)} ${l.level === 'info' ? '' : l.level.toUpperCase() + ' '}${l.msg}`).join('\n')}</pre>
              </details>
            )}
          </>
        )}
      </Panel>
    </div>
    </div>
  )
}

/** Discovery health: can the scanner see the LAN? Separate from device health. */
function DiscoveryHealth({ onScan }: { onScan?: (mode: string) => void }) {
  const sum = useApi<R>('/api/discovery/summary', undefined, { interval: 10000 })
  const [diag, setDiag] = useState(false)
  const s = sum.data
  if (!s) return null
  const h = s.health
  return (
    <Panel title={<span className="flex items-center gap-2">Discovery health <Badge status={h.level === 'ok' ? 'ok' : h.level === 'fail' ? 'failed' : h.level === 'unknown' ? 'unknown' : 'warning'} label={h.level === 'ok' ? 'Healthy' : h.level === 'fail' ? 'Cannot see LAN' : h.level === 'unknown' ? 'Not checked yet' : 'Degraded'} /></span>}
      subtitle={h.lan?.interface ? `LAN ${h.lan.cidr} on ${h.lan.interface} (${h.lan.ip}) · network mode ${h.lan.network_mode} · last scan ${fmtAgo(s.last_discovery)}` : `Last scan ${fmtAgo(s.last_discovery)}`}
      actions={<div className="flex gap-2">
        <button className="btn btn-sm" onClick={() => setDiag(true)}>Diagnostics</button>
        {onScan && <button className="btn btn-sm" onClick={() => onScan('incremental')}>Quick scan</button>}
        {onScan && <button className="btn btn-sm btn-primary" onClick={() => onScan('full')}><Play size={12} />Scan now</button>}
      </div>}>
      {h.reasons.length > 0 && <ul className="text-[12.5px] list-disc pl-5 space-y-0.5">{h.reasons.map((r: string) => <li key={r}>{r}</li>)}</ul>}
      {s.running.length > 0 && <div className="text-[12.5px] mt-1">{s.running.map((r: R) => <div key={r.id}>Scan #{r.id} ({r.mode}) of <Mono>{r.targets}</Mono>: {r.status} {r.phase ? `· ${r.phase}` : ''} {Math.round(r.progress)}%</div>)}</div>}
      <div className="text-[12px] text-muted mt-1">Automatic discovery {s.auto.enabled ? `every ${s.auto.interval_minutes} min (full rediscovery every ${s.auto.full_interval_hours} h)` : 'is off (Settings › Discovery)'}{h.passive ? ` · passive DHCP/LLDP listener ${h.passive.running ? `on ${h.passive.interface}` : h.passive.enabled ? `not running${h.passive.error ? `: ${h.passive.error}` : ''}` : 'off'}` : ''}</div>
      {diag && <DiagnosticsModal onClose={() => setDiag(false)} />}
    </Panel>
  )
}

export function DiagnosticsModal({ onClose }: { onClose: () => void }) {
  const d = useApi<R>('/api/discovery/diagnostics', { active: true })
  const [which, setWhich] = useState<'worker' | 'api'>('worker')
  const rep = d.data ? (which === 'worker' && d.data.worker ? d.data.worker : d.data.api) : null
  return (
    <Modal title="Discovery diagnostics" width={820} onClose={onClose} footer={<button className="btn" onClick={() => d.reload()}><RefreshCw size={12} />Re-run</button>}>
      {d.loading && !d.data ? <Loading /> : <ErrorBox error={d.error} />}
      {d.data && (
        <>
          <div className="flex items-center gap-2 mb-2">
            <select className="inp" value={which} onChange={(e) => setWhich(e.target.value as 'api')}>
              <option value="worker">Worker (runs the scans){d.data.worker ? ` · checked ${fmtAgo(d.data.worker.checked_at)}` : ' · not reported yet'}</option>
              <option value="api">API process (live)</option>
            </select>
            {rep && <Badge status={rep.status === 'ok' ? 'ok' : rep.status === 'fail' ? 'failed' : 'warning'} label={rep.headline} />}
          </div>
          {d.data.note && which === 'worker' && <Note>{d.data.note}</Note>}
          {d.data.worker_stale && which === 'worker' && <Note tone="warn">The worker's last report is older than 15 minutes: the worker may not be running.</Note>}
          {rep && (
            <ul className="divide-y divide-line border border-line rounded">
              {rep.checks.map((c: R) => (
                <li key={c.id} className="p-2.5">
                  <div className="flex items-center gap-2"><Badge status={c.status === 'ok' ? 'ok' : c.status === 'fail' ? 'failed' : c.status === 'warn' ? 'warning' : 'info'} label={c.status.toUpperCase()} /><span className="font-medium">{c.title}</span></div>
                  <div className="text-[12.5px] mt-1">{c.message}</div>
                  {c.remedy && <pre className="mono text-[11.5px] mt-1 p-2 bg-panel2 border border-line rounded whitespace-pre-wrap">{c.remedy}</pre>}
                </li>
              ))}
            </ul>
          )}
        </>
      )}
    </Modal>
  )
}

// ------------------------------------------------------------------ reservations / conflicts / history
function Reservations() {
  const d = useApi<R[]>('/api/ipam/reservations')
  return (
    <Panel title="IP reservations" bodyClass="" subtitle="Reserve an address from the IP Addresses tab (edit a record, or Add record for an unused IP)">
      <ErrorBox error={d.error} />
      {d.loading ? <Loading /> : <DataTable rows={d.data ?? []} rowKey={(r) => r.id} clientSort columns={[
        { key: 'ip', label: 'IP', sortable: true, render: (r) => <Mono>{r.ip}</Mono> }, { key: 'reservation_note', label: 'Purpose' },
        { key: 'hostname', label: 'Hostname', render: (r) => r.hostname ?? '—' }, { key: 'mac', label: 'MAC', render: (r) => <Mono>{r.mac}</Mono> },
        { key: 'status', label: 'Current status', render: (r) => <Badge status={r.status} /> }, { key: 'reserved_by', label: 'Reserved by', render: (r) => r.reserved_by ?? '—' },
        { key: 'reserved_at', label: 'Reserved at', render: (r) => fmtTime(r.reserved_at) },
      ]} empty={<Empty title="No reservations" />} />}
    </Panel>
  )
}

function Conflicts() {
  const { user } = useAuth()
  const [status, setStatus] = useState('active')
  const d = useApi<R[]>('/api/ipam/conflicts', { status }, { interval: 30000 })
  return (
    <Panel title="IP conflicts" bodyClass="" subtitle="Confirmed = several MACs answered one ARP probe. Suspected = MAC flapping between scans."
      actions={<select className="inp" value={status} onChange={(e) => setStatus(e.target.value)}><option value="active">Active</option><option value="resolved">Resolved</option><option value="">All (history)</option></select>}>
      <ErrorBox error={d.error} />
      {d.loading ? <Loading /> : <DataTable rows={d.data ?? []} rowKey={(r) => r.id} columns={[
        { key: 'ip', label: 'Conflicting IP', render: (r) => <Mono>{r.ip}</Mono> },
        { key: 'macs', label: 'MAC addresses', render: (r) => <div>{r.macs.map((m: string) => <div key={m}><Mono>{m}</Mono> <span className="text-faint text-[11px]">{r.vendors?.[m] ?? ''}</span></div>)}</div> },
        { key: 'confidence', label: 'Evidence', render: (r) => <span title={JSON.stringify(r.evidence)}><Badge status={r.confidence} /> <span className="text-muted text-[11.5px]">{r.evidence?.last?.method ?? r.evidence?.first?.method}</span></span> },
        { key: 'detected_at', label: 'Detected', render: (r) => fmtTime(r.detected_at) },
        { key: 'last_observed', label: 'Last observed', render: (r) => fmtTime(r.last_observed) },
        { key: 'status', label: 'Status', render: (r) => <Badge status={r.status} /> },
        { key: 'a', label: '', render: (r) => r.status === 'active' && can(user, 'operator') && <button className="btn btn-sm" onClick={async () => { await post(`/api/ipam/conflicts/${r.id}/resolve`); d.reload() }}>Mark resolved</button> },
      ]} empty={<Empty title="No conflicts">Conflicts are detected by ARP sweeps during discovery and by the IP Conflict diagnostic.</Empty>} />}
    </Panel>
  )
}

const CHANGE_LABELS: Record<string, string> = {
  ip_changed: 'IP changed', ip_released: 'IP released', mac_change: 'MAC changed', mac_detected: 'MAC detected', hostname_change: 'Hostname changed',
  status: 'Online/offline', first_seen: 'First seen', reassigned: 'Reassigned', conflict: 'Conflict', assigned: 'Assigned', reserved: 'Reserved',
}

function History() {
  const [sp, setSp] = useSearchParams()
  const ip = sp.get('ip') ?? ''
  const mac = sp.get('mac') ?? ''
  const change = sp.get('change') ?? ''
  const d = useApi<R[]>('/api/ipam/history', { ip: ip || undefined, mac: mac || undefined, change: change || undefined, limit: 1000 })
  const tl = useApi<R>(mac ? '/api/ipam/mac-timeline' : null, { mac })
  const setF = (k: string, v: string) => { const n = new URLSearchParams(sp); if (v) n.set(k, v); else n.delete(k); setSp(n) }
  return (
    <div className="space-y-3">
      {mac && tl.data && (
        <Panel title={`Addresses held by ${tl.data.mac}`} bodyClass="">
          <DataTable rows={tl.data.addresses} rowKey={(r) => r.ip} columns={[
            { key: 'ip', label: 'IP', render: (r) => <span><Mono>{r.ip}</Mono>{r.current && <Tag>current</Tag>}</span> },
            { key: 'first_seen', label: 'First seen', render: (r) => fmtTime(r.first_seen) }, { key: 'last_seen', label: 'Last seen', render: (r) => fmtTime(r.last_seen) },
            { key: 'sources', label: 'Evidence', render: (r) => r.sources.map((x: string) => <Tag key={x}>{x}</Tag>) },
          ]} />
        </Panel>
      )}
      <Panel title="IP history" subtitle="Every change is appended; nothing is overwritten. Filter by MAC to follow one device across addresses." bodyClass="" actions={<div className="flex flex-wrap gap-2">
        <input className="inp mono w-40" placeholder="IP (Enter)" defaultValue={ip} onKeyDown={(e) => e.key === 'Enter' && setF('ip', (e.target as HTMLInputElement).value.trim())} />
        <input className="inp mono w-44" placeholder="MAC (Enter)" defaultValue={mac} onKeyDown={(e) => e.key === 'Enter' && setF('mac', (e.target as HTMLInputElement).value.trim())} />
        <select className="inp" value={change} onChange={(e) => setF('change', e.target.value)} aria-label="Change type"><option value="">All changes</option>
          <option value="ip_changed,ip_released,reassigned">IP moves &amp; reassignments</option><option value="mac_change,mac_detected">MAC changes</option>
          <option value="hostname_change">Hostname changes</option><option value="status">Online/offline transitions</option><option value="first_seen">New addresses</option>
          <option value="conflict">Conflicts</option></select>
        {(ip || mac || change) && <button className="btn btn-sm" onClick={() => setSp(new URLSearchParams())}><X size={12} />Clear</button>}
      </div>}>
        <ErrorBox error={d.error} />
        {d.loading ? <Loading /> : <DataTable rows={d.data ?? []} rowKey={(r) => r.id} columns={[
          { key: 'ts', label: 'Time', render: (h) => fmtTime(h.ts) },
          { key: 'ip', label: 'IP', render: (h) => <button className="mono hover:text-accent" onClick={() => setF('ip', h.ip)}>{h.ip}</button> },
          { key: 'change', label: 'Change', render: (h) => <Badge status={['conflict', 'mac_change'].includes(h.change) ? 'warning' : h.change === 'ip_changed' ? 'info' : 'unknown'} label={CHANGE_LABELS[h.change] ?? h.change} /> },
          { key: 'old_value', label: 'Old', render: (h) => <Mono>{h.old_value}</Mono> }, { key: 'new_value', label: 'New', render: (h) => <Mono>{h.new_value}</Mono> },
          { key: 'mac', label: 'MAC', render: (h) => h.mac ? <button className="mono hover:text-accent" onClick={() => setF('mac', h.mac)}>{h.mac}</button> : '—' },
          { key: 'device_name', label: 'Device', render: (h) => h.device_id ? <a className="text-accent" href={`/devices/${h.device_id}`}>{h.device_name ?? `#${h.device_id}`}</a> : '—' },
          { key: 'source', label: 'Source' },
        ]} empty={<Empty title="No history" />} />}
      </Panel>
    </div>
  )
}

void get

// ------------------------------------------------------------------ imported DHCP leases
function DhcpLeases() {
  const { user } = useAuth()
  const toast = useToast()
  const op = can(user, 'operator')
  const d = useApi<R>('/api/discovery/dhcp-leases')
  const [open, setOpen] = useState(false)
  const [text, setText] = useState('')
  const [source, setSource] = useState('router')
  const [busy, setBusy] = useState(false)
  const submit = async () => {
    setBusy(true)
    try {
      const r: R = await post('/api/discovery/dhcp-leases/import', { text, source, replace: true })
      toast(`${r.imported} leases imported, ${r.enriched} devices enriched${r.warnings.length ? `, ${r.warnings.length} rows skipped` : ''}`)
      setOpen(false); setText(''); d.reload()
    } catch (e) { toast((e as Error).message, 'error') } finally { setBusy(false) }
  }
  const clear = async () => { try { await del('/api/discovery/dhcp-leases'); d.reload() } catch (e) { toast((e as Error).message, 'error') } }
  const cols: Column<R>[] = [
    { key: 'ip', label: 'IP', sortable: true, render: (r) => <Mono>{r.ip}</Mono> },
    { key: 'mac', label: 'MAC', render: (r) => <Mono>{r.mac ?? '—'}</Mono> },
    { key: 'hostname', label: 'Hostname', sortable: true, render: (r) => r.hostname ?? '—' },
    { key: 'router_interface', label: 'Router interface', render: (r) => r.router_interface ? <span title="The router's own port or Wi-Fi label. It is not a port on any switch behind the router.">{r.router_interface}</span> : '—' },
    { key: 'connection_type', label: 'Wired / Wi-Fi', render: (r) => r.connection_type === 'wired' ? 'Wired' : r.connection_type === 'wireless' ? 'Wi-Fi' : '—' },
    { key: 'device', label: 'Known device (by MAC)', render: (r) => r.device_id ? <a className="link" href={`/devices/${r.device_id}`}>{r.device_name}</a> : <span className="text-muted">not discovered yet</span> },
    { key: 'ip_differs', label: 'Note', render: (r) => r.ip_differs ? <span className="text-warn">device last seen at {r.device_ip}</span> : '' },
    { key: 'valid', label: 'Lease', render: (r) => <Badge status={r.valid ? 'ok' : 'disabled'} label={r.valid ? 'Current' : 'Expired'} /> },
    { key: 'expires_at', label: 'Expires', render: (r) => r.expires_at ? fmtTime(r.expires_at) : `${d.data?.default_validity_h ?? 24}h after import` },
    { key: 'source', label: 'Source' },
    { key: 'imported_at', label: 'Imported', render: (r) => `${fmtAgo(r.imported_at)}${r.imported_by ? ` by ${r.imported_by}` : ''}` },
  ]
  return (
    <div className="space-y-3">
      <Note>Consumer routers such as the Airtel Xstream (ZTE) show their DHCP client list only in the web interface, with no documented read-only API. NexTrace does not log in to the router or scrape it. Copy the client list table from the router page (or export it, if your router can) and paste it here. Discovery then uses the leases to name hosts it actually finds and to pair IPs with MACs. A lease never marks a device online and never creates a device. NexTrace also listens for DHCP broadcasts on the LAN and reads lease files listed in NEXTRACE_DHCP_LEASE_FILES{d.data?.lease_files?.length ? ` (${d.data.lease_files.join(', ')})` : ' (none configured)'}. The router interface (for example LAN1) is the router's own port: a device behind an unmanaged switch shows the router port the switch is plugged into, not a switch port.</Note>
      <Panel title="Imported DHCP leases" bodyClass="" actions={op && <div className="flex gap-2">
        <button className="btn btn-sm btn-primary" onClick={() => setOpen(true)}><Plus size={13} /> Import leases</button>
        {d.data?.leases?.length > 0 && <button className="btn btn-sm" onClick={clear}><Trash2 size={13} /> Clear</button>}
      </div>}>
        {d.loading && !d.data ? <Loading /> : !d.data ? <ErrorBox error={d.error} onRetry={d.reload} /> :
          <DataTable columns={cols} rows={d.data.leases} rowKey={(r) => r.id} clientSort empty={<Empty title="No imported leases">Use Import leases to paste your router's DHCP client list.</Empty>} />}
      </Panel>
      {open && (
        <Modal title="Import DHCP leases" width={720} onClose={() => setOpen(false)}
          footer={<><button className="btn" onClick={() => setOpen(false)}>Cancel</button><button className="btn btn-primary" disabled={busy || !text.trim()} onClick={submit}>Import</button></>}>
          <div className="space-y-3">
            <Field label="Source name" hint="Importing again under the same name replaces that source's leases"><input className="inp w-56" value={source} onChange={(e) => setSource(e.target.value)} /></Field>
            <Field label="Lease table" hint="Paste the table copied from the router page, or CSV with ip, mac, hostname and optionally expires columns. Each row needs one IPv4 address and one MAC address.">
              <textarea className="inp w-full mono" rows={12} value={text} onChange={(e) => setText(e.target.value)} placeholder={'Host Name\tIP Address\tMAC Address\tRemaining Time\nDESKTOP-7Q2\t192.168.1.13\tF4-8C-50-2B-41-CA\t23:41:07'} />
            </Field>
          </div>
        </Modal>
      )}
    </div>
  )
}
