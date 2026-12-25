import { Pencil, Plus, Save, Trash2 } from 'lucide-react'
import { useEffect, useState, type ReactNode } from 'react'
import { useNavigate, useParams } from 'react-router-dom'
import { can, useAuth } from '../App'
import { Badge, Confirm, DataTable, Empty, ErrorBox, Field, KV, Loading, Modal, Mono, Note, PageHeader, Pagination, Panel, Tabs, useToast } from '../components/ui'
import { del, patch, post, put } from '../lib/api'
import { fmtAgo, fmtTime } from '../lib/format'
import { useApi } from '../lib/hooks'

/* eslint-disable @typescript-eslint/no-explicit-any */
type R = any

type Meta = { label: string; hint?: string; kind?: 'ports' | 'methods' | 'role' | 'list' | 'creds' | 'device' | 'text' | 'profile'; step?: number }
const META: Record<string, Record<string, Meta>> = {
  monitoring: {
    system_interval_s: { label: 'System metrics interval (s)' }, interface_interval_s: { label: 'Host interface sampling interval (s)' },
    default_heartbeat_interval_s: { label: 'Default heartbeat interval (s)', hint: 'Used for newly added devices' },
    min_heartbeat_interval_s: { label: 'Minimum heartbeat interval (s)', hint: 'Protects small devices from aggressive polling' },
    max_concurrent_checks: { label: 'Max concurrent checks' }, gap_factor: { label: 'Gap factor', hint: 'A pause longer than factor × interval between samples is drawn as a monitoring gap, not downtime', step: 0.1 },
    monitored_mounts: { label: 'Monitored mount points', hint: 'Comma separated; empty = all real filesystems', kind: 'list' },
    gateway_device_id: { label: 'Gateway device', hint: 'Device used for gateway health and analytics', kind: 'device' },
    neighbor_interval_s: { label: 'ARP / neighbor table polling (s)', hint: 'Records IP ↔ MAC pairs and raises MAC-change alerts' },
    topology_interval_s: { label: 'Topology rebuild interval (s)' },
  },
  retention: {
    raw_days: { label: 'Raw samples (days)', hint: 'Heartbeat, traffic and system samples at full resolution' }, hourly_days: { label: 'Hourly rollups (days)' },
    events_days: { label: 'Events (days)' }, alerts_days: { label: 'Resolved alerts (days)' }, diagnostics_days: { label: 'Diagnostic runs (days)' },
    discovery_days: { label: 'Discovery scans (days)' }, audit_days: { label: 'Audit log (days)' },
    flows_days: { label: 'Flow records (days)' }, port_scan_days: { label: 'Port scans & changes (days)' }, neighbor_days: { label: 'Neighbor history (days)' },
    endpoint_raw_days: { label: 'Endpoint agent raw samples (days)', hint: 'Per-interval interface, category and application samples' },
    endpoint_1m_days: { label: 'Endpoint 1-minute rollups (days)' }, endpoint_5m_days: { label: 'Endpoint 5-minute rollups (days)' },
    endpoint_1h_days: { label: 'Endpoint hourly rollups (days)' }, endpoint_1d_days: { label: 'Endpoint daily rollups (days)' },
    endpoint_events_days: { label: 'Endpoint agent events (days)' },
  },
  agents: {
    interface_interval_s: { label: 'Interface sampling interval (s)' }, app_interval_s: { label: 'Application sampling interval (s)' },
    heartbeat_interval_s: { label: 'Heartbeat interval (s)' }, inventory_interval_s: { label: 'Inventory interval (s)' },
    process_interval_s: { label: 'Process name refresh (s)' }, upload_interval_s: { label: 'Upload interval when active (s)' },
    idle_upload_interval_s: { label: 'Upload interval when idle (s)' }, idle_threshold_bps: { label: 'Idle threshold (bit/s)', hint: 'Below this the agent batches uploads less often' },
    buffer_max_mb: { label: 'Offline buffer per agent (MB)', hint: 'Oldest batches are dropped (and counted) when full' },
    offline_after_s: { label: 'Mark agent offline after (s)' }, credential_rotation_days: { label: 'Rotate agent credentials every (days)' },
    token_ttl_hours: { label: 'Default enrollment token lifetime (hours)' },
    require_https: { label: 'Require HTTPS for agent connections', hint: 'Keep on. Plain HTTP is accepted only from the local host, for testing.' },
    collect_apps: { label: 'Collect per-application traffic', hint: 'Process name/path and byte counts only. No URLs, content, keystrokes or screenshots.' },
    lan_subnets: { label: 'Extra LAN subnets', kind: 'list', hint: 'Comma-separated CIDRs classified as LAN in addition to each endpoint\'s directly connected networks (e.g. other on-site VLANs).' },
    report_timezone: { label: 'Report time zone', kind: 'text', hint: 'IANA name such as Asia/Kolkata. Defines where “today” and “this month” start.' },
    updates_enabled: { label: 'Offer signed agent updates', hint: 'Agents install only packages whose manifest is signed with a trusted Ed25519 key.' },
    target_version: { label: 'Target agent version', kind: 'text', hint: 'Empty = newest signed release in the releases directory' },
  },
  discovery: {
    allow_public: { label: 'Allow scanning public address ranges', hint: 'Off by default. Only scan networks you are authorized to scan.' },
    max_hosts: { label: 'Max hosts per scan' }, concurrency: { label: 'Probe concurrency' }, rate_per_s: { label: 'Probe rate limit (per second)' },
    default_methods: { label: 'Default methods', kind: 'methods' }, tcp_ports: { label: 'TCP probe ports', hint: 'Comma separated, up to 50', kind: 'ports' },
    snmp_credential_ids: { label: 'SNMP credentials tried during discovery', kind: 'creds' }, nmap_enabled: { label: 'Use nmap when installed' },
    auto_import: { label: 'Enable heartbeat monitoring on newly discovered devices', hint: 'Off: discovered devices are tracked by discovery scans only (no ICMP heartbeat per device)' },
    inventory_sync: { label: 'Add every discovered endpoint to Device Inventory', hint: 'Identity by MAC address; IP changes update the same device and are kept in IP history' },
    mark_offline_after_scans: { label: 'Mark offline after N consecutive missed scans', hint: 'One silent scan never marks a device offline' },
    offline_after_minutes: { label: '…and not seen for at least (minutes)', hint: 'Both conditions must hold before a device is marked offline' },
    auto_scan_enabled: { label: 'Automatic discovery of the LAN subnet', hint: 'Uses the monitoring host’s real LAN interface; Docker bridges and VPNs are never scanned' },
    auto_scan_interval_minutes: { label: 'Incremental scan interval (minutes)', hint: 'ARP sweep of the subnet; deep probes only for new hosts' },
    full_scan_interval_hours: { label: 'Full rediscovery interval (hours)' },
    scan_timeout_s: { label: 'Scan timeout (seconds)', hint: 'A timed-out scan keeps its partial results but never marks anything offline' },
    scan_retries: { label: 'Retries after a failed scan' },
    lan_interface: { label: 'LAN interface', hint: 'Empty = auto-detect (default-route interface). Set e.g. eth0 or enp3s0 to override.', kind: 'text' },
    passive_listen: { label: 'Listen for DHCP and LLDP broadcasts', hint: 'Learns hostnames from DHCP requests and the switch port from LLDP. Receive-only; needs CAP_NET_RAW.' },
    new_device_hours: { label: '"New device" window (hours)' },
  },
  diagnostics: {
    allow_public: { label: 'Allow diagnostics against public targets', hint: 'Ping, traceroute, DNS and TCP. SNMP probes are always private-only.' },
    max_ping_count: { label: 'Max ping count' }, max_traceroute_hops: { label: 'Max traceroute hops' },
    tcp_check_role: { label: 'Minimum role for TCP, HTTP, TLS and SSH checks', kind: 'role' }, rate_limit_per_minute: { label: 'Runs per user per minute' },
    max_live_ping_count: { label: 'Max packets per continuous ping' }, max_mtr_cycles: { label: 'Max MTR cycles' },
    wol_role: { label: 'Minimum role for Wake-on-LAN', kind: 'role' },
  },
  portscan: {
    allow_unlisted_private: { label: 'Allow private addresses outside IPAM subnets', hint: 'Off: targets must be inside a subnet you manage in IPAM' },
    allow_public: { label: 'Allow scanning public addresses', hint: 'Only enable for hosts you own or are authorized to test' },
    allow_loopback: { label: 'Allow scanning the monitoring host itself (loopback)' },
    max_ports: { label: 'Max ports per scan', hint: 'Set to 65535 to allow the full-range profile' },
    concurrency: { label: 'Parallel connections per scan' }, rate_per_s: { label: 'Connection attempts per second' },
    timeout_ms: { label: 'Connect timeout (ms)' }, retries: { label: 'Retries for unanswered ports' },
    max_concurrent_scans: { label: 'Scans running at the same time' },
    nmap_service_detection: { label: 'Use nmap version detection when installed', hint: 'nmap -sT -sV --version-light: still a connect scan, no raw packets' },
    os_detection_allowed: { label: 'Allow nmap OS detection', hint: 'Sends crafted probes and needs CAP_NET_RAW; off by default' },
    default_profile: { label: 'Default profile for scheduled scans', kind: 'profile' },
  },
  flows: {
    enabled: { label: 'Collect NetFlow / IPFIX / sFlow', hint: 'Listens on UDP. Point your router or switch flow export at this host.' },
    bind_address: { label: 'Listen address', kind: 'text', hint: '0.0.0.0 = all interfaces (recommended). Only an address that exists inside the worker\'s network namespace can be used; a Docker bridge container does not have the host LAN IP.' },
    netflow_port: { label: 'NetFlow v5/v9 and IPFIX port (UDP)' }, sflow_port: { label: 'sFlow v5 port (UDP)' },
    allowed_exporters: { label: 'Allowed exporters', kind: 'list', hint: 'Comma-separated IPs or CIDRs (e.g. 192.168.1.1, 10.0.0.0/8). Empty = accept any exporter. Datagrams from others are counted and dropped.' },
  },
  security: {
    viewer_can_see_processes: { label: 'Viewers can see the process list' }, viewer_can_see_connections: { label: 'Viewers can see active connections' },
    max_failed_logins: { label: 'Failed logins before lockout' }, lockout_minutes: { label: 'Lockout duration (minutes)' },
  },
}
const METHODS = ['arp', 'icmp', 'dns', 'mdns', 'tcp', 'nmap', 'snmp', 'dhcp']

export default function SettingsPage() {
  const { tab = 'monitoring' } = useParams()
  const { user } = useAuth()
  const nav = useNavigate()
  const admin = can(user, 'admin')
  const tabs = [
    { id: 'monitoring', label: 'Monitoring' }, { id: 'retention', label: 'Retention' }, { id: 'discovery', label: 'Discovery' }, { id: 'diagnostics', label: 'Diagnostics' }, { id: 'portscan', label: 'Port scanning' }, { id: 'flows', label: 'Flow collection' }, { id: 'agents', label: 'Endpoint agents' },
    { id: 'security', label: 'Security' }, ...(admin ? [{ id: 'users', label: 'Users' }, { id: 'audit', label: 'Audit log' }] : []), { id: 'account', label: 'My account' }, { id: 'runtime', label: 'Runtime' },
  ]
  return (
    <div className="space-y-3">
      <PageHeader title="Settings" />
      <Tabs tabs={tabs} value={tab} onChange={(t) => nav(`/settings/${t}`)} />
      {META[tab] && <SectionForm section={tab} />}
      {tab === 'users' && admin && <Users />}
      {tab === 'audit' && admin && <Audit />}
      {tab === 'account' && <Account />}
      {tab === 'runtime' && <Runtime />}
    </div>
  )
}

function SectionForm({ section }: { section: string }) {
  const { user } = useAuth()
  const toast = useToast()
  const d = useApi<R>('/api/settings')
  const creds = useApi<R[]>(section === 'discovery' ? '/api/snmp/credentials' : null)
  const devices = useApi<R>(section === 'monitoring' ? '/api/devices' : null, { page_size: 500, sort: 'name' })
  const [v, setV] = useState<R | null>(null)
  const [err, setErr] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)
  useEffect(() => { if (d.data) setV(structuredClone(d.data.sections[section])) }, [d.data, section])
  const admin = can(user, 'admin')
  if (d.loading || !v) return <Loading />
  const limits = d.data.limits
  const set = (k: string, val: unknown) => setV({ ...v, [k]: val })
  const input = (k: string, m: Meta): ReactNode => {
    const val = v[k]
    if (typeof d.data.sections[section][k] === 'boolean') return <label className="flex items-center gap-2"><input type="checkbox" disabled={!admin} checked={!!val} onChange={(e) => set(k, e.target.checked)} />{val ? 'Enabled' : 'Disabled'}</label>
    if (m.kind === 'text') return <input className="inp w-56 mono" disabled={!admin} value={val ?? ''} onChange={(e) => set(k, e.target.value)} />
    if (m.kind === 'profile') return <select className="inp" disabled={!admin} value={val} onChange={(e) => set(k, e.target.value)}><option value="common">Common ports</option><option value="extended">Extended</option></select>
    if (m.kind === 'role') return <select className="inp" disabled={!admin} value={val} onChange={(e) => set(k, e.target.value)}><option value="viewer">Viewer</option><option value="operator">Operator</option><option value="admin">Admin</option></select>
    if (m.kind === 'ports') return <input className="inp w-full mono" disabled={!admin} value={Array.isArray(val) ? val.join(', ') : val} onChange={(e) => set(k, e.target.value)} />
    if (m.kind === 'list') return <input className="inp w-full mono" disabled={!admin} value={Array.isArray(val) ? val.join(', ') : val} onChange={(e) => set(k, e.target.value)} placeholder={k === 'allowed_exporters' ? 'any exporter' : k === 'lan_subnets' ? 'none' : '/, /var'} />
    if (m.kind === 'methods') return <div className="flex flex-wrap gap-3">{METHODS.map((x) => <label key={x} className="flex gap-1 items-center"><input type="checkbox" disabled={!admin} checked={val.includes(x)} onChange={(e) => set(k, e.target.checked ? [...val, x] : val.filter((y: string) => y !== x))} />{x}</label>)}</div>
    if (m.kind === 'creds') return <div className="flex flex-wrap gap-3">{(creds.data ?? []).map((c) => <label key={c.id} className="flex gap-1 items-center"><input type="checkbox" disabled={!admin} checked={val.includes(c.id)} onChange={(e) => set(k, e.target.checked ? [...val, c.id] : val.filter((y: number) => y !== c.id))} />{c.name} (v{c.version})</label>)}{!creds.data?.length && <span className="text-muted">No SNMP credentials defined (Routers &amp; Switches → SNMP credentials).</span>}</div>
    if (m.kind === 'device') return <select className="inp w-full" disabled={!admin} value={val ?? ''} onChange={(e) => set(k, e.target.value ? Number(e.target.value) : null)}><option value="">Auto (device flagged as gateway)</option>{(devices.data?.items ?? []).map((x: R) => <option key={x.id} value={x.id}>{x.name} ({x.ip})</option>)}</select>
    const lim = limits[`${section}.${k}`]
    return <input className="inp w-40" type="number" disabled={!admin} step={m.step ?? 1} min={lim?.[0]} max={lim?.[1]} value={val} onChange={(e) => set(k, e.target.value === '' ? '' : Number(e.target.value))} />
  }
  const save = async () => {
    const body: R = { ...v }
    for (const [k, m] of Object.entries(META[section])) {
      if (m.kind === 'ports') body[k] = String(Array.isArray(v[k]) ? v[k].join(',') : v[k]).split(',').map((s) => s.trim()).filter(Boolean).map(Number)
      if (m.kind === 'list') body[k] = String(Array.isArray(v[k]) ? v[k].join(',') : v[k]).split(',').map((s) => s.trim()).filter(Boolean)
    }
    setSaving(true); setErr(null)
    try { await put(`/api/settings/${section}`, body); toast('Settings saved'); d.reload() } catch (e) { setErr((e as Error).message) } finally { setSaving(false) }
  }
  const TITLES: Record<string, string> = { portscan: 'Port scanning', flows: 'Flow collection', agents: 'Endpoint agents' }
  return (
    <Panel title={`${TITLES[section] ?? section.charAt(0).toUpperCase() + section.slice(1)} settings`} actions={admin && <button className="btn btn-sm btn-primary" disabled={saving} onClick={save}><Save size={12} />{saving ? 'Saving…' : 'Save'}</button>}>
      {!admin && <Note>Only administrators can change settings.</Note>}
      {section === 'portscan' && <Note>Port scans are TCP connect scans run by the background worker. They never send exploit, brute-force or UDP payloads. Targets outside the allowed scope are refused before any packet is sent.</Note>}
      {section === 'flows' && <Note>Flow records give per-host traffic only for traffic that passes through an exporting device. The collector runs in the worker service. With the default host-networked Compose file it listens directly on the host's UDP ports; in a bridge-networked deployment the worker must publish 2055/udp and 6343/udp. Live status: Bandwidth › Flows.</Note>}
      {section === 'agents' && <Note>These settings are delivered to every agent at its next heartbeat. Per-agent overrides are set on the agent's page. Manage enrollment tokens and installers under Endpoint Agents.</Note>}
      {section === 'retention' && <Note>Raw samples older than the raw period are deleted after being rolled up into hourly aggregates, so long-range charts keep working.</Note>}
      <div className="divide-y divide-line">
        {Object.entries(META[section]).map(([k, m]) => (
          <div key={k} className="grid grid-cols-1 md:grid-cols-[320px_1fr] gap-2 py-2.5 items-center">
            <div><div className="font-medium">{m.label}</div>{m.hint && <div className="text-faint text-[11.5px]">{m.hint}</div>}{limits[`${section}.${k}`] && <div className="text-faint text-[11px]">range {limits[`${section}.${k}`][0]}–{limits[`${section}.${k}`][1]}</div>}</div>
            <div>{input(k, m)}</div>
          </div>
        ))}
      </div>
      <ErrorBox error={err} />
    </Panel>
  )
}

function Users() {
  const { user } = useAuth()
  const toast = useToast()
  const d = useApi<R[]>('/api/users')
  const [edit, setEdit] = useState<R | null>(null)
  const [rm, setRm] = useState<R | null>(null)
  return (
    <Panel bodyClass="" title="Users" subtitle="Viewer: read-only · Operator: run diagnostics and scans, manage devices, acknowledge alerts · Admin: settings, credentials, users" actions={<button className="btn btn-sm btn-primary" onClick={() => setEdit({ role: 'viewer' })}><Plus size={13} />Add user</button>}>
      <ErrorBox error={d.error} />
      {d.loading ? <Loading /> : <DataTable rows={d.data ?? []} rowKey={(u) => u.id} columns={[
        { key: 'username', label: 'Username', render: (u) => <span className="font-medium">{u.username}{u.id === user?.id && <span className="text-faint"> (you)</span>}</span> },
        { key: 'role', label: 'Role', render: (u) => u.role }, { key: 'enabled', label: 'Status', render: (u) => <Badge status={u.enabled ? 'ok' : 'disabled'} label={u.enabled ? 'Enabled' : 'Disabled'} /> },
        { key: 'last_login', label: 'Last login', render: (u) => u.last_login ? fmtAgo(u.last_login) : 'never' }, { key: 'created_at', label: 'Created', render: (u) => fmtTime(u.created_at, false) },
        { key: 'a', label: '', render: (u) => <div className="flex gap-1 justify-end"><button className="btn btn-sm" onClick={() => setEdit(u)}><Pencil size={12} /></button>{u.id !== user?.id && <button className="btn btn-sm btn-danger" onClick={() => setRm(u)}><Trash2 size={12} /></button>}</div> },
      ]} />}
      {edit && <UserForm u={edit} self={edit.id === user?.id} onClose={() => setEdit(null)} onSaved={() => { setEdit(null); d.reload(); toast('User saved') }} />}
      {rm && <Confirm title="Delete user" danger confirmLabel="Delete" message={<>Delete user <b>{rm.username}</b>? Their sessions end immediately.</>} onClose={() => setRm(null)} onConfirm={async () => { await del(`/api/users/${rm.id}`); d.reload() }} />}
    </Panel>
  )
}

function UserForm({ u, self, onClose, onSaved }: { u: R; self: boolean; onClose: () => void; onSaved: () => void }) {
  const isNew = !u.id
  const [f, setF] = useState({ username: u.username ?? '', role: u.role, enabled: u.enabled ?? true, password: '' })
  const [err, setErr] = useState<string | null>(null)
  const save = async () => {
    try {
      if (isNew) await post('/api/users', { username: f.username, role: f.role, password: f.password })
      else await patch(`/api/users/${u.id}`, { role: self ? undefined : f.role, enabled: self ? undefined : f.enabled, password: f.password || undefined })
      onSaved()
    } catch (e) { setErr((e as Error).message) }
  }
  return (
    <Modal title={isNew ? 'Add user' : `Edit ${u.username}`} onClose={onClose} footer={<><button className="btn" onClick={onClose}>Cancel</button><button className="btn btn-primary" onClick={save}>Save</button></>}>
      <div className="grid grid-cols-2 gap-3">
        <Field label="Username"><input className="inp w-full" disabled={!isNew} value={f.username} onChange={(e) => setF({ ...f, username: e.target.value })} /></Field>
        <Field label="Role"><select className="inp w-full" disabled={self} value={f.role} onChange={(e) => setF({ ...f, role: e.target.value })}><option value="viewer">Viewer</option><option value="operator">Operator</option><option value="admin">Admin</option></select></Field>
        <Field label={isNew ? 'Password' : 'New password (optional)'} hint="At least 10 characters with letters and digits" className="col-span-2"><input className="inp w-full" type="password" autoComplete="new-password" value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} /></Field>
        {!isNew && !self && <label className="flex gap-2 items-center"><input type="checkbox" checked={f.enabled} onChange={(e) => setF({ ...f, enabled: e.target.checked })} />Account enabled</label>}
      </div>
      <ErrorBox error={err} />
    </Modal>
  )
}

function Audit() {
  const [page, setPage] = useState(1)
  const [action, setAction] = useState('')
  const d = useApi<R>('/api/users/audit', { page, page_size: 100, action: action || undefined })
  return (
    <Panel bodyClass="" title="Audit log" subtitle="Security-relevant actions: logins, configuration, credentials, scans and diagnostics" actions={<input className="inp w-48" placeholder="Filter by action" value={action} onChange={(e) => { setAction(e.target.value.trim()); setPage(1) }} />}>
      <ErrorBox error={d.error} />
      {d.loading && !d.data ? <Loading /> : <DataTable rows={d.data?.items ?? []} rowKey={(a) => a.id} columns={[
        { key: 'ts', label: 'Time', render: (a) => <span className="whitespace-nowrap">{fmtTime(a.ts)}</span> }, { key: 'username', label: 'User', render: (a) => a.username ?? '—' },
        { key: 'action', label: 'Action', render: (a) => <Mono>{a.action}</Mono> }, { key: 'target', label: 'Target', render: (a) => a.target ?? '—' },
        { key: 'ip', label: 'Source IP', render: (a) => <Mono>{a.ip ?? '—'}</Mono> },
        { key: 'details', label: 'Details', render: (a) => a.details ? <span className="mono text-muted text-[11.5px] truncate block max-w-[420px]" title={JSON.stringify(a.details)}>{JSON.stringify(a.details)}</span> : '—' },
      ]} empty={<Empty title="No audit entries" />} />}
      <Pagination page={page} pageSize={100} total={d.data?.total ?? 0} onPage={setPage} />
    </Panel>
  )
}

function Account() {
  const { user } = useAuth()
  const toast = useToast()
  const [f, setF] = useState({ current_password: '', new_password: '', confirm: '' })
  const [err, setErr] = useState<string | null>(null)
  const save = async () => {
    if (f.new_password !== f.confirm) { setErr('The new passwords do not match'); return }
    try { await post('/api/auth/password', { current_password: f.current_password, new_password: f.new_password }); toast('Password changed. Please sign in again.'); setTimeout(() => window.location.assign('/login'), 1200) } catch (e) { setErr((e as Error).message) }
  }
  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
      <Panel title="Account"><KV cols={1} items={[['Username', user?.username], ['Role', user?.role]]} /></Panel>
      <Panel title="Change password" actions={<button className="btn btn-sm btn-primary" onClick={save} disabled={!f.current_password || !f.new_password}>Change password</button>}>
        <div className="space-y-2 max-w-sm">
          <Field label="Current password"><input className="inp w-full" type="password" autoComplete="current-password" value={f.current_password} onChange={(e) => setF({ ...f, current_password: e.target.value })} /></Field>
          <Field label="New password" hint="At least 10 characters with letters and digits"><input className="inp w-full" type="password" autoComplete="new-password" value={f.new_password} onChange={(e) => setF({ ...f, new_password: e.target.value })} /></Field>
          <Field label="Confirm new password"><input className="inp w-full" type="password" autoComplete="new-password" value={f.confirm} onChange={(e) => setF({ ...f, confirm: e.target.value })} /></Field>
        </div>
        <Note>Changing your password signs out all of your sessions.</Note>
        <ErrorBox error={err} />
      </Panel>
    </div>
  )
}

function Runtime() {
  const d = useApi<R>('/api/settings')
  if (d.loading || !d.data) return <Loading />
  const r = d.data.runtime
  return (
    <Panel title="Runtime capabilities" subtitle="Read from the API container; configured through environment variables, not this page">
      <KV cols={2} items={[
        ['Monitoring scope', r.monitoring_scope], ['Host monitoring mounts', r.host_monitoring ? 'enabled' : 'disabled'], ['Running in container', r.in_container ? 'yes' : 'no'],
        ['Raw-socket ARP (CAP_NET_RAW)', r.arp_raw_socket ? <Badge status="ok" label="available" /> : <Badge status="warning" label="unavailable: ARP scans fall back to the kernel cache" />],
        ['Docker integration', r.docker_enabled ? 'enabled' : 'disabled'], ['DHCP lease files', r.dhcp_lease_files.length ? r.dhcp_lease_files.join(', ') : 'none configured'],
        ['Session lifetime', `${r.session_hours} h`], ['Secure cookies', r.cookie_secure ? 'yes (HTTPS only)' : <span className="text-warn">no: enable NEXTRACE_COOKIE_SECURE behind HTTPS</span>],
        ...Object.entries(r.tools).map(([t, ok]) => [`Tool: ${t}`, ok ? <Badge status="ok" label="installed" /> : <Badge status="unknown" label="not installed" />] as [string, ReactNode]),
      ]} />
    </Panel>
  )
}
