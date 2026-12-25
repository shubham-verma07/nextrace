import { KeyRound, Pencil, Plus, Trash2 } from 'lucide-react'
import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { can, useAuth } from '../App'
import { DeviceForm } from '../components/DeviceForm'
import { NetDashboard } from '../components/NetDevExtra'
import { Badge, Confirm, DataTable, Empty, ErrorBox, Field, Loading, Modal, Mono, Note, PageHeader, Panel, Tabs, useToast } from '../components/ui'
import { del, patch, post } from '../lib/api'
import { fmtAgo, fmtDuration, fmtMs, typeLabel } from '../lib/format'
import { useApi } from '../lib/hooks'

/* eslint-disable @typescript-eslint/no-explicit-any */
type R = any

export default function NetworkDevices() {
  const [tab, setTab] = useState('dashboard')
  return (
    <div>
      <PageHeader title="Routers & Switches" subtitle="SNMP monitoring (v2c and v3; v3 with authPriv is recommended). Credentials are encrypted at rest and never returned by the API." />
      <Tabs tabs={[{ id: 'dashboard', label: 'Dashboard' }, { id: 'devices', label: 'Devices' }, { id: 'credentials', label: 'SNMP configuration' }]} value={tab} onChange={setTab} />
      {tab === 'dashboard' && <NetDashboard />}
      {tab === 'devices' && <DeviceList />}
      {tab === 'credentials' && <Credentials />}
    </div>
  )
}

function DeviceList() {
  const { user } = useAuth()
  const nav = useNavigate()
  const d = useApi<R[]>('/api/network-devices', undefined, { interval: 30000 })
  const [add, setAdd] = useState(false)
  return (
    <Panel bodyClass="" title="Network devices" subtitle="Devices with SNMP enabled or typed as router, switch, firewall or access point"
      actions={can(user, 'operator') && <button className="btn btn-sm btn-primary" onClick={() => setAdd(true)}><Plus size={13} />Add SNMP device</button>}>
      <ErrorBox error={d.error} />
      {d.loading && !d.data ? <Loading /> : (
        <DataTable rows={d.data ?? []} rowKey={(r) => r.id} clientSort onRowClick={(r) => nav(`/network-devices/${r.id}`)} columns={[
          { key: 'status', label: 'Status', sortable: true, render: (r) => <Badge status={r.status} /> },
          { key: 'name', label: 'Name', sortable: true, render: (r) => <div><div className="font-medium">{r.name}</div><div className="text-faint text-[11px]">{r.sys_name}</div></div> },
          { key: 'ip', label: 'Management IP', render: (r) => <Mono>{r.ip}</Mono> },
          { key: 'device_type', label: 'Type', sortable: true, render: (r) => typeLabel(r.device_type) },
          { key: 'vendor', label: 'Vendor / model', render: (r) => <div>{r.vendor ?? '—'}<div className="text-faint text-[11px]">{r.model}</div></div> },
          { key: 'sys_descr', label: 'System description', render: (r) => <span className="text-muted truncate block max-w-[260px]" title={r.sys_descr}>{r.sys_descr ?? '—'}</span> },
          { key: 'uptime_s', label: 'Uptime', sortable: true, render: (r) => fmtDuration(r.uptime_s) },
          { key: 'interfaces', label: 'Ports up', className: 'tabular', render: (r) => r.interfaces ? `${r.interfaces_up} / ${r.interfaces}` : '—' },
          { key: 'last_latency_ms', label: 'Latency', className: 'tabular', render: (r) => fmtMs(r.last_latency_ms) },
          { key: 'snmp', label: 'SNMP', render: (r) => !r.snmp_enabled ? <span className="text-faint">disabled</span> : r.snmp_last_error ? <span className="text-crit" title={r.snmp_last_error}>error</span> : <span>polled {fmtAgo(r.snmp_last_poll)}</span> },
        ]} empty={<Empty title="No routers or switches yet">Add a device with an SNMP credential, or set a device’s type to router/switch.</Empty>} />
      )}
      {add && <DeviceForm device={{ device_type: 'switch', snmp_enabled: true }} onClose={() => setAdd(false)} onSaved={(r) => { setAdd(false); nav(`/network-devices/${r.id}`) }} />}
    </Panel>
  )
}

function Credentials() {
  const { user } = useAuth()
  const toast = useToast()
  const d = useApi<R[]>('/api/snmp/credentials')
  const [edit, setEdit] = useState<R | null>(null)
  const [rm, setRm] = useState<R | null>(null)
  const [test, setTest] = useState<R | null>(null)
  const admin = can(user, 'admin')
  return (
    <Panel bodyClass="" title="SNMP credentials" actions={admin && <button className="btn btn-sm btn-primary" onClick={() => setEdit({ version: '3' })}><Plus size={13} />Add credential</button>}>
      <ErrorBox error={d.error} />
      {d.loading ? <Loading /> : <DataTable rows={d.data ?? []} rowKey={(c) => c.id} columns={[
        { key: 'name', label: 'Name', render: (c) => <span className="font-medium">{c.name}</span> },
        { key: 'version', label: 'Version', render: (c) => `v${c.version}` },
        { key: 'security', label: 'Security', render: (c) => c.version === '3' ? <span>{c.username} · {c.security_level} {c.auth_protocol && `· ${c.auth_protocol}`}{c.priv_protocol && `/${c.priv_protocol}`}</span> : <span className="text-warn">community string (unencrypted on the wire)</span> },
        { key: 'secrets', label: 'Stored secrets', render: (c) => [c.has_community && 'community', c.has_auth_key && 'auth key', c.has_priv_key && 'priv key'].filter(Boolean).join(', ') || '—' },
        { key: 'port', label: 'Port / timeout', render: (c) => `${c.port} · ${c.timeout_s}s × ${c.retries + 1}` },
        { key: 'a', label: '', render: (c) => (
          <div className="flex gap-1 justify-end">
            {can(user, 'operator') && <button className="btn btn-sm" onClick={() => setTest(c)}><KeyRound size={12} />Test</button>}
            {admin && <button className="btn btn-sm" onClick={() => setEdit(c)}><Pencil size={12} /></button>}
            {admin && <button className="btn btn-sm btn-danger" onClick={() => setRm(c)}><Trash2 size={12} /></button>}
          </div>
        ) },
      ]} empty={<Empty title="No SNMP credentials" />} />}
      {edit && <CredForm cred={edit} onClose={() => setEdit(null)} onSaved={() => { setEdit(null); d.reload(); toast('Credential saved') }} />}
      {rm && <Confirm title="Delete credential" danger confirmLabel="Delete" message={<>Delete credential <b>{rm.name}</b>? Devices using it will stop being polled.</>} onClose={() => setRm(null)}
        onConfirm={async () => { await del(`/api/snmp/credentials/${rm.id}`); d.reload() }} />}
      {test && <CredTest cred={test} onClose={() => setTest(null)} />}
    </Panel>
  )
}

function CredForm({ cred, onClose, onSaved }: { cred: R; onClose: () => void; onSaved: () => void }) {
  const isNew = !cred.id
  const [f, setF] = useState<R>({ name: cred.name ?? '', version: cred.version ?? '3', community: '', username: cred.username ?? '', auth_protocol: cred.auth_protocol ?? 'SHA256', auth_key: '', priv_protocol: cred.priv_protocol ?? 'AES', priv_key: '', port: cred.port ?? 161, timeout_s: cred.timeout_s ?? 2, retries: cred.retries ?? 1 })
  const [err, setErr] = useState<string | null>(null)
  const set = (k: string, v: unknown) => setF({ ...f, [k]: v })
  const save = async () => {
    const body: R = { name: f.name, port: Number(f.port), timeout_s: Number(f.timeout_s), retries: Number(f.retries) }
    if (f.version === '2c') { if (f.community) body.community = f.community } else {
      body.username = f.username; body.auth_protocol = f.auth_key || !isNew ? f.auth_protocol : null; body.priv_protocol = f.priv_key || !isNew ? f.priv_protocol : null
      if (f.auth_key) body.auth_key = f.auth_key
      if (f.priv_key) body.priv_key = f.priv_key
    }
    try {
      if (isNew) await post('/api/snmp/credentials', { ...body, version: f.version })
      else await patch(`/api/snmp/credentials/${cred.id}`, body)
      onSaved()
    } catch (e) { setErr((e as Error).message) }
  }
  return (
    <Modal title={isNew ? 'Add SNMP credential' : `Edit ${cred.name}`} onClose={onClose} footer={<><button className="btn" onClick={onClose}>Cancel</button><button className="btn btn-primary" onClick={save}>Save</button></>}>
      <div className="grid grid-cols-2 gap-3">
        <Field label="Name"><input className="inp w-full" value={f.name} onChange={(e) => set('name', e.target.value)} /></Field>
        <Field label="Version"><select className="inp w-full" value={f.version} disabled={!isNew} onChange={(e) => set('version', e.target.value)}><option value="3">SNMPv3 (recommended)</option><option value="2c">SNMPv2c</option></select></Field>
        {f.version === '2c' ? (
          <Field label="Community" className="col-span-2" hint={isNew ? undefined : 'Leave empty to keep the stored value'}><input className="inp w-full" type="password" autoComplete="new-password" value={f.community} onChange={(e) => set('community', e.target.value)} /></Field>
        ) : (
          <>
            <Field label="Username" className="col-span-2"><input className="inp w-full" value={f.username} onChange={(e) => set('username', e.target.value)} /></Field>
            <Field label="Auth protocol"><select className="inp w-full" value={f.auth_protocol} onChange={(e) => set('auth_protocol', e.target.value)}>{['SHA', 'SHA224', 'SHA256', 'SHA384', 'SHA512', 'MD5'].map((p) => <option key={p}>{p}</option>)}</select></Field>
            <Field label="Auth passphrase" hint={isNew ? 'min 8 chars; empty = noAuthNoPriv' : 'Empty keeps the stored value'}><input className="inp w-full" type="password" autoComplete="new-password" value={f.auth_key} onChange={(e) => set('auth_key', e.target.value)} /></Field>
            <Field label="Privacy protocol"><select className="inp w-full" value={f.priv_protocol} onChange={(e) => set('priv_protocol', e.target.value)}>{['AES', 'AES192', 'AES256', 'DES'].map((p) => <option key={p}>{p}</option>)}</select></Field>
            <Field label="Privacy passphrase" hint={isNew ? 'empty = authNoPriv' : 'Empty keeps the stored value'}><input className="inp w-full" type="password" autoComplete="new-password" value={f.priv_key} onChange={(e) => set('priv_key', e.target.value)} /></Field>
          </>
        )}
        <Field label="Port"><input className="inp w-full" type="number" value={f.port} onChange={(e) => set('port', e.target.value)} /></Field>
        <Field label="Timeout (s) / retries"><div className="flex gap-2"><input className="inp w-full" type="number" step="0.5" value={f.timeout_s} onChange={(e) => set('timeout_s', e.target.value)} /><input className="inp w-20" type="number" value={f.retries} onChange={(e) => set('retries', e.target.value)} /></div></Field>
      </div>
      {f.version === '2c' && <Note tone="warn">SNMPv2c sends the community string in clear text. Prefer SNMPv3 with authPriv when the device supports it.</Note>}
      <ErrorBox error={err} />
    </Modal>
  )
}

function CredTest({ cred, onClose }: { cred: R; onClose: () => void }) {
  const [host, setHost] = useState('')
  const [res, setRes] = useState<R | null>(null)
  const [busy, setBusy] = useState(false)
  return (
    <Modal title={`Test ${cred.name}`} onClose={onClose}>
      <div className="flex gap-2"><input className="inp flex-1 mono" placeholder="Device IP (private ranges only)" value={host} onChange={(e) => setHost(e.target.value)} />
        <button className="btn btn-primary" disabled={!host || busy} onClick={async () => { setBusy(true); try { setRes(await post(`/api/snmp/credentials/${cred.id}/test`, { host })) } catch (e) { setRes({ ok: false, error: (e as Error).message }) } finally { setBusy(false) } }}>{busy ? 'Testing…' : 'Test'}</button></div>
      {res && (res.ok ? <pre className="mono mt-3 p-2 bg-panel2 border border-line rounded overflow-auto max-h-80">{JSON.stringify(res.system, null, 2)}</pre> : <ErrorBox error={res.error} />)}
    </Modal>
  )
}
