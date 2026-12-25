import { useState } from 'react'
import { patch, post } from '../lib/api'
import { DEVICE_TYPES, typeLabel } from '../lib/format'
import { useApi } from '../lib/hooks'
import { ErrorBox, Field, Modal, Note } from './ui'

/* eslint-disable @typescript-eslint/no-explicit-any */
type R = any

const num = (v: unknown) => (v === '' || v === null || v === undefined ? null : Number(v))

export function DeviceForm({ device, onClose, onSaved }: { device: R; onClose: () => void; onSaved: (d: R) => void }) {
  const isNew = !device.id
  const creds = useApi<R[]>('/api/snmp/credentials')
  const [f, setF] = useState<R>({
    name: device.name ?? '', ip: device.ip ?? '', mac: device.mac ?? '', vendor: device.vendor ?? '', model: device.model ?? '',
    device_type: device.device_type ?? 'unknown', interface: device.interface ?? '', vlan: device.vlan ?? '', connection_type: device.connection_type ?? '',
    is_gateway: device.is_gateway ?? false, notes: device.notes ?? '', tags: (device.tags ?? []).join(', '),
    monitor_enabled: device.monitor_enabled ?? true, monitor_method: device.monitor_method ?? 'icmp', monitor_port: device.monitor_port ?? '',
    monitor_path: device.monitor_path ?? '', monitor_expect_status: device.monitor_expect_status ?? '', monitor_verify_tls: device.monitor_verify_tls ?? true,
    monitor_interval_s: device.monitor_interval_s ?? 60, monitor_timeout_ms: device.monitor_timeout_ms ?? 1000, monitor_retries: device.monitor_retries ?? 1,
    monitor_packets: device.monitor_packets ?? 3, failure_threshold: device.failure_threshold ?? 3, recovery_threshold: device.recovery_threshold ?? 2,
    latency_threshold_ms: device.latency_threshold_ms ?? 200, loss_threshold_pct: device.loss_threshold_pct ?? 20,
    snmp_enabled: device.snmp_enabled ?? false, snmp_credential_id: device.snmp_credential_id ?? '', snmp_interval_s: device.snmp_interval_s ?? 300,
    management_mode: device.management_mode ?? 'managed', inventory_only: device.inventory_only ?? false,
    location: device.location ?? '', port_count: device.port_count ?? '',
  })
  const [err, setErr] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const set = (k: string, v: unknown) => setF({ ...f, [k]: v })
  const save = async () => {
    setBusy(true)
    const body: R = {
      ...f, mac: f.mac || null, vendor: f.vendor || null, model: f.model || null, interface: f.interface || null, vlan: num(f.vlan),
      connection_type: f.connection_type || null, notes: f.notes || null, tags: f.tags ? f.tags.split(',').map((t: string) => t.trim()).filter(Boolean) : null,
      monitor_port: num(f.monitor_port), monitor_path: f.monitor_path || null, monitor_expect_status: num(f.monitor_expect_status),
      monitor_interval_s: num(f.monitor_interval_s), monitor_timeout_ms: num(f.monitor_timeout_ms), monitor_retries: num(f.monitor_retries),
      monitor_packets: num(f.monitor_packets), failure_threshold: num(f.failure_threshold), recovery_threshold: num(f.recovery_threshold),
      latency_threshold_ms: num(f.latency_threshold_ms), loss_threshold_pct: num(f.loss_threshold_pct),
      snmp_credential_id: num(f.snmp_credential_id), snmp_interval_s: num(f.snmp_interval_s),
      ip: f.ip.trim() || null, location: f.location || null, port_count: num(f.port_count),
    }
    if (noIp || f.inventory_only) { body.monitor_enabled = false; body.snmp_enabled = false }
    if (f.management_mode === 'unmanaged') { body.snmp_enabled = false; body.snmp_credential_id = null }
    try {
      const r: R = isNew ? await post('/api/devices', body) : await patch(`/api/devices/${device.id}`, body)
      onSaved(r)
    } catch (e) { setErr((e as Error).message) } finally { setBusy(false) }
  }
  const m = f.monitor_method
  const noIp = !String(f.ip ?? '').trim()
  const inventory = f.inventory_only || noIp
  const unmanaged = f.management_mode === 'unmanaged'
  return (
    <Modal title={isNew ? (device.management_mode === 'unmanaged' ? 'Add unmanaged switch' : 'Add device') : `Edit ${device.name}`} width={760} onClose={onClose}
      footer={<><button className="btn" onClick={onClose}>Cancel</button><button className="btn btn-primary" disabled={busy} onClick={save}>Save</button></>}>
      <h4 className="font-semibold mb-2">Identification</h4>
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
        <Field label="Name" className="col-span-2"><input className="inp w-full" value={f.name} onChange={(e) => set('name', e.target.value)} /></Field>
        <Field label="IP address" hint="Optional for unmanaged devices"><input className="inp w-full mono" placeholder="none" value={f.ip} onChange={(e) => set('ip', e.target.value)} /></Field>
        <Field label="MAC" hint="Optional"><input className="inp w-full mono" placeholder="none" value={f.mac} onChange={(e) => set('mac', e.target.value)} /></Field>
        <Field label="Type"><select className="inp w-full" value={f.device_type} onChange={(e) => set('device_type', e.target.value)}>{DEVICE_TYPES.map((t) => <option key={t} value={t}>{typeLabel(t)}</option>)}</select></Field>
        <Field label="Vendor"><input className="inp w-full" value={f.vendor} onChange={(e) => set('vendor', e.target.value)} /></Field>
        <Field label="Model"><input className="inp w-full" value={f.model} onChange={(e) => set('model', e.target.value)} /></Field>
        <Field label="Gateway"><label className="flex items-center gap-1.5 mt-1.5"><input type="checkbox" checked={f.is_gateway} onChange={(e) => set('is_gateway', e.target.checked)} />Network gateway</label></Field>
        <Field label="Interface / port"><input className="inp w-full" value={f.interface} onChange={(e) => set('interface', e.target.value)} /></Field>
        <Field label="VLAN"><input className="inp w-full" type="number" value={f.vlan} onChange={(e) => set('vlan', e.target.value)} /></Field>
        <Field label="Connection"><select className="inp w-full" value={f.connection_type} onChange={(e) => set('connection_type', e.target.value)}><option value="">Unknown</option><option value="wired">Wired</option><option value="wireless">Wireless</option><option value="virtual">Virtual</option><option value="vpn">VPN</option></select></Field>
        <Field label="Tags" hint="Comma separated"><input className="inp w-full" value={f.tags} onChange={(e) => set('tags', e.target.value)} /></Field>
        <Field label="Management mode" hint={unmanaged ? 'No SNMP agent or management interface' : 'May be polled over ICMP/SNMP'}>
          <select className="inp w-full" value={f.management_mode} onChange={(e) => setF({ ...f, management_mode: e.target.value, ...(e.target.value === 'unmanaged' ? { snmp_enabled: false, inventory_only: noIp ? true : f.inventory_only } : {}) })}>
            <option value="managed">Managed</option><option value="unmanaged">Unmanaged</option></select></Field>
        <Field label="Inventory only" hint={noIp ? 'Required: no management IP' : 'Never polled, never alerted on'}><label className="flex items-center gap-1.5 mt-1.5"><input type="checkbox" checked={inventory} disabled={noIp} onChange={(e) => set('inventory_only', e.target.checked)} />Inventory only</label></Field>
        <Field label="Location"><input className="inp w-full" placeholder="e.g. Rack 1, office" value={f.location} onChange={(e) => set('location', e.target.value)} /></Field>
        <Field label="Ports"><input className="inp w-full" type="number" min={1} max={1024} value={f.port_count} onChange={(e) => set('port_count', e.target.value)} /></Field>
        <Field label="Notes" className="col-span-2 md:col-span-4"><textarea className="inp w-full" rows={2} value={f.notes} onChange={(e) => set('notes', e.target.value)} /></Field>
      </div>
      {inventory && (
        <Note>Monitoring: <b>Not Supported</b>. {noIp ? 'Without a management IP NexTrace cannot ping or poll this device.' : 'Inventory-only devices are not polled.'} It
          is listed with status <b>Inventory Only</b>, never generates offline alerts, and can be placed in the topology by attaching discovered devices to it.</Note>
      )}
      {!inventory && <>
      <h4 className="font-semibold mt-4 mb-2 flex items-center gap-3">Heartbeat monitoring <label className="flex items-center gap-1.5 font-normal"><input type="checkbox" checked={f.monitor_enabled} onChange={(e) => set('monitor_enabled', e.target.checked)} />Enabled</label></h4>
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
        <Field label="Method"><select className="inp w-full" value={m} onChange={(e) => set('monitor_method', e.target.value)}><option value="icmp">ICMP ping</option><option value="tcp">TCP connect</option><option value="http">HTTP</option><option value="https">HTTPS</option></select></Field>
        {m !== 'icmp' && <Field label="Port"><input className="inp w-full" type="number" placeholder={m === 'https' ? '443' : '80'} value={f.monitor_port} onChange={(e) => set('monitor_port', e.target.value)} /></Field>}
        {(m === 'http' || m === 'https') && <Field label="Path"><input className="inp w-full mono" placeholder="/" value={f.monitor_path} onChange={(e) => set('monitor_path', e.target.value)} /></Field>}
        {(m === 'http' || m === 'https') && <Field label="Expected status" hint="Empty = any 2xx/3xx"><input className="inp w-full" type="number" value={f.monitor_expect_status} onChange={(e) => set('monitor_expect_status', e.target.value)} /></Field>}
        {m === 'https' && <Field label="TLS"><label className="flex items-center gap-1.5 mt-1.5"><input type="checkbox" checked={f.monitor_verify_tls} onChange={(e) => set('monitor_verify_tls', e.target.checked)} />Verify certificate</label></Field>}
        {m === 'icmp' && <Field label="Packets per check"><input className="inp w-full" type="number" min={1} max={10} value={f.monitor_packets} onChange={(e) => set('monitor_packets', e.target.value)} /></Field>}
        <Field label="Interval (s)"><input className="inp w-full" type="number" min={10} value={f.monitor_interval_s} onChange={(e) => set('monitor_interval_s', e.target.value)} /></Field>
        <Field label="Timeout (ms)"><input className="inp w-full" type="number" min={100} max={30000} value={f.monitor_timeout_ms} onChange={(e) => set('monitor_timeout_ms', e.target.value)} /></Field>
        <Field label="Retries"><input className="inp w-full" type="number" min={0} max={5} value={f.monitor_retries} onChange={(e) => set('monitor_retries', e.target.value)} /></Field>
        <Field label="Failure threshold" hint="Failed checks before offline"><input className="inp w-full" type="number" min={1} max={20} value={f.failure_threshold} onChange={(e) => set('failure_threshold', e.target.value)} /></Field>
        <Field label="Recovery threshold" hint="Successful checks before online"><input className="inp w-full" type="number" min={1} max={20} value={f.recovery_threshold} onChange={(e) => set('recovery_threshold', e.target.value)} /></Field>
        <Field label="Latency threshold (ms)"><input className="inp w-full" type="number" value={f.latency_threshold_ms} onChange={(e) => set('latency_threshold_ms', e.target.value)} /></Field>
        <Field label="Packet loss threshold (%)"><input className="inp w-full" type="number" min={0} max={100} value={f.loss_threshold_pct} onChange={(e) => set('loss_threshold_pct', e.target.value)} /></Field>
      </div>
      </>}
      {!inventory && !unmanaged && <>
      <h4 className="font-semibold mt-4 mb-2 flex items-center gap-3">SNMP polling <label className="flex items-center gap-1.5 font-normal"><input type="checkbox" checked={f.snmp_enabled} onChange={(e) => set('snmp_enabled', e.target.checked)} />Enabled</label></h4>
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
        <Field label="Credential" className="col-span-2"><select className="inp w-full" value={f.snmp_credential_id} onChange={(e) => set('snmp_credential_id', e.target.value)}>
          <option value="">None</option>{(creds.data ?? []).map((c: R) => <option key={c.id} value={c.id}>{c.name} (v{c.version}{c.security_level ? `, ${c.security_level}` : ''})</option>)}</select></Field>
        <Field label="Poll interval (s)"><input className="inp w-full" type="number" min={60} value={f.snmp_interval_s} onChange={(e) => set('snmp_interval_s', e.target.value)} /></Field>
      </div>
      </>}
      {!inventory && unmanaged && <Note>SNMP polling is disabled for unmanaged devices.</Note>}
      <ErrorBox error={err} />
    </Modal>
  )
}
