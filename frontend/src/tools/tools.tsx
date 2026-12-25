import { Play } from 'lucide-react'
import { useEffect, useState, type FormEvent, type ReactNode } from 'react'
import { can, useAuth } from '../App'
import { Badge, DataTable, Empty, ErrorBox, Field, KV, Mono, Note, Panel, Stat, StatGrid } from '../components/ui'
import { get, post } from '../lib/api'
import { fmtAgo, fmtBps, fmtMs, fmtPct, fmtTime } from '../lib/format'
import { useApi } from '../lib/hooks'

/* eslint-disable @typescript-eslint/no-explicit-any */
type R = any

export function useRunner<T = R>() {
  const [res, setRes] = useState<T | null>(null)
  const [err, setErr] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const run = async (fn: () => Promise<T>) => {
    setBusy(true); setErr(null)
    try { setRes(await fn()) } catch (e) { setRes(null); setErr((e as Error).message) } finally { setBusy(false); window.dispatchEvent(new Event('nextrace-diag-run')) }
  }
  return { res, err, busy, run }
}

export function ToolForm({ onSubmit, busy, children, label = 'Run', disabled }: { onSubmit: () => void; busy: boolean; children: ReactNode; label?: string; disabled?: boolean }) {
  return (
    <form className="flex flex-wrap items-end gap-2" onSubmit={(e: FormEvent) => { e.preventDefault(); if (!busy) onSubmit() }}>
      {children}
      <button className="btn btn-primary" type="submit" disabled={busy || disabled}><Play size={13} />{busy ? 'Running…' : label}</button>
    </form>
  )
}

export function Raw({ text }: { text?: string }) {
  if (!text) return null
  return (
    <details className="mt-3">
      <summary className="cursor-pointer text-muted text-[12px]">Raw output</summary>
      <pre className="mono mt-1 p-2 bg-panel2 border border-line rounded overflow-auto max-h-72 whitespace-pre">{text}</pre>
    </details>
  )
}

/** Small per-probe RTT bar chart; lost probes are drawn as red ticks. */
function RttBars({ rtts, sent }: { rtts: number[]; sent: number }) {
  if (!sent) return null
  const max = Math.max(...rtts) || 1
  const w = Math.max(6, Math.min(24, Math.floor(600 / sent)))
  return (
    <div className="mt-3">
      <div className="text-[12px] text-muted mb-1">Round-trip time per reply</div>
      <div className="flex items-end gap-[2px] h-24 border-b border-line">
        {rtts.map((v, i) => (
          <div key={i} title={`#${i + 1}: ${v} ms`} style={{ width: w, height: `${Math.max(3, (v / max) * 100)}%`, background: 'var(--s1)', borderRadius: '3px 3px 0 0' }} />
        ))}
        {Array.from({ length: Math.max(0, sent - rtts.length) }).map((_, i) => (
          <div key={`l${i}`} title="lost" style={{ width: w, height: 6, background: 'var(--crit)', borderRadius: 2 }} />
        ))}
      </div>
      <div className="flex justify-between text-faint text-[11px] mt-1"><span>0</span><span>max {max.toFixed(2)} ms</span></div>
    </div>
  )
}

export function PingTool({ initial = '' }: { initial?: string }) {
  const [f, setF] = useState({ target: initial, count: 4, timeout_s: 2, interval_s: 1, size: '', family: '' })
  const r = useRunner()
  const submit = () => r.run(() => post('/api/diagnostics/ping', { target: f.target.trim(), count: Number(f.count), timeout_s: Number(f.timeout_s), interval_s: Number(f.interval_s), size: f.size === '' ? null : Number(f.size), family: f.family || null }))
  const x = r.res
  return (
    <Panel title="Ping" subtitle="ICMP echo using the system ping binary (no shell; arguments are validated server-side)">
      <ToolForm onSubmit={submit} busy={r.busy} disabled={!f.target.trim()}>
        <Field label="Host or IP"><input className="inp w-64 mono" value={f.target} onChange={(e) => setF({ ...f, target: e.target.value })} placeholder="192.168.1.1 or host.lan" /></Field>
        <Field label="Count"><input className="inp w-20" type="number" min={1} max={100} value={f.count} onChange={(e) => setF({ ...f, count: Number(e.target.value) })} /></Field>
        <Field label="Timeout (s)"><input className="inp w-20" type="number" step="0.5" value={f.timeout_s} onChange={(e) => setF({ ...f, timeout_s: Number(e.target.value) })} /></Field>
        <Field label="Interval (s)"><input className="inp w-20" type="number" step="0.2" min={0.2} value={f.interval_s} onChange={(e) => setF({ ...f, interval_s: Number(e.target.value) })} /></Field>
        <Field label="Size (bytes)"><input className="inp w-24" type="number" placeholder="56" value={f.size} onChange={(e) => setF({ ...f, size: e.target.value })} /></Field>
        <Field label="IP version"><select className="inp" value={f.family} onChange={(e) => setF({ ...f, family: e.target.value })}><option value="">Auto</option><option value="4">IPv4</option><option value="6">IPv6</option></select></Field>
      </ToolForm>
      <ErrorBox error={r.err} />
      {x && (
        <div className="mt-3">
          <div className="mb-2 text-[13px]"><Badge status={x.reachable ? 'online' : 'offline'} label={x.reachable ? 'Reachable' : 'No reply'} /> <span className="ml-2"><Mono>{x.target}</Mono>{x.resolved_ip !== x.target && <> → <Mono>{x.resolved_ip}</Mono></>}</span></div>
          {x.error && <ErrorBox error={x.error} />}
          <StatGrid cols="grid-cols-3 sm:grid-cols-4 lg:grid-cols-8">
            <Stat label="Sent" value={x.sent} /><Stat label="Received" value={x.received} />
            <Stat label="Loss" value={fmtPct(x.loss_pct, 0)} tone={x.loss_pct > 0 ? 'var(--warn)' : undefined} />
            <Stat label="Min" value={fmtMs(x.min_ms, 2)} /><Stat label="Avg" value={fmtMs(x.avg_ms, 2)} /><Stat label="Max" value={fmtMs(x.max_ms, 2)} />
            <Stat label="Jitter" value={fmtMs(x.jitter_ms, 2)} sub="mean |Δ| between replies" /><Stat label="Std dev" value={fmtMs(x.mdev_ms, 2)} />
          </StatGrid>
          <RttBars rtts={x.rtts} sent={x.sent} />
          {x.errors?.length > 0 && <Note tone="warn">{x.errors.join(' · ')}</Note>}
          <Raw text={x.raw} />
        </div>
      )}
    </Panel>
  )
}

export function TracerouteTool({ initial = '' }: { initial?: string }) {
  const [f, setF] = useState({ target: initial, max_hops: 30, probes: 3, timeout_s: 2, family: '', resolve_names: true })
  const r = useRunner()
  const submit = () => r.run(() => post('/api/diagnostics/traceroute', { ...f, target: f.target.trim(), family: f.family || null, max_hops: Number(f.max_hops), probes: Number(f.probes), timeout_s: Number(f.timeout_s) }))
  const x = r.res
  const hops: R[] = x ? (x.trailing_timeouts > 2 ? x.hops.slice(0, x.hops.length - x.trailing_timeouts + 1) : x.hops) : []
  return (
    <Panel title="Traceroute" subtitle="Hop-by-hop path using traceroute (falls back to tracepath)">
      <ToolForm onSubmit={submit} busy={r.busy} disabled={!f.target.trim()}>
        <Field label="Host or IP"><input className="inp w-64 mono" value={f.target} onChange={(e) => setF({ ...f, target: e.target.value })} /></Field>
        <Field label="Max hops"><input className="inp w-20" type="number" min={1} max={64} value={f.max_hops} onChange={(e) => setF({ ...f, max_hops: Number(e.target.value) })} /></Field>
        <Field label="Probes"><input className="inp w-16" type="number" min={1} max={5} value={f.probes} onChange={(e) => setF({ ...f, probes: Number(e.target.value) })} /></Field>
        <Field label="Timeout (s)"><input className="inp w-20" type="number" step="0.5" value={f.timeout_s} onChange={(e) => setF({ ...f, timeout_s: Number(e.target.value) })} /></Field>
        <Field label="IP version"><select className="inp" value={f.family} onChange={(e) => setF({ ...f, family: e.target.value })}><option value="">Auto</option><option value="4">IPv4</option><option value="6">IPv6</option></select></Field>
        <label className="flex items-center gap-1.5 text-[12.5px] pb-2"><input type="checkbox" checked={f.resolve_names} onChange={(e) => setF({ ...f, resolve_names: e.target.checked })} />Resolve names</label>
      </ToolForm>
      {r.busy && <div className="mt-3 text-muted text-[12.5px]">Tracing… this can take up to a minute when hops do not answer.</div>}
      <ErrorBox error={r.err} />
      {x && (
        <div className="mt-3">
          <div className="mb-2 text-[13px] flex flex-wrap gap-3 items-center">
            <Badge status={x.reached ? 'online' : 'warning'} label={x.reached ? 'Destination reached' : 'Destination not reached'} />
            <span><Mono>{x.target}</Mono> → <Mono>{x.resolved_ip}</Mono></span><span className="text-muted">{x.hop_count} hops · {x.tool} · {fmtMs(x.duration_ms, 0)}</span>
          </div>
          {x.error && <ErrorBox error={x.error} />}
          <DataTable rows={hops} rowKey={(h) => h.hop} columns={[
            { key: 'hop', label: 'Hop', className: 'tabular w-12' },
            { key: 'ip', label: 'Address', render: (h) => h.ips.length ? <div>{h.ips.map((ip: string) => <div key={ip}><Mono>{ip}</Mono>{h.hostnames?.[ip] && <span className="text-muted ml-2">{h.hostnames[ip]}</span>}</div>)}</div> : <span className="text-faint">* no reply</span> },
            { key: 'rtts', label: 'Probes', className: 'tabular', render: (h) => h.rtts.length ? h.rtts.map((v: number) => v.toFixed(2)).join(' / ') + ' ms' : '—' },
            { key: 'avg_ms', label: 'Avg', className: 'tabular', render: (h) => fmtMs(h.avg_ms, 2) },
            { key: 'loss_pct', label: 'Loss', className: 'tabular', render: (h) => fmtPct(h.loss_pct, 0) },
            { key: 'status', label: 'Status', render: (h) => <span>{h.status === 'ok' ? <Badge status="online" label="ok" /> : h.status === 'timeout' ? <Badge status="unknown" label="timeout" /> : <Badge status="offline" label={h.flags.join(' ') || 'unreachable'} />}{h.multiple_responders && <span className="text-warn ml-2 text-[11px]">load-balanced path</span>}</span> },
          ]} />
          {x.trailing_timeouts > 2 && <div className="text-faint text-[12px] mt-1">{x.trailing_timeouts - 1} further hops returned no reply and are collapsed.</div>}
          {x.note && <Note>{x.note}</Note>}
          <Raw text={x.raw} />
        </div>
      )}
    </Panel>
  )
}

export function DnsTool({ initial = '' }: { initial?: string }) {
  const [f, setF] = useState({ name: initial, type: 'A', server: '', timeout_s: 3 })
  const r = useRunner()
  const submit = () => r.run(() => post('/api/diagnostics/dns', { name: f.name.trim(), type: f.type, server: f.server.trim() || null, timeout_s: Number(f.timeout_s) }))
  const x = r.res
  return (
    <Panel title="DNS lookup" subtitle="Forward and reverse lookups with dnspython. Entering an IP address performs a PTR (reverse) lookup.">
      <ToolForm onSubmit={submit} busy={r.busy} disabled={!f.name.trim()} label="Lookup">
        <Field label="Name or IP"><input className="inp w-64 mono" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} placeholder="example.com" /></Field>
        <Field label="Record type"><select className="inp" value={f.type} onChange={(e) => setF({ ...f, type: e.target.value })}>{['A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT', 'SOA', 'PTR', 'SRV', 'CAA'].map((t) => <option key={t}>{t}</option>)}</select></Field>
        <Field label="DNS server" hint="empty = system resolver"><input className="inp w-40 mono" value={f.server} onChange={(e) => setF({ ...f, server: e.target.value })} placeholder="system default" /></Field>
        <Field label="Timeout (s)"><input className="inp w-20" type="number" step="0.5" value={f.timeout_s} onChange={(e) => setF({ ...f, timeout_s: Number(e.target.value) })} /></Field>
      </ToolForm>
      <ErrorBox error={r.err} />
      {x && (
        <div className="mt-3">
          <div className="mb-2 flex flex-wrap gap-3 items-center text-[13px]">
            <Badge status={x.status === 'NOERROR' ? 'online' : x.status === 'TIMEOUT' || x.status === 'SERVFAIL' || x.status === 'ERROR' ? 'offline' : 'warning'} label={x.status} />
            <span>{x.type} <Mono>{x.qname}</Mono></span><span className="text-muted">server <Mono>{x.server}</Mono> · {fmtMs(x.response_ms, 1)}{x.authoritative ? ' · authoritative' : ''}</span>
          </div>
          {x.error && <ErrorBox error={x.error} />}
          <DataTable rows={x.records} rowKey={(_r, ) => JSON.stringify(_r)} columns={[
            { key: 'type', label: 'Type', className: 'w-20' }, { key: 'name', label: 'Name', render: (rr) => rr.name ? <Mono>{rr.name}</Mono> : <span className="text-faint">{x.qname}</span> },
            { key: 'value', label: 'Value', render: (rr) => <Mono>{rr.value}</Mono> }, { key: 'ttl', label: 'TTL', className: 'tabular', render: (rr) => `${rr.ttl}s` },
          ]} empty={<Empty title={x.status === 'NXDOMAIN' ? 'The name does not exist (NXDOMAIN)' : 'No records returned'} />} />
        </div>
      )}
    </Panel>
  )
}

const PORT_PRESETS: [number, string][] = [[22, 'SSH'], [23, 'Telnet'], [53, 'DNS'], [80, 'HTTP'], [443, 'HTTPS'], [445, 'SMB'], [3389, 'RDP'], [161, 'SNMP*'], [8080, 'HTTP-alt'], [8443, 'HTTPS-alt'], [9100, 'Printer'], [5432, 'PostgreSQL'], [3306, 'MySQL']]

export function TcpTool({ initial = '' }: { initial?: string }) {
  const { user } = useAuth()
  const [f, setF] = useState({ host: initial, port: 443, timeout_s: 3 })
  const r = useRunner()
  const [hist, setHist] = useState<R[]>([])
  const submit = () => r.run(async () => {
    const res = await post<R>('/api/diagnostics/tcp', { host: f.host.trim(), port: Number(f.port), timeout_s: Number(f.timeout_s) })
    setHist((h) => [{ ...res, at: new Date().toISOString() }, ...h].slice(0, 20))
    return res
  })
  const x = r.res
  return (
    <Panel title="TCP port test" subtitle="Opens a single TCP connection. Requires the role configured in Settings → Diagnostics.">
      {!can(user, 'operator') && <Note tone="warn">Your role may not be allowed to run TCP checks; the server enforces the configured role.</Note>}
      <ToolForm onSubmit={submit} busy={r.busy} disabled={!f.host.trim()} label="Test">
        <Field label="Host or IP"><input className="inp w-64 mono" value={f.host} onChange={(e) => setF({ ...f, host: e.target.value })} /></Field>
        <Field label="Port"><input className="inp w-24" type="number" min={1} max={65535} value={f.port} onChange={(e) => setF({ ...f, port: Number(e.target.value) })} /></Field>
        <Field label="Timeout (s)"><input className="inp w-20" type="number" step="0.5" value={f.timeout_s} onChange={(e) => setF({ ...f, timeout_s: Number(e.target.value) })} /></Field>
      </ToolForm>
      <div className="flex flex-wrap gap-1 mt-2">{PORT_PRESETS.map(([p, n]) => <button key={p} className={`btn btn-sm ${f.port === p ? 'btn-primary' : ''}`} onClick={() => setF({ ...f, port: p })} title={p === 161 ? 'SNMP is UDP; a TCP test on 161 is rarely meaningful' : undefined}>{n} {p}</button>)}</div>
      <ErrorBox error={r.err} />
      {x && (
        <div className="mt-3 flex flex-wrap gap-4 items-center text-[13px]">
          <Badge status={x.open ? 'online' : x.status === 'closed' ? 'warning' : 'offline'} label={x.status} />
          <span><Mono>{x.host}</Mono>{x.resolved_ip !== x.host && <> (<Mono>{x.resolved_ip}</Mono>)</>}:<Mono>{x.port}</Mono></span>
          <span className="text-muted">{x.response_ms !== null ? `response ${fmtMs(x.response_ms, 2)}` : ''}</span>
          {x.error && <span className="text-muted">{x.error}</span>}
        </div>
      )}
      {hist.length > 1 && (
        <div className="mt-3"><div className="lbl mb-1">This session</div>
          <DataTable rows={hist} rowKey={(h) => h.at} columns={[{ key: 'at', label: 'Time', render: (h) => fmtTime(h.at) }, { key: 'host', label: 'Target', render: (h) => <Mono>{h.host}:{h.port}</Mono> }, { key: 'status', label: 'Result', render: (h) => <Badge status={h.open ? 'online' : h.status === 'closed' ? 'warning' : 'offline'} label={h.status} /> }, { key: 'response_ms', label: 'Response', render: (h) => fmtMs(h.response_ms, 2) }]} />
        </div>
      )}
    </Panel>
  )
}

export function SubnetTool({ initial = '' }: { initial?: string }) {
  const [cidr, setCidr] = useState(initial || '192.168.1.0/24')
  const r = useRunner()
  const x = r.res
  return (
    <Panel title="Subnet calculator" subtitle="IPv4 and IPv6. /31 and /32 follow RFC 3021 point-to-point semantics.">
      <ToolForm onSubmit={() => r.run(() => get('/api/diagnostics/subnet', { cidr: cidr.trim() }))} busy={r.busy} disabled={!cidr.trim()} label="Calculate">
        <Field label="Address / prefix"><input className="inp w-72 mono" value={cidr} onChange={(e) => setCidr(e.target.value)} placeholder="10.0.0.17/22 or 2001:db8::/64" /></Field>
      </ToolForm>
      <ErrorBox error={r.err} />
      {x && (
        <div className="mt-3">
          <KV cols={2} items={[
            ['CIDR', <Mono>{x.cidr}</Mono>], ['IP version', `IPv${x.version}${x.is_private ? ' · private' : ' · public'}`], ['Network address', <Mono>{x.network_address}</Mono>],
            ['Broadcast address', <Mono>{x.broadcast_address ?? (x.version === 6 ? 'n/a (IPv6)' : 'n/a (/31, /32)')}</Mono>], ['Subnet mask', <Mono>{x.subnet_mask}</Mono>],
            ['Wildcard mask', <Mono>{x.wildcard_mask ?? '—'}</Mono>], ['First usable', <Mono>{x.first_usable}</Mono>], ['Last usable', <Mono>{x.last_usable}</Mono>],
            ['Total addresses', <Mono>{Number(x.total_addresses) < 1e15 ? Number(x.total_addresses).toLocaleString() : x.total_addresses}</Mono>],
            ['Usable hosts', <Mono>{Number(x.usable_hosts) < 1e15 ? Number(x.usable_hosts).toLocaleString() : x.usable_hosts}</Mono>],
            ['Prefix length', `/${x.prefix_length}`], ['Address range', <Mono>{x.address_range}</Mono>],
            ...(x.version === 4 ? [['Class', x.ip_class], ['Binary mask', <Mono>{x.binary_mask}</Mono>]] as [string, ReactNode][] : [['Expanded', <Mono>{x.exploded}</Mono>]] as [string, ReactNode][]),
          ]} />
        </div>
      )}
    </Panel>
  )
}

export function SnmpTool({ initial = '' }: { initial?: string }) {
  const creds = useApi<R[]>('/api/snmp/credentials')
  const [f, setF] = useState<R>({ host: initial, credential_id: '', version: '2c', community: '', username: '', auth_protocol: 'SHA256', auth_key: '', priv_protocol: 'AES', priv_key: '', port: 161, timeout_s: 2, include_interfaces: true })
  const r = useRunner()
  const submit = () => r.run(() => {
    const body: R = { host: f.host.trim(), port: Number(f.port), timeout_s: Number(f.timeout_s), include_interfaces: f.include_interfaces }
    if (f.credential_id) body.credential_id = Number(f.credential_id)
    else if (f.version === '2c') Object.assign(body, { version: '2c', community: f.community })
    else Object.assign(body, { version: '3', username: f.username, auth_protocol: f.auth_key ? f.auth_protocol : null, auth_key: f.auth_key || null, priv_protocol: f.priv_key ? f.priv_protocol : null, priv_key: f.priv_key || null })
    return post('/api/diagnostics/snmp', body)
  })
  const x = r.res
  const set = (k: string, v: unknown) => setF({ ...f, [k]: v })
  return (
    <Panel title="SNMP probe" subtitle="Reads system information and the interface table. Private/local targets only; credentials typed here are used once and never stored or logged.">
      <ToolForm onSubmit={submit} busy={r.busy} disabled={!f.host.trim()} label="Probe">
        <Field label="Device IP"><input className="inp w-48 mono" value={f.host} onChange={(e) => set('host', e.target.value)} /></Field>
        <Field label="Credential"><select className="inp" value={f.credential_id} onChange={(e) => set('credential_id', e.target.value)}><option value="">Enter manually…</option>{(creds.data ?? []).map((c) => <option key={c.id} value={c.id}>{c.name} (v{c.version})</option>)}</select></Field>
        {!f.credential_id && <Field label="Version"><select className="inp" value={f.version} onChange={(e) => set('version', e.target.value)}><option value="2c">v2c</option><option value="3">v3</option></select></Field>}
        {!f.credential_id && f.version === '2c' && <Field label="Community"><input className="inp w-40" type="password" autoComplete="off" value={f.community} onChange={(e) => set('community', e.target.value)} /></Field>}
        {!f.credential_id && f.version === '3' && <>
          <Field label="Username"><input className="inp w-32" value={f.username} onChange={(e) => set('username', e.target.value)} /></Field>
          <Field label="Auth"><div className="flex gap-1"><select className="inp" value={f.auth_protocol} onChange={(e) => set('auth_protocol', e.target.value)}>{['SHA', 'SHA224', 'SHA256', 'SHA384', 'SHA512', 'MD5'].map((p) => <option key={p}>{p}</option>)}</select><input className="inp w-32" type="password" autoComplete="off" placeholder="passphrase" value={f.auth_key} onChange={(e) => set('auth_key', e.target.value)} /></div></Field>
          <Field label="Privacy"><div className="flex gap-1"><select className="inp" value={f.priv_protocol} onChange={(e) => set('priv_protocol', e.target.value)}>{['AES', 'AES192', 'AES256', 'DES'].map((p) => <option key={p}>{p}</option>)}</select><input className="inp w-32" type="password" autoComplete="off" placeholder="passphrase" value={f.priv_key} onChange={(e) => set('priv_key', e.target.value)} /></div></Field>
        </>}
        <Field label="Port"><input className="inp w-20" type="number" value={f.port} onChange={(e) => set('port', e.target.value)} /></Field>
        <label className="flex items-center gap-1.5 text-[12.5px] pb-2"><input type="checkbox" checked={f.include_interfaces} onChange={(e) => set('include_interfaces', e.target.checked)} />Interfaces</label>
      </ToolForm>
      <ErrorBox error={r.err} />
      {x?.diagnostic && (
        <div className="mt-3 flex flex-wrap gap-2 text-[12.5px]">
          <Badge status={x.diagnostic.icmp_reachable ? 'ok' : 'warning'} label={x.diagnostic.icmp_reachable ? `ICMP reachable ${fmtMs(x.diagnostic.icmp_ms, 2)}` : 'No ICMP reply (may be filtered)'} />
          <Badge status={x.diagnostic.snmp_reachable ? 'ok' : 'failed'} label={x.diagnostic.snmp_reachable ? `SNMP v${x.diagnostic.snmp_version} answered in ${fmtMs(x.diagnostic.response_ms, 1)}` : `SNMP v${x.diagnostic.snmp_version}: no response`} />
          {!x.diagnostic.snmp_reachable && <span className="text-muted">{x.diagnostic.icmp_reachable ? 'Host is up but SNMP did not answer: check the agent, community/user, ACLs and UDP 161.' : 'Neither ICMP nor SNMP answered: check routing and firewalls.'}</span>}
        </div>
      )}
      {x && (x.error ? <ErrorBox error={x.error} /> : (
        <div className="mt-3 space-y-3">
          <KV cols={2} items={[['sysName', x.system?.name], ['Vendor', x.system?.vendor], ['Model', x.system?.model], ['Uptime', x.system?.uptime_s ? `${Math.floor(x.system.uptime_s / 86400)}d ${Math.floor((x.system.uptime_s % 86400) / 3600)}h` : '—'],
            ['Location', x.system?.location], ['Contact', x.system?.contact], ['sysObjectID', <Mono>{x.system?.object_id}</Mono>], ['SNMP version', `v${x.version}`]]} />
          {x.system?.descr && <div className="text-muted text-[12px]">{x.system.descr}</div>}
          {x.interfaces?.length > 0 && <DataTable rows={x.interfaces} rowKey={(i) => i.if_index} maxHeight={400} columns={[
            { key: 'if_index', label: 'ifIndex', className: 'tabular' }, { key: 'name', label: 'Name' }, { key: 'alias', label: 'Alias', render: (i) => i.alias || '—' },
            { key: 'oper_status', label: 'Status', render: (i) => <Badge status={i.oper_status} /> }, { key: 'speed_bps', label: 'Speed', render: (i) => fmtBps(i.speed_bps, 0) },
            { key: 'mac', label: 'MAC', render: (i) => <Mono>{i.mac}</Mono> }, { key: 'counters', label: 'In / out octets', className: 'tabular', render: (i) => `${i.counters?.rx_bytes ?? '—'} / ${i.counters?.tx_bytes ?? '—'}` },
          ]} />}
        </div>
      ))}
    </Panel>
  )
}

export function ConflictTool({ initial = '' }: { initial?: string }) {
  const [ip, setIp] = useState(initial)
  const r = useRunner()
  const x = r.res
  return (
    <Panel title="IP conflict diagnostic" subtitle="Sends active ARP requests and collects every reply. Two or more different MAC addresses answering for one IP is a confirmed conflict.">
      <ToolForm onSubmit={() => r.run(() => post('/api/diagnostics/ip-conflict', { ip: ip.trim() }))} busy={r.busy} disabled={!ip.trim()} label="Check">
        <Field label="IP address"><input className="inp w-48 mono" value={ip} onChange={(e) => setIp(e.target.value)} /></Field>
      </ToolForm>
      <ErrorBox error={r.err} />
      {x && (
        <div className="mt-3 space-y-2">
          <div className="text-[13px] flex gap-3 items-center flex-wrap">
            {x.conflict === true ? <Badge status="critical" label="Conflict confirmed" /> : x.conflict === false ? <Badge status="online" label={x.replies.length ? 'Single responder' : 'No responder'} /> : <Badge status="unknown" label="Inconclusive" />}
            <Mono>{x.ip}</Mono><span className="text-muted">{x.method}</span>
          </div>
          <DataTable rows={x.replies} rowKey={(m) => m.mac} columns={[{ key: 'mac', label: 'Responding MAC', render: (m) => <Mono>{m.mac}</Mono> }, { key: 'vendor', label: 'Vendor', render: (m) => m.vendor ?? '—' }, { key: 'state', label: 'Neighbor state', render: (m) => m.state ?? '—' }]} empty={<Empty title="No replies" />} />
          <KV cols={2} items={[['Inventory MAC', <Mono>{x.inventory_mac ?? '—'}</Mono>], ['Recorded conflicts', x.recorded_conflicts.length]]} />
          {x.mac_history.length > 0 && <div><div className="lbl mb-1">MAC changes recorded for this IP</div>
            <DataTable rows={x.mac_history} rowKey={(h) => h.id} columns={[{ key: 'ts', label: 'Time', render: (h) => fmtTime(h.ts) }, { key: 'old_value', label: 'Old MAC', render: (h) => <Mono>{h.old_value}</Mono> }, { key: 'new_value', label: 'New MAC', render: (h) => <Mono>{h.new_value}</Mono> }]} /></div>}
          {x.notes.map((n: string) => <Note key={n}>{n}</Note>)}
        </div>
      )}
    </Panel>
  )
}

export function DiagnosticHistory({ tool }: { tool?: string }) {
  const d = useApi<R[]>('/api/diagnostics/history', { tool, limit: 50 }, { interval: 20000 })
  const { reload } = d
  useEffect(() => {
    const h = () => reload(true)
    window.addEventListener('nextrace-diag-run', h)
    return () => window.removeEventListener('nextrace-diag-run', h)
  }, [reload])
  return (
    <Panel title="Recent runs" bodyClass="" subtitle="Stored for the retention period set in Settings">
      <DataTable rows={d.data ?? []} rowKey={(h) => h.id} maxHeight={360} columns={[
        { key: 'ts', label: 'When', render: (h) => <span title={fmtTime(h.ts)}>{fmtAgo(h.ts)}</span> }, { key: 'tool', label: 'Tool' },
        { key: 'target', label: 'Target', render: (h) => <Mono>{h.target}</Mono> }, { key: 'status', label: 'Result' },
        { key: 'duration_ms', label: 'Duration', className: 'tabular', render: (h) => fmtMs(h.duration_ms, 0) }, { key: 'username', label: 'User' },
      ]} empty={<Empty title="No diagnostics run yet" />} />
    </Panel>
  )
}
