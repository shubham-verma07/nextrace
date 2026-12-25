import { Pencil, Play, Plus, Trash2 } from 'lucide-react'
import { useState } from 'react'
import { can, useAuth } from '../App'
import { TimeChart, toPoints } from '../components/charts'
import { rangeParams, TimeRangePicker, type RangeState } from '../components/TimeRange'
import { Badge, Confirm, DataTable, Empty, ErrorBox, Field, KV, Loading, Modal, Mono, PageHeader, Panel, Tabs, useToast } from '../components/ui'
import { del, get, patch, post } from '../lib/api'
import { fmtAgo, fmtMs, fmtPct, fmtTime } from '../lib/format'
import { useApi } from '../lib/hooks'

/* eslint-disable @typescript-eslint/no-explicit-any */
type R = any

export default function Dns() {
  const [tab, setTab] = useState('servers')
  return (
    <div className="space-y-3">
      <PageHeader title="DNS Intelligence" subtitle="Availability and response time of your DNS servers, failure history and the monitoring host's resolver configuration." />
      <Tabs value={tab} onChange={setTab} tabs={[{ id: 'servers', label: 'Monitored servers' }, { id: 'failures', label: 'Failures' }, { id: 'local', label: 'Local resolver' }, { id: 'history', label: 'Lookup history' }]} />
      {tab === 'servers' && <Servers />}
      {tab === 'failures' && <Failures />}
      {tab === 'local' && <Local />}
      {tab === 'history' && <History />}
    </div>
  )
}

function Servers() {
  const { user } = useAuth()
  const toast = useToast()
  const d = useApi<R>('/api/dns/servers', undefined, { interval: 20000 })
  const [edit, setEdit] = useState<R | null>(null)
  const [delS, setDelS] = useState<R | null>(null)
  const [sel, setSel] = useState<number | null>(null)
  const admin = can(user, 'admin')
  const test = async (s: R) => {
    try { const r: R = await post(`/api/dns/servers/${s.id}/test`); toast(`${s.address}: ${r.status}${r.ok ? ` in ${fmtMs(r.response_ms, 1)}` : ''}`, r.ok ? 'ok' : 'error'); d.reload() } catch (e) { toast((e as Error).message, 'error') }
  }
  const servers: R[] = d.data?.servers ?? []
  const selected = servers.find((s) => s.id === sel) ?? servers[0]
  return (
    <div className="space-y-3">
      <ErrorBox error={d.error} onRetry={d.reload} />
      <Panel bodyClass="" title="DNS servers" subtitle="NXDOMAIN and NOERROR are answers; timeouts, SERVFAIL and REFUSED count as failures"
        actions={admin && <button className="btn btn-sm btn-primary" onClick={() => setEdit({})}><Plus size={12} />Add server</button>}>
        {!d.data ? <Loading /> : (
          <DataTable rows={servers} rowKey={(s: R) => s.id} onRowClick={(s: R) => setSel(s.id)} columns={[
            { key: 'status', label: 'Status', render: (s: R) => !s.enabled ? <Badge status="disabled" /> : !s.last_check ? <Badge status="pending" label="waiting" /> : s.consecutive_failures >= s.failure_threshold ? <Badge status="critical" label="failing" /> : s.consecutive_failures > 0 ? <Badge status="warning" label="errors" /> : <Badge status="ok" label="answering" /> },
            { key: 'address', label: 'Server', render: (s: R) => <span><Mono>{s.address}</Mono>{s.name && <span className="text-muted ml-1">{s.name}</span>}</span> },
            { key: 'test', label: 'Test query', render: (s: R) => <span className="mono text-[12px]">{s.test_name} {s.record_type}</span> },
            { key: 'last_status', label: 'Last result', render: (s: R) => s.last_status ? `${s.last_status}${s.last_ms ? ` · ${fmtMs(s.last_ms, 1)}` : ''}` : '—' },
            { key: 'availability_24h', label: 'Availability 24 h', className: 'tabular', render: (s: R) => fmtPct(s.availability_24h, 2) },
            { key: 'avg_ms_24h', label: 'Avg / max 24 h', className: 'tabular', render: (s: R) => s.avg_ms_24h !== null ? `${fmtMs(s.avg_ms_24h, 1)} / ${fmtMs(s.max_ms_24h, 1)}` : '—' },
            { key: 'interval_s', label: 'Every', render: (s: R) => `${s.interval_s}s` },
            { key: 'last_check', label: 'Checked', render: (s: R) => fmtAgo(s.last_check) },
            { key: 'act', label: '', render: (s: R) => <span className="flex gap-1" onClick={(e) => e.stopPropagation()}>
              {can(user, 'operator') && <button className="btn btn-sm" onClick={() => test(s)} title="Test now"><Play size={11} /></button>}
              {admin && <button className="btn btn-sm" onClick={() => setEdit(s)} title="Edit"><Pencil size={11} /></button>}
              {admin && <button className="btn btn-sm btn-danger" onClick={() => setDelS(s)} title="Delete"><Trash2 size={11} /></button>}
            </span> },
          ]} empty={<Empty title="No DNS servers monitored">Add your internal resolvers and any upstream servers you depend on.</Empty>} />
        )}
        {d.data?.system && <div className="px-3 py-2 border-t border-line text-[12px] text-muted">Resolvers configured on the NexTrace host ({d.data.system.source}): <span className="mono">{(d.data.system.servers ?? []).join(', ') || 'none'}</span></div>}
      </Panel>
      {selected && <ServerChart s={selected} />}
      {edit && <ServerForm s={edit} onClose={() => setEdit(null)} onSaved={() => { setEdit(null); d.reload() }} />}
      {delS && <Confirm title="Stop monitoring DNS server" danger confirmLabel="Delete" onClose={() => setDelS(null)} message={<>Delete <b>{delS.address}</b> and its check history?</>}
        onConfirm={async () => { await del(`/api/dns/servers/${delS.id}`); toast('DNS server removed'); d.reload() }} />}
    </div>
  )
}

function ServerChart({ s }: { s: R }) {
  const [range, setRange] = useState<RangeState>({ preset: '24h' })
  const d = useApi<R[]>(`/api/dns/servers/${s.id}/checks`, rangeParams(range), { interval: 60000 })
  const rows = d.data ?? []
  return (
    <Panel title={<span>Response time · <Mono>{s.address}</Mono></span>} subtitle="Failed checks are marked in red" actions={<TimeRangePicker value={range} onChange={setRange} />}>
      {!d.data ? <Loading /> : rows.length === 0 ? <Empty title="No checks in this range" /> : (
        <TimeChart height={220} yFormat={(v) => `${v} ms`} series={[{ name: 'Response', data: toPoints(rows, (r: R) => r.ts, (r: R) => (r.ok ? r.response_ms : null)), color: '--s1' }]}
          markers={rows.filter((r) => !r.ok).slice(-200).map((r) => ({ ts: new Date(r.ts).getTime(), kind: 'outage' as const, label: r.status }))} />
      )}
    </Panel>
  )
}

function ServerForm({ s, onClose, onSaved }: { s: R; onClose: () => void; onSaved: () => void }) {
  const [f, setF] = useState<R>({ address: s.address ?? '', name: s.name ?? '', enabled: s.enabled ?? true, test_name: s.test_name ?? 'example.com', record_type: s.record_type ?? 'A', interval_s: s.interval_s ?? 60, timeout_s: s.timeout_s ?? 3, failure_threshold: s.failure_threshold ?? 3 })
  const [err, setErr] = useState<string | null>(null)
  const set = (k: string, v: unknown) => setF({ ...f, [k]: v })
  const save = async () => {
    setErr(null)
    try {
      const body = { ...f, interval_s: Number(f.interval_s), timeout_s: Number(f.timeout_s), failure_threshold: Number(f.failure_threshold), name: f.name || null }
      if (s.id) { delete (body as R).address; await patch(`/api/dns/servers/${s.id}`, body) } else await post('/api/dns/servers', body)
      onSaved()
    } catch (e) { setErr((e as Error).message) }
  }
  return (
    <Modal title={s.id ? `Edit ${s.address}` : 'Add DNS server'} onClose={onClose} footer={<><button className="btn" onClick={onClose}>Cancel</button><button className="btn btn-primary" onClick={save}>Save</button></>}>
      <div className="grid grid-cols-2 gap-3">
        <Field label="Server IP"><input className="inp w-full mono" value={f.address} disabled={!!s.id} onChange={(e) => set('address', e.target.value)} /></Field>
        <Field label="Name"><input className="inp w-full" value={f.name} onChange={(e) => set('name', e.target.value)} placeholder="Office resolver" /></Field>
        <Field label="Test name" hint="a record that should always resolve"><input className="inp w-full mono" value={f.test_name} onChange={(e) => set('test_name', e.target.value)} /></Field>
        <Field label="Record type"><select className="inp w-full" value={f.record_type} onChange={(e) => set('record_type', e.target.value)}>{['A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT', 'SOA', 'PTR'].map((t) => <option key={t}>{t}</option>)}</select></Field>
        <Field label="Interval (s)"><input className="inp w-full" type="number" min={15} value={f.interval_s} onChange={(e) => set('interval_s', e.target.value)} /></Field>
        <Field label="Timeout (s)"><input className="inp w-full" type="number" step="0.5" value={f.timeout_s} onChange={(e) => set('timeout_s', e.target.value)} /></Field>
        <Field label="Alert after failures"><input className="inp w-full" type="number" min={1} max={20} value={f.failure_threshold} onChange={(e) => set('failure_threshold', e.target.value)} /></Field>
        <label className="flex items-center gap-2 text-[12.5px] mt-5"><input type="checkbox" checked={f.enabled} onChange={(e) => set('enabled', e.target.checked)} />Enabled</label>
      </div>
      <ErrorBox error={err} />
    </Modal>
  )
}

function Failures() {
  const [range, setRange] = useState<RangeState>({ preset: '7d' })
  const d = useApi<R[]>('/api/dns/failures', rangeParams(range))
  return (
    <Panel bodyClass="" title="Failed checks" actions={<TimeRangePicker value={range} onChange={setRange} />}>
      <ErrorBox error={d.error} onRetry={d.reload} />
      {!d.data ? <Loading /> : <DataTable rows={d.data} rowKey={(r: R) => r.id} maxHeight={600} columns={[
        { key: 'ts', label: 'Time', render: (r: R) => fmtTime(r.ts) }, { key: 'server', label: 'Server', render: (r: R) => <Mono>{r.server}</Mono> },
        { key: 'query', label: 'Query', render: (r: R) => <span className="mono text-[12px]">{r.query} {r.rtype}</span> }, { key: 'status', label: 'Result', render: (r: R) => <Badge status="failed" label={r.status} /> },
      ]} empty={<Empty title="No failures in this period" />} />}
    </Panel>
  )
}

function Local() {
  const d = useApi<R>('/api/dns/local')
  const [name, setName] = useState('')
  const [res, setRes] = useState<R>(null)
  const [err, setErr] = useState<string | null>(null)
  if (!d.data) return <Loading />
  const c = d.data.config
  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
      <Panel title="Resolver configuration" subtitle={c.source}>
        <KV cols={1} items={[['Nameservers', <span className="mono">{(c.servers ?? []).join(', ') || '—'}</span>], ['Upstream (systemd-resolved)', <span className="mono">{(c.upstream_servers ?? []).join(', ') || '—'}</span>],
          ['Search domains', (c.search_domains ?? []).join(', ') || '—'], ['Options', (c.options ?? []).join(' ') || '—']]} />
        <form className="flex items-end gap-2 mt-3" onSubmit={async (e) => { e.preventDefault(); setErr(null); try { setRes(((await get<R>('/api/dns/local', { name })).lookup)) } catch (x) { setErr((x as Error).message) } }}>
          <Field label="Resolve with the system resolver" hint="uses /etc/hosts, search domains and the configured servers, like any program on the host"><input className="inp w-64 mono" value={name} onChange={(e) => setName(e.target.value)} /></Field>
          <button className="btn btn-primary" disabled={!name.trim()}>Resolve</button>
        </form>
        <ErrorBox error={err} />
        {res && <div className="mt-2 text-[12.5px]"><Badge status={res.status === 'ok' ? 'ok' : 'failed'} label={res.status} /> <span className="mono ml-2">{res.addresses.join(', ') || res.error}</span> <span className="text-faint">{fmtMs(res.response_ms, 1)}</span></div>}
      </Panel>
      <Panel title={`Hosts file (${d.data.hosts.length})`} bodyClass="">
        <DataTable rows={d.data.hosts} rowKey={(_: R, i: number) => i} maxHeight={400} columns={[{ key: 'ip', label: 'Address', render: (h: R) => <Mono>{h.ip}</Mono> }, { key: 'names', label: 'Names', render: (h: R) => h.names.join(' ') }]} />
      </Panel>
    </div>
  )
}

function History() {
  const d = useApi<R[]>('/api/dns/history', { limit: 300 })
  return (
    <Panel bodyClass="" title="Recent DNS diagnostics">
      {!d.data ? <Loading /> : <DataTable rows={d.data} rowKey={(r: R) => r.id} maxHeight={600} columns={[
        { key: 'ts', label: 'Time', render: (r: R) => fmtTime(r.ts) }, { key: 'tool', label: 'Tool' }, { key: 'target', label: 'Query', render: (r: R) => <Mono>{r.target}</Mono> },
        { key: 'status', label: 'Result' }, { key: 'duration_ms', label: 'Duration', className: 'tabular', render: (r: R) => fmtMs(r.duration_ms, 0) }, { key: 'username', label: 'By' },
      ]} empty={<Empty title="No DNS lookups yet" />} />}
    </Panel>
  )
}
