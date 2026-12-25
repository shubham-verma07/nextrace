import { Download } from 'lucide-react'
import { useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { Badge, DataTable, Empty, ErrorBox, Field, KV, Loading, Modal, Mono, PageHeader, Pagination, Panel } from '../components/ui'
import { download } from '../lib/api'
import { fmtTime } from '../lib/format'
import { useApi } from '../lib/hooks'

/* eslint-disable @typescript-eslint/no-explicit-any */
type R = any
const toIso = (v: string) => (v ? new Date(v).toISOString() : undefined)

export default function Events() {
  const [sp, setSp] = useSearchParams()
  const [page, setPage] = useState(1)
  const f = Object.fromEntries(['type', 'severity', 'device_id', 'subnet_id', 'start', 'end', 'q'].map((k) => [k, sp.get(k) ?? '']))
  const set = (k: string, v: string) => { const n = new URLSearchParams(sp); if (v) n.set(k, v); else n.delete(k); setSp(n, { replace: true }); setPage(1) }
  const params = { type: f.type || undefined, severity: f.severity || undefined, device_id: f.device_id || undefined, subnet_id: f.subnet_id || undefined, start: toIso(f.start), end: toIso(f.end), q: f.q || undefined, page, page_size: 100 }
  const d = useApi<R>('/api/events', params, { interval: page === 1 ? 15000 : undefined })
  const types = useApi<R[]>('/api/events/types')
  const devices = useApi<R>('/api/devices', { page_size: 500, sort: 'name' })
  const subnets = useApi<R[]>('/api/ipam/subnets')
  const [open, setOpen] = useState<R | null>(null)
  return (
    <div className="space-y-3">
      <PageHeader title="Network Events" subtitle="Everything NexTrace observed: discoveries, state changes, conflicts, thresholds and configuration changes"
        actions={<button className="btn btn-sm" onClick={() => download('/api/reports/events', { format: 'csv', range: 'custom', start: toIso(f.start) ?? new Date(Date.now() - 30 * 86400e3).toISOString(), end: toIso(f.end) })}><Download size={12} />CSV</button>} />
      <Panel>
        <div className="flex flex-wrap gap-2 items-end">
          <Field label="Search"><input className="inp w-56" value={f.q} onChange={(e) => set('q', e.target.value)} placeholder="message text" /></Field>
          <Field label="Type"><select className="inp" value={f.type} onChange={(e) => set('type', e.target.value)}><option value="">All types</option>{(types.data ?? []).map((t) => <option key={t.type} value={t.type}>{t.type} ({t.count})</option>)}</select></Field>
          <Field label="Severity"><select className="inp" value={f.severity} onChange={(e) => set('severity', e.target.value)}><option value="">All</option><option value="critical">Critical</option><option value="warning">Warning</option><option value="info">Info</option></select></Field>
          <Field label="Device"><select className="inp max-w-48" value={f.device_id} onChange={(e) => set('device_id', e.target.value)}><option value="">All devices</option>{(devices.data?.items ?? []).map((x: R) => <option key={x.id} value={x.id}>{x.name} ({x.ip})</option>)}</select></Field>
          <Field label="Subnet"><select className="inp" value={f.subnet_id} onChange={(e) => set('subnet_id', e.target.value)}><option value="">All subnets</option>{(subnets.data ?? []).map((s) => <option key={s.id} value={s.id}>{s.cidr} {s.name}</option>)}</select></Field>
          <Field label="From"><input className="inp" type="datetime-local" value={f.start} onChange={(e) => set('start', e.target.value)} /></Field>
          <Field label="To"><input className="inp" type="datetime-local" value={f.end} onChange={(e) => set('end', e.target.value)} /></Field>
          {[...sp.keys()].length > 0 && <button className="btn btn-sm mb-[3px]" onClick={() => { setSp({}); setPage(1) }}>Clear filters</button>}
        </div>
      </Panel>
      <ErrorBox error={d.error} onRetry={d.reload} />
      <Panel bodyClass="" title={`${d.data?.total ?? 0} events`}>
        {d.loading && !d.data ? <Loading /> : (
          <DataTable rows={d.data?.items ?? []} rowKey={(e) => e.id} onRowClick={setOpen} columns={[
            { key: 'ts', label: 'Time', render: (e) => <span className="whitespace-nowrap">{fmtTime(e.ts)}</span> },
            { key: 'severity', label: 'Severity', render: (e) => <Badge status={e.severity} /> },
            { key: 'type', label: 'Type', render: (e) => <Mono>{e.type}</Mono> },
            { key: 'message', label: 'Message' },
            { key: 'device_name', label: 'Device', render: (e) => e.device_id ? <Link className="text-accent" to={`/devices/${e.device_id}`} onClick={(ev) => ev.stopPropagation()}>{e.device_name ?? `#${e.device_id}`}</Link> : '—' },
          ]} empty={<Empty title="No events match these filters" />} />
        )}
        <Pagination page={page} pageSize={100} total={d.data?.total ?? 0} onPage={setPage} />
      </Panel>
      {open && <EventModal e={open} onClose={() => setOpen(null)} />}
    </div>
  )
}

function EventModal({ e, onClose }: { e: R; onClose: () => void }) {
  return (
    <Modal title={e.type} onClose={onClose}>
      <KV cols={1} items={[['Time', fmtTime(e.ts)], ['Severity', <Badge status={e.severity} />], ['Message', e.message], ['Device', e.device_name ?? '—']]} />
      {e.details && <pre className="mono mt-3 p-2 bg-panel2 border border-line rounded overflow-auto max-h-72">{JSON.stringify(e.details, null, 2)}</pre>}
    </Modal>
  )
}
