import { Columns3, Download, Link2, Network, Plus, Radar, RefreshCw, Search, X } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { can, useAuth } from '../App'
import { DeviceForm } from '../components/DeviceForm'
import { UNMANAGED_SWITCH_PRESET } from '../lib/presets'
import { Badge, DataTable, Empty, ErrorBox, Field, Loading, Modal, Mono, Note, PageHeader, Pagination, Panel, Tag, useToast, type Column } from '../components/ui'
import { download, post } from '../lib/api'
import { DEVICE_TYPES, fmtAgo, fmtMs, fmtPct, fmtTime, typeLabel } from '../lib/format'
import { useApi, useLocalState } from '../lib/hooks'

/* eslint-disable @typescript-eslint/no-explicit-any */
type R = any

const FILTER_KEYS = ['status', 'device_type', 'subnet_id', 'vendor', 'tag', 'q', 'os', 'unknown', 'new_days', 'unseen_days', 'excluded', 'category'] as const
const DEFAULT_COLS = ['status', 'name', 'hostname', 'ip', 'mac', 'vendor', 'type', 'os', 'ports', 'latency', 'last_seen', 'connection', 'agent', 'source']
const CATEGORIES: [string, string][] = [
  ['online', 'Online'], ['offline', 'Offline'], ['new', 'New'], ['unknown', 'Unknown'], ['routers', 'Routers'], ['switches', 'Switches'],
  ['servers', 'Servers'], ['workstations', 'Workstations'], ['printers', 'Printers'], ['wireless', 'Wireless'], ['managed', 'Managed'], ['unmanaged', 'Unmanaged'],
  ['inventory_only', 'Inventory only'], ['agent', 'With agent'],
]

export default function Devices() {
  const { user } = useAuth()
  const nav = useNavigate()
  const toast = useToast()
  const [sp, setSp] = useSearchParams()
  const [page, setPage] = useState(1)
  const [sort, setSort] = useState<{ key: string; order: 'asc' | 'desc' }>({ key: 'ip', order: 'asc' })
  const [q, setQ] = useState(sp.get('q') ?? '')
  const [adding, setAdding] = useState<R | null>(null)
  const [attach, setAttach] = useState(false)
  const [visible, setVisible] = useLocalState<string[]>('nt-device-columns', DEFAULT_COLS)
  const [colMenu, setColMenu] = useState(false)
  const [sel, setSel] = useState<Set<number>>(new Set())
  const subnets = useApi<R[]>('/api/ipam/subnets')
  const facets = useApi<R>('/api/devices/facets')
  const filters = Object.fromEntries(FILTER_KEYS.map((k) => [k, sp.get(k) ?? ''])) as Record<(typeof FILTER_KEYS)[number], string>
  const d = useApi<R>('/api/devices', { ...filters, sort: sort.key, order: sort.order, page, page_size: 50 }, { interval: 15000 })
  const setFilter = (k: string, v: string) => { const n = new URLSearchParams(sp); if (v) n.set(k, v); else n.delete(k); setSp(n); setPage(1) }
  useEffect(() => { const t = setTimeout(() => { if (q !== (sp.get('q') ?? '')) setFilter('q', q) }, 350); return () => clearTimeout(t) })
  const menuRef = useRef<HTMLDivElement>(null)
  useEffect(() => {
    const h = (e: MouseEvent) => { if (menuRef.current && !menuRef.current.contains(e.target as Node)) setColMenu(false) }
    document.addEventListener('mousedown', h); return () => document.removeEventListener('mousedown', h)
  }, [])
  const op = can(user, 'operator')
  const items: R[] = d.data?.items ?? []

  const scanSelected = async () => {
    let ok = 0
    const errs: string[] = []
    for (const id of sel) {
      const dev = items.find((x) => x.id === id)
      if (!dev || !dev.ip) continue
      try { await post('/api/portscans', { target: dev.ip, profile: 'common', service_detection: true }); ok++ } catch (e) { errs.push(`${dev.ip}: ${(e as Error).message}`) }
    }
    toast(`${ok} scan${ok === 1 ? '' : 's'} queued${errs.length ? `, ${errs.length} refused: ${errs[0]}` : ''}`, errs.length && !ok ? 'error' : 'ok')
    setSel(new Set())
  }
  const scanNow = async (mode: 'full' | 'incremental') => {
    try { const r: R = await post('/api/discovery/scan-now', { mode }); toast(r.message ?? 'Scan queued', r.duplicate ? 'error' : 'ok'); nav(`/ipam/discovery?scan=${r.id}`) } catch (e) { toast((e as Error).message, 'error') }
  }
  const cats: string[] = (filters.category || '').split(',').filter(Boolean)
  const toggleCat = (c: string) => setFilter('category', (cats.includes(c) ? cats.filter((x) => x !== c) : [...cats, c]).join(','))

  const all: (Column<R> & { optional?: boolean })[] = [
    { key: 'status', label: 'Status', sortable: true, render: (r) => <Badge status={r.status} label={r.status_label} /> },
    { key: 'name', label: 'Name', sortable: true, render: (r) => <span className="font-medium">{r.name}{r.is_gateway && <Tag>gateway</Tag>}{r.is_new && <Tag>new</Tag>}{r.management_mode === 'unmanaged' && <Tag>unmanaged</Tag>}{r.excluded && <Tag>excluded</Tag>}</span> },
    { key: 'ip', label: 'IP address', sortable: true, render: (r) => r.ip ? <Mono>{r.ip}</Mono> : <span className="text-faint">no IP</span> },
    { key: 'mac', label: 'MAC address', render: (r) => <span title={r.mac_randomized ? 'Locally administered (randomized) MAC' : undefined}><Mono>{r.mac}</Mono>{r.mac_randomized && <span className="text-faint text-[11px]"> rand.</span>}</span> },
    { key: 'hostname', label: 'Hostname', render: (r) => r.hostname ?? '—' },
    { key: 'vendor', label: 'Vendor', sortable: true, render: (r) => <span className="truncate block max-w-[160px]" title={r.vendor}>{r.vendor ?? '—'}</span> },
    { key: 'type', label: 'Type', sortable: true, render: (r) => <span title={r.type_source ?? ''}>{typeLabel(r.device_type)}{r.type_confidence && !r.type_locked && r.device_type !== 'unknown' ? <span className="text-faint"> {r.type_confidence}%</span> : ''}</span> },
    { key: 'os', label: 'OS', render: (r) => r.os_name ? `${r.os_name}${r.os_version ? ` ${r.os_version}` : ''}` : r.os_family ?? '—' },
    { key: 'ports', label: 'Open ports', render: (r) => !r.ip ? <span className="text-faint">—</span> : r.open_ports?.length ? <span className="mono text-[12px]" title={r.open_ports.join(', ')}>{r.open_ports.slice(0, 6).join(', ')}{r.open_ports.length > 6 ? ` +${r.open_ports.length - 6}` : ''}</span> : <span className="text-faint">{r.last_port_scan_at ? 'none' : 'not scanned'}</span> },
    { key: 'subnet', label: 'Subnet', render: (r) => <Mono>{r.subnet}</Mono> },
    { key: 'latency', label: 'Latency', sortable: true, className: 'tabular', render: (r) => r.inventory_only ? <span className="text-faint">n/a</span> : fmtMs(r.last_latency_ms) },
    { key: 'loss', label: 'Loss', className: 'tabular', render: (r) => fmtPct(r.last_loss_pct, 0) },
    { key: 'monitor', label: 'Monitoring', render: (r) => <span title={r.monitoring_capability?.detail} className={r.monitoring_capability?.code === 'monitored' ? '' : 'text-muted'}>{r.monitoring_capability?.label}</span> },
    { key: 'connection', label: 'Connection', render: (r) => <span className={r.connection === 'unknown' ? 'text-faint' : ''}>{r.connection === 'unknown' ? 'Unknown' : typeLabel(r.connection)}</span> },
    { key: 'agent', label: 'Agent', render: (r) => r.agent ? <Link to={`/agents/${r.agent.id}`} onClick={(e) => e.stopPropagation()}><Badge status={r.agent.state} /></Link> : <span className="text-faint">—</span> },
    { key: 'source', label: 'Discovery source', render: (r) => (r.discovery_source ?? []).map((x: string) => <Tag key={x}>{x}</Tag>) },
    { key: 'location', label: 'Location', render: (r) => r.location ?? '—' },
    { key: 'first_seen', label: 'First seen', sortable: true, render: (r) => <span title={fmtTime(r.first_seen)}>{fmtAgo(r.first_seen)}</span> },
    { key: 'last_seen', label: 'Last seen', sortable: true, render: (r) => <span title={fmtTime(r.last_seen)}>{fmtAgo(r.last_seen)}</span> },
    { key: 'tags', label: 'Tags', render: (r) => (r.tags ?? []).map((t: string) => <Tag key={t}>{t}</Tag>) },
  ]
  const cols: Column<R>[] = [
    ...(op ? [{ key: 'sel', label: <input type="checkbox" aria-label="Select page" checked={items.length > 0 && items.every((r) => sel.has(r.id))} onChange={(e) => setSel(e.target.checked ? new Set(items.map((r) => r.id)) : new Set())} />,
      render: (r: R) => <input type="checkbox" aria-label={`Select ${r.name}`} checked={sel.has(r.id)} onClick={(e) => e.stopPropagation()} onChange={(e) => { const n = new Set(sel); if (e.target.checked) n.add(r.id); else n.delete(r.id); setSel(n) }} /> }] : []),
    ...all.filter((c) => visible.includes(c.key)),
  ]
  const fc = facets.data
  const quick: [string, string, string][] = [['new_days', '7', 'New this week'], ['unseen_days', '7', 'Not seen 7 days'], ['excluded', 'true', 'Excluded']]
  return (
    <div>
      <PageHeader title="Device Inventory" subtitle="Every discovered and registered device: identity by MAC address, status from heartbeat or discovery, unmanaged and inventory-only assets"
        actions={<>
          {op && sel.size > 0 && <button className="btn" onClick={() => setAttach(true)}><Link2 size={13} />Attach to switch ({sel.size})</button>}
          {op && sel.size > 0 && <button className="btn" onClick={scanSelected}><Radar size={13} />Port scan ({sel.size})</button>}
          <button className="btn" onClick={() => download('/api/devices/export.csv', filters)}><Download size={13} />CSV</button>
          {op && <button className="btn" onClick={() => scanNow('full')} title="Full discovery of the LAN subnet now"><RefreshCw size={13} />Scan now</button>}
          {op && <button className="btn" onClick={() => setAdding(UNMANAGED_SWITCH_PRESET)}><Network size={13} />Add unmanaged switch</button>}
          {op && <button className="btn btn-primary" onClick={() => setAdding({})}><Plus size={13} />Add device</button>}
        </>} />
      <div className="flex flex-wrap gap-1.5 mb-2" role="group" aria-label="Device categories">
        {CATEGORIES.map(([k, label]) => <button key={k} className={`btn btn-sm ${cats.includes(k) ? 'btn-primary' : ''}`} onClick={() => toggleCat(k)}>{label}{fc?.categories ? <span className="opacity-70 tabular"> {fc.categories[k] ?? 0}</span> : null}</button>)}
      </div>
      <Panel bodyClass="">
        <div className="flex flex-wrap gap-2 p-3 border-b border-line">
          <div className="relative"><Search size={13} className="absolute left-2 top-2 text-faint" /><input className="inp pl-7 w-56" placeholder="Search name, IP, MAC, tags…" value={q} onChange={(e) => setQ(e.target.value)} /></div>
          <select className="inp" value={filters.status} onChange={(e) => setFilter('status', e.target.value)} aria-label="Status"><option value="">Any status</option>{['online', 'warning', 'offline', 'unknown', 'disabled', 'inventory_only'].map((s) => <option key={s} value={s}>{s}{fc ? ` (${fc.statuses.find((x: R) => x.value === s)?.count ?? 0})` : ''}</option>)}</select>
          <select className="inp" value={filters.device_type} onChange={(e) => setFilter('device_type', e.target.value)} aria-label="Type"><option value="">Any type</option>{DEVICE_TYPES.map((t) => { const n = fc?.types.find((x: R) => x.value === t)?.count; return <option key={t} value={t}>{typeLabel(t)}{n ? ` (${n})` : ''}</option> })}</select>
          <select className="inp" value={filters.os} onChange={(e) => setFilter('os', e.target.value)} aria-label="Operating system"><option value="">Any OS</option>{(fc?.os ?? []).map((o: R) => <option key={o.value} value={o.value}>{o.value} ({o.count})</option>)}</select>
          <select className="inp" value={filters.subnet_id} onChange={(e) => setFilter('subnet_id', e.target.value)} aria-label="Subnet"><option value="">All subnets</option>{(subnets.data ?? []).map((s: R) => <option key={s.id} value={s.id}>{s.cidr}</option>)}</select>
          <select className="inp" value={filters.vendor} onChange={(e) => setFilter('vendor', e.target.value)} aria-label="Vendor"><option value="">Any vendor</option>{(fc?.vendors ?? []).map((v: R) => <option key={v.value} value={v.value}>{v.value} ({v.count})</option>)}</select>
          {(fc?.tags ?? []).length > 0 && <select className="inp" value={filters.tag} onChange={(e) => setFilter('tag', e.target.value)} aria-label="Tag"><option value="">Any tag</option>{fc.tags.map((t: R) => <option key={t.value} value={t.value}>{t.value} ({t.count})</option>)}</select>}
          {quick.map(([k, v, label]) => <button key={k} className={`btn btn-sm ${filters[k as 'unknown'] === v ? 'btn-primary' : ''}`} onClick={() => setFilter(k, filters[k as 'unknown'] === v ? '' : v)}>{label}</button>)}
          {Object.values(filters).some(Boolean) && <button className="btn btn-sm" onClick={() => { setSp(new URLSearchParams()); setQ('') }}><X size={12} />Clear</button>}
          <div className="flex-1" />
          <div className="relative" ref={menuRef}>
            <button className="btn btn-sm" onClick={() => setColMenu(!colMenu)} aria-expanded={colMenu}><Columns3 size={12} />Columns</button>
            {colMenu && (
              <div className="absolute right-0 top-8 z-20 bg-panel border border-line rounded-md shadow-lg p-2 w-48 space-y-0.5">
                {all.map((c) => <label key={c.key} className="flex items-center gap-2 text-[12.5px] px-1 py-0.5 hover:bg-hover rounded"><input type="checkbox" checked={visible.includes(c.key)} onChange={(e) => setVisible(e.target.checked ? [...visible, c.key] : visible.filter((k) => k !== c.key))} />{c.label}</label>)}
                <button className="btn btn-sm w-full justify-center mt-1" onClick={() => setVisible(DEFAULT_COLS)}>Reset</button>
              </div>
            )}
          </div>
        </div>
        <ErrorBox error={d.error} onRetry={d.reload} />
        {d.loading && !d.data ? <Loading /> : (
          <DataTable columns={cols} rows={items} rowKey={(r) => r.id} sort={sort} onSort={(s) => { setSort(s); setPage(1) }} onRowClick={(r) => nav(`/devices/${r.id}`)}
            empty={<Empty title="No devices">Run a discovery scan (Scan now) to find the LAN devices behind your switches, or add one manually.</Empty>} />
        )}
        <Pagination page={page} pageSize={50} total={d.data?.total ?? 0} onPage={setPage} />
      </Panel>
      {adding && <DeviceForm device={adding} onClose={() => setAdding(null)} onSaved={(r: R) => { setAdding(null); if (r.adjustments?.length) toast(r.adjustments.join(' · ')); nav(`/devices/${r.id}`) }} />}
      {attach && <AttachModal ids={[...sel]} onClose={() => setAttach(false)} onDone={() => { setAttach(false); setSel(new Set()); d.reload() }} />}
    </div>
  )
}


/** Attach endpoints to a switch (typically an unmanaged one). The link is drawn dashed unless verified. */
export function AttachModal({ ids, parentId, onClose, onDone }: { ids: number[]; parentId?: number; onClose: () => void; onDone: () => void }) {
  const toast = useToast()
  const sw = useApi<R>('/api/devices', { category: 'switches', page_size: 200, sort: 'name' })
  const rt = useApi<R>('/api/devices', { category: 'routers', page_size: 200, sort: 'name' })
  const [parent, setParent] = useState<string>(parentId ? String(parentId) : '')
  const [busy, setBusy] = useState(false)
  const opts: R[] = [...(sw.data?.items ?? []), ...(rt.data?.items ?? [])].filter((x) => !ids.includes(x.id))
  const save = async () => {
    setBusy(true)
    try {
      const r: R = await post('/api/topology/links', { parent_id: Number(parent), child_ids: ids })
      toast(`Attached ${r.created.length}${r.moved.length ? ` (${r.moved.length} moved from another switch)` : ''}${r.skipped.length ? `, ${r.skipped.length} already attached` : ''}`)
      onDone()
    } catch (e) { toast((e as Error).message, 'error') } finally { setBusy(false) }
  }
  return (
    <Modal title={`Attach ${ids.length} device${ids.length === 1 ? '' : 's'} to a switch`} onClose={onClose} width={520}
      footer={<><button className="btn" onClick={onClose}>Cancel</button><button className="btn btn-primary" disabled={!parent || busy} onClick={save}>Attach</button></>}>
      <Field label="Switch or router">
        <select className="inp w-full" value={parent} onChange={(e) => setParent(e.target.value)}>
          <option value="">Select…</option>
          {opts.map((x) => <option key={x.id} value={x.id}>{x.name}{x.model ? ` · ${x.model}` : ''}{x.management_mode === 'unmanaged' ? ' (unmanaged)' : ''}{x.ip ? ` · ${x.ip}` : ''}</option>)}
        </select>
      </Field>
      <Note>An unmanaged switch exposes no forwarding table, so NexTrace cannot verify which device is behind it or on which port. This
        association is recorded as <b>manual and unverified</b> and drawn as a dashed line in the topology. You can mark a single link as
        physically verified later, after checking the cable.</Note>
    </Modal>
  )
}
