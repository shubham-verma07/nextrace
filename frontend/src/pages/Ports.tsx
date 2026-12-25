import { Download, Search } from 'lucide-react'
import { useState } from 'react'
import { useNavigate, useParams, useSearchParams } from 'react-router-dom'
import { rangeParams, TimeRangePicker, type RangeState } from '../components/TimeRange'
import { ChangeTable, ScanDetail, ScanForm, ScanList, ServiceTable } from '../components/PortScan'
import { ErrorBox, Loading, PageHeader, Pagination, Panel, Tabs } from '../components/ui'
import { download } from '../lib/api'
import { useApi } from '../lib/hooks'

/* eslint-disable @typescript-eslint/no-explicit-any */
type R = any

export default function Ports() {
  const { tab = 'scans' } = useParams()
  const nav = useNavigate()
  return (
    <div className="space-y-3">
      <PageHeader title="Ports & Services" subtitle="TCP port scans run by the background worker against authorized subnets, with service, banner and TLS detection and a per-host baseline." />
      <Tabs value={tab} onChange={(t) => nav(`/ports/${t}`)} tabs={[{ id: 'scans', label: 'Scans' }, { id: 'services', label: 'Service inventory' }, { id: 'changes', label: 'Port changes' }]} />
      {tab === 'scans' && <Scans />}
      {tab === 'services' && <Services />}
      {tab === 'changes' && <Changes />}
    </div>
  )
}

function Scans() {
  const [sp, setSp] = useSearchParams()
  const [k, setK] = useState(0)
  const open = sp.get('scan')
  const setOpen = (id: number | null) => { const n = new URLSearchParams(sp); if (id) n.set('scan', String(id)); else n.delete('scan'); setSp(n) }
  return (
    <div className="space-y-3">
      <Panel title="New scan"><ScanForm initialTarget={sp.get('target') ?? ''} onQueued={(s) => { setK(k + 1); setOpen(s.id) }} /></Panel>
      {open && <ScanDetail key={open} id={Number(open)} onClose={() => setOpen(null)} />}
      <Panel title="Scan history" bodyClass=""><ScanList onOpen={setOpen} refreshKey={k} /></Panel>
    </div>
  )
}

function Services() {
  const [sp, setSp] = useSearchParams()
  const [page, setPage] = useState(1)
  const [q, setQ] = useState(sp.get('q') ?? '')
  const baseline = sp.get('baseline')
  const risky = sp.get('risky') === '1'
  const d = useApi<R>('/api/services', { q: sp.get('q') ?? '', baseline: baseline === '0' ? false : baseline === '1' ? true : undefined, risky: risky || undefined, page, page_size: 100 })
  const set = (k: string, v: string) => { const n = new URLSearchParams(sp); if (v) n.set(k, v); else n.delete(k); setSp(n); setPage(1) }
  return (
    <Panel bodyClass="" title={<div className="flex flex-wrap items-center gap-2 font-normal">
      <form onSubmit={(e) => { e.preventDefault(); set('q', q) }} className="relative"><Search size={13} className="absolute left-2 top-2 text-faint" /><input className="inp pl-7 w-56" placeholder="IP, port, service, product ↵" value={q} onChange={(e) => setQ(e.target.value)} /></form>
      <select className="inp" value={baseline ?? ''} onChange={(e) => set('baseline', e.target.value)} aria-label="Baseline"><option value="">Any baseline state</option><option value="0">Not in baseline</option><option value="1">In baseline</option></select>
      <label className="flex items-center gap-1 text-[12px]"><input type="checkbox" checked={risky} onChange={(e) => set('risky', e.target.checked ? '1' : '')} />Risky services only</label>
    </div>} actions={<button className="btn btn-sm" onClick={() => download('/api/services/export.csv')}><Download size={12} />CSV</button>}>
      <ErrorBox error={d.error} onRetry={d.reload} />
      {!d.data ? <Loading /> : <ServiceTable rows={d.data.items} onBaseline={d.reload} />}
      <Pagination page={page} pageSize={100} total={d.data?.total ?? 0} onPage={setPage} />
    </Panel>
  )
}

function Changes() {
  const [range, setRange] = useState<RangeState>({ preset: '7d' })
  const d = useApi<R[]>('/api/services/changes', { ...rangeParams(range), limit: 2000 })
  return (
    <Panel bodyClass="" title="Port and service changes" actions={<TimeRangePicker value={range} onChange={setRange} />}>
      <ErrorBox error={d.error} onRetry={d.reload} />
      {!d.data ? <Loading /> : <ChangeTable rows={d.data} />}
    </Panel>
  )
}
