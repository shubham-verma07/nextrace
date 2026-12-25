import { ArrowLeft, Settings2 } from 'lucide-react'
import { useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { can, useAuth } from '../App'
import { TimeRangePicker, type RangeState } from '../components/TimeRange'
import { Badge, DataTable, Empty, ErrorBox, KV, Loading, Mono, Note, PageHeader, Panel, Stat, StatGrid, useToast } from '../components/ui'
import { fmtAgo, fmtBps, fmtNum, fmtPct, fmtTime } from '../lib/format'
import { useApi } from '../lib/hooks'
import { InterfaceSettings, TrafficCharts } from './Bandwidth'

/* eslint-disable @typescript-eslint/no-explicit-any */
type R = any

export default function InterfaceDetail() {
  const { id } = useParams()
  const { user } = useAuth()
  const toast = useToast()
  const [range, setRange] = useState<RangeState>({ preset: '6h' })
  const [edit, setEdit] = useState(false)
  const d = useApi<R>(`/api/bandwidth/interfaces/${id}`, undefined, { interval: 30000 })
  if (d.loading && !d.data) return <Loading />
  if (!d.data) return <ErrorBox error={d.error} onRetry={d.reload} />
  const i = d.data
  const back = i.device_id ? `/network-devices/${i.device_id}` : '/bandwidth'
  return (
    <div className="space-y-3">
      <Link to={back} className="text-muted hover:text-fg inline-flex items-center gap-1 text-[12px]"><ArrowLeft size={13} />{i.device_id ? i.device_name : 'Bandwidth'}</Link>
      <PageHeader title={<span className="flex items-center gap-2">{i.device_name} · {i.name} <Badge status={i.oper_status} /></span>}
        subtitle={<span>{i.alias ?? i.description ?? ''} · {i.data_source}</span>}
        actions={<>
          <TimeRangePicker value={range} onChange={setRange} />
          {can(user, 'operator') && <button className="btn btn-sm" onClick={() => setEdit(true)}><Settings2 size={12} />Settings</button>}
        </>} />
      {!i.monitored && <Note tone="warn">This interface is not monitored, so no new traffic samples are stored. Enable monitoring in its settings.</Note>}
      <StatGrid cols="grid-cols-2 sm:grid-cols-3 lg:grid-cols-6">
        <Stat label="Download (in)" value={fmtBps(i.rx_bps)} />
        <Stat label="Upload (out)" value={fmtBps(i.tx_bps)} />
        <Stat label="Utilization" value={fmtPct(i.util_pct)} sub={i.effective_speed_bps ? `of ${fmtBps(i.effective_speed_bps, 0)}` : 'link speed unknown'} />
        <Stat label="Errors in / out" value={`${fmtNum(i.counters?.rx_errors)} / ${fmtNum(i.counters?.tx_errors)}`} sub="counter totals" />
        <Stat label="Drops in / out" value={`${fmtNum(i.counters?.rx_drops)} / ${fmtNum(i.counters?.tx_drops)}`} sub="counter totals" />
        <Stat label="Last polled" value={<span className="text-[14px]">{fmtAgo(i.last_polled)}</span>} sub={fmtTime(i.last_polled)} />
      </StatGrid>
      <Panel title="Traffic history"><TrafficCharts ids={[i.id]} range={range} /></Panel>
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
        <Panel title="Interface">
          <KV cols={1} items={[['Name', i.name], ['Index', i.if_index], ['Type', i.if_type], ['MAC', <Mono>{i.mac}</Mono>], ['MTU', i.mtu],
            ['Admin status', <Badge status={i.admin_status} />], ['Link speed', fmtBps(i.speed_bps, 0)], ['Speed override', i.speed_override_bps ? fmtBps(i.speed_override_bps, 0) : '—'],
            ['Utilization alert threshold', `${i.util_threshold_pct}%`], ['Last status change', fmtTime(i.last_status_change)]]} />
        </Panel>
        <Panel title="Port status and interface events" bodyClass="">
          <DataTable rows={i.status_history ?? []} rowKey={(h: R) => h.id} maxHeight={360} columns={[
            { key: 'ts', label: 'Time', render: (h: R) => fmtTime(h.ts) },
            { key: 'severity', label: 'Severity', render: (h: R) => <Badge status={h.severity} /> },
            { key: 'type', label: 'Event' },
            { key: 'message', label: 'Message' },
          ]} empty={<Empty title="No status changes recorded" />} />
        </Panel>
      </div>
      {edit && <InterfaceSettings iface={i} onClose={() => setEdit(false)} onSaved={() => { setEdit(false); d.reload(); toast('Interface saved') }} />}
    </div>
  )
}
