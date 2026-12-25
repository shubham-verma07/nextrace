import { useMemo } from 'react'
import { fmtDuration, fmtMs, fmtPct, fmtTime } from '../lib/format'
import { useApi } from '../lib/hooks'
import { TimeChart, type Band, type Marker, type Series } from './charts'
import { rangeParams, type RangeState } from './TimeRange'
import { Badge, DataTable, Empty, ErrorBox, Loading, Stat, StatGrid } from './ui'

/* eslint-disable @typescript-eslint/no-explicit-any */
type R = any
const msFmt = (v: number) => `${v.toFixed(v < 10 ? 1 : 0)} ms`
const pctFmt = (v: number) => `${v.toFixed(0)}%`

export function HeartbeatHistory({ deviceId, range, onZoom, showOutages = true }: { deviceId: number; range: RangeState; onZoom?: (s: number, e: number) => void; showOutages?: boolean }) {
  const live = range.preset !== 'custom'
  const d = useApi<R>(`/api/devices/${deviceId}/heartbeat`, rangeParams(range), { interval: live ? 15000 : undefined })
  const computed = useMemo(() => {
    if (!d.data) return null
    const pts: R[] = d.data.points
    const raw = d.data.resolution === 'raw'
    const lat: Series = { name: 'Latency', color: '--s1', data: pts.map((p) => [new Date(p.ts).getTime(), raw ? (p.result === 'up' ? p.latency_ms : null) : p.latency_ms]) }
    const maxS: Series = { name: 'Max latency', color: '--s7', dashed: true, data: pts.map((p) => [new Date(p.ts).getTime(), raw ? (p.result === 'up' ? p.max_ms : null) : p.max_ms]) }
    const loss: Series = { name: 'Packet loss', color: '--s2', type: 'bar', data: pts.map((p) => [new Date(p.ts).getTime(), p.loss_pct ?? null]) }
    const bands: Band[] = [
      ...d.data.outages.map((o: R) => ({ start: new Date(o.start).getTime(), end: new Date(o.end ?? Date.now()).getTime(), kind: 'outage' as const, label: `Outage ${fmtDuration(o.duration_s)}` })),
      ...d.data.gaps.map((g: R) => ({ start: new Date(g.start).getTime(), end: new Date(g.end).getTime(), kind: 'gap' as const, label: `Monitoring gap ${fmtDuration(g.duration_s)}` })),
    ]
    const markers: Marker[] = []
    for (const o of d.data.outages) {
      markers.push({ ts: new Date(o.confirmed_at).getTime(), kind: 'outage', label: `Outage confirmed ${fmtTime(o.confirmed_at)} (${o.cause ?? 'no response'})` })
      if (o.end) markers.push({ ts: new Date(o.end).getTime(), kind: 'recovery', label: `Recovered ${fmtTime(o.end)} after ${fmtDuration(o.duration_s)}` })
    }
    const thr = d.data.device.latency_threshold_ms
    if (thr && raw) {
      for (const p of pts) if (p.result === 'up' && p.latency_ms > thr && markers.length < 200) markers.push({ ts: new Date(p.ts).getTime(), kind: 'latency', label: `High latency ${fmtMs(p.latency_ms)} at ${fmtTime(p.ts)}` })
    }
    const states: Series[] = raw ? [] : [
      { name: 'Up samples', color: '--ok', type: 'bar', stack: 's', data: pts.map((p) => [new Date(p.ts).getTime(), p.up]) },
      { name: 'Down samples', color: '--crit', type: 'bar', stack: 's', data: pts.map((p) => [new Date(p.ts).getTime(), p.down]) },
      { name: 'Monitoring errors', color: '--off', type: 'bar', stack: 's', data: pts.map((p) => [new Date(p.ts).getTime(), p.error]) },
    ]
    const strip: Series[] = raw ? [
      { name: 'Up', color: '--ok', type: 'bar', stack: 's', data: pts.map((p) => [new Date(p.ts).getTime(), p.result === 'up' ? 1 : null]) },
      { name: 'Down', color: '--crit', type: 'bar', stack: 's', data: pts.map((p) => [new Date(p.ts).getTime(), p.result === 'down' ? 1 : null]) },
      { name: 'Monitoring error', color: '--off', type: 'bar', stack: 's', data: pts.map((p) => [new Date(p.ts).getTime(), p.result === 'error' ? 1 : null]) },
    ] : states
    return { lat, maxS, loss, bands, markers, strip, thr }
  }, [d.data])

  if (d.loading && !d.data) return <Loading />
  if (!d.data || !computed) return <ErrorBox error={d.error} onRetry={d.reload} />
  const st = d.data.stats
  const start = new Date(d.data.start).getTime()
  const end = new Date(d.data.end).getTime()
  return (
    <div className="space-y-3">
      <StatGrid cols="grid-cols-2 sm:grid-cols-4 xl:grid-cols-8">
        <Stat label="Availability" value={fmtPct(st.availability_pct, 3)} sub={`${st.samples.valid} valid samples`} tone={st.availability_pct !== null && st.availability_pct < 99 ? 'var(--warn)' : undefined} />
        <Stat label="Min latency" value={fmtMs(st.min_ms)} />
        <Stat label="Avg latency" value={fmtMs(st.avg_ms)} />
        <Stat label="Max latency" value={fmtMs(st.max_ms)} />
        <Stat label="Avg packet loss" value={fmtPct(st.avg_loss_pct)} />
        <Stat label="Confirmed downtime" value={fmtDuration(st.downtime_s)} sub={`${st.outage_count} outage(s)`} tone={st.downtime_s ? 'var(--crit)' : undefined} />
        <Stat label="Monitoring gaps" value={fmtDuration(st.gap_s)} sub={`${st.gap_count} gap(s) · not counted as downtime`} />
        <Stat label="Monitoring errors" value={st.samples.error} sub="excluded from availability" />
      </StatGrid>
      {d.data.points.length === 0 ? <Empty title="No samples in this range">Monitoring started {fmtTime(d.data.device.monitoring_since)}.</Empty> : (
        <>
          <div>
            <div className="text-[12px] text-muted mb-1">Latency · {d.data.resolution === 'raw' ? 'raw samples' : `${fmtDuration(d.data.bucket_s)} buckets`} · red bands = confirmed outages, grey = monitoring gaps; drag the navigator or scroll to zoom</div>
            <TimeChart series={[computed.lat, computed.maxS]} height={260} yFormat={msFmt} yMin={0} bands={computed.bands} markers={computed.markers}
              thresholds={computed.thr ? [{ value: computed.thr, label: `threshold ${computed.thr} ms` }] : []} start={start} end={end} onZoom={onZoom} />
          </div>
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
            <div><div className="text-[12px] text-muted mb-1">Packet loss</div><TimeChart series={[computed.loss]} height={130} zoom={false} yFormat={pctFmt} yMin={0} yMax={100} start={start} end={end} /></div>
            <div><div className="text-[12px] text-muted mb-1">Sample results (up / down / monitoring error)</div><TimeChart series={computed.strip} height={130} zoom={false} yFormat={(v) => v.toFixed(0)} start={start} end={end} /></div>
          </div>
        </>
      )}
      {showOutages && (
        <div>
          <div className="text-[12px] text-muted mb-1">Outages in range</div>
          <div className="border border-line rounded-md">
            <DataTable rows={d.data.outages} rowKey={(o) => o.id} maxHeight={240} columns={[
              { key: 'start', label: 'Started (first failure)', render: (o) => fmtTime(o.start) },
              { key: 'confirmed_at', label: 'Confirmed', render: (o) => fmtTime(o.confirmed_at) },
              { key: 'end', label: 'Recovered', render: (o) => o.end ? fmtTime(o.end) : <Badge status="offline" label="Ongoing" /> },
              { key: 'duration_s', label: 'Duration', render: (o) => fmtDuration(o.duration_s) },
              { key: 'cause', label: 'Cause', render: (o) => o.cause ?? '—' },
            ]} empty={<Empty title="No outages in this range" />} />
          </div>
        </div>
      )}
    </div>
  )
}
