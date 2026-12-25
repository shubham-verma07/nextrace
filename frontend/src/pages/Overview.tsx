import { useMemo } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { TimeChart, toPoints } from '../components/charts'
import { Badge, Empty, ErrorBox, KV, Loading, Meter, PageHeader, Panel, Stat, StatGrid, statusColor } from '../components/ui'
import { fmtAgo, fmtBps, fmtDuration, fmtMs, fmtPct, fmtTime, typeLabel } from '../lib/format'
import { useApi } from '../lib/hooks'

/* eslint-disable @typescript-eslint/no-explicit-any */
type D = any

const fmtMsAxis = (v: number) => `${v.toFixed(v < 10 ? 1 : 0)} ms`
const fmtPctAxis = (v: number) => `${v.toFixed(0)}%`

export default function Overview() {
  const { data, error, loading, reload } = useApi<D>('/api/dashboard', undefined, { interval: 15000 })
  const nav = useNavigate()
  const latSeries = useMemo(() => data ? [
    { name: 'Avg latency', data: toPoints(data.latency.trend, (r: D) => r.ts, (r: D) => r.avg_ms), color: '--s1' },
  ] : [], [data])
  const lossSeries = useMemo(() => data ? [
    { name: 'Packet loss', data: toPoints(data.latency.trend, (r: D) => r.ts, (r: D) => r.loss_pct), color: '--s2', area: true },
  ] : [], [data])
  const bwSeries = useMemo(() => data ? [
    { name: 'Download', data: toPoints(data.traffic.trend, (r: D) => r.ts, (r: D) => r.rx_bps), color: '--s1' },
    { name: 'Upload', data: toPoints(data.traffic.trend, (r: D) => r.ts, (r: D) => r.tx_bps), color: '--s3' },
  ] : [], [data])
  const sysSeries = useMemo(() => data ? [
    { name: 'CPU', data: toPoints(data.system.trend, (r: D) => r.ts, (r: D) => r.cpu_pct), color: '--s1' },
    { name: 'Memory', data: toPoints(data.system.trend, (r: D) => r.ts, (r: D) => r.mem_pct), color: '--s2' },
    { name: 'Disk', data: toPoints(data.system.trend, (r: D) => r.ts, (r: D) => r.disk_pct), color: '--s3' },
  ] : [], [data])

  if (loading && !data) return <Loading />
  if (!data) return <ErrorBox error={error} onRetry={reload} />
  const d = data.devices
  const h = data.health
  const healthColor = h.level === 'healthy' ? 'var(--ok)' : h.level === 'critical' ? 'var(--crit)' : h.level === 'degraded' ? 'var(--warn)' : 'var(--off)'
  const ip = data.ipam
  const types = ['router', 'switch', 'firewall', 'access_point', 'server', 'printer', 'nas', 'desktop', 'laptop', 'mobile', 'iot', 'unknown']

  return (
    <div className="space-y-3">
      <PageHeader title="Network Overview" subtitle={`Updated ${fmtTime(data.generated_at)} · refreshes every 15 s`} />
      <ErrorBox error={error} />

      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 rounded-lg border px-3 py-2.5"
        style={{ borderColor: `color-mix(in srgb, ${healthColor} 45%, transparent)`, background: `color-mix(in srgb, ${healthColor} 8%, var(--panel))` }}>
        <div className="flex items-center gap-2">
          <span className="w-2.5 h-2.5 rounded-full" style={{ background: healthColor }} />
          <span className="font-semibold text-[14px]">Network health: {h.level.charAt(0).toUpperCase() + h.level.slice(1)}</span>
        </div>
        <div className="text-[12.5px] text-muted flex-1 min-w-[200px]">{h.reasons.length ? h.reasons.join(' · ') : 'All monitored devices responding; no open critical alerts.'}</div>
        <div className="text-[12px] flex items-center gap-2">
          <span className="text-muted">Monitoring host</span><Badge status={data.host.worker.status} label={data.host.worker.status === 'ok' ? 'Running' : data.host.worker.status} />
        </div>
      </div>

      <StatGrid cols="grid-cols-2 sm:grid-cols-4 xl:grid-cols-8">
        <Stat label="Devices online" value={<span>{d.online}<span className="text-muted text-[14px]"> / {d.total}</span></span>} sub={`${d.warning} degraded · ${d.disabled} disabled${d.inventory_only ? ` · ${d.inventory_only} inventory only` : ''}`} onClick={() => nav('/devices')} />
        <Stat label="Offline" value={d.offline} tone={d.offline ? 'var(--crit)' : undefined} sub={`${d.unknown} unknown`} onClick={() => nav('/devices?status=offline')} />
        <Stat label="Gateway" value={data.gateway.status ? <Badge status={data.gateway.status} /> : <span className="text-muted text-[13px]">not monitored</span>}
          sub={data.gateway.ip ? `${data.gateway.ip} · ${fmtMs(data.gateway.latency_ms)}` : 'no default route'} onClick={() => data.gateway.device_id && nav(`/devices/${data.gateway.device_id}`)} />
        <Stat label="Latency (5 min avg)" value={fmtMs(data.latency.avg_ms_5m)} sub={`${data.latency.samples_5m} samples`} />
        <Stat label="Packet loss (5 min)" value={fmtPct(data.latency.loss_pct_5m)} tone={(data.latency.loss_pct_5m ?? 0) > 5 ? 'var(--warn)' : undefined} />
        <Stat label="Download" value={fmtBps(data.traffic.download_bps)} sub={data.traffic.interface ? `${data.traffic.interface} · ${fmtAgo(data.traffic.last_collection)}` : 'no data'} onClick={() => nav('/bandwidth')} />
        <Stat label="Upload" value={fmtBps(data.traffic.upload_bps)} sub={data.traffic.interface ?? ''} onClick={() => nav('/bandwidth')} />
        <Stat label="Open alerts" value={(data.open_alerts.counts.critical ?? 0) + (data.open_alerts.counts.warning ?? 0) + (data.open_alerts.counts.info ?? 0)}
          tone={data.open_alerts.counts.critical ? 'var(--crit)' : undefined} sub={`${data.open_alerts.counts.critical ?? 0} critical`} onClick={() => nav('/alerts')} />
        <Stat label="Subnets" value={ip.subnets} sub={`${ip.tracked_addresses} tracked IPs`} onClick={() => nav('/ipam')} />
        <Stat label="Used IPs" value={ip.used} sub={`of ${ip.total_capacity.toLocaleString()} usable`} />
        <Stat label="Reserved IPs" value={ip.reserved} />
        <Stat label="Available IPs" value={ip.available ?? '—'} sub={ip.available === null ? 'needs ARP-verified scan' : `${ip.available_subnets_reliable} verified subnet(s)`} />
        <Stat label="IP conflicts" value={ip.active_conflicts} tone={ip.active_conflicts ? 'var(--crit)' : undefined} onClick={() => nav('/ipam/conflicts')} />
        <Stat label="Interfaces up" value={<span>{data.interfaces.up}<span className="text-muted text-[14px]"> / {data.interfaces.monitored}</span></span>} sub={`${data.interfaces.down.length} down`} />
        <Stat label="CPU" value={fmtPct(data.system.cpu_pct)} sub={data.system.load1 !== null ? `load ${data.system.load1?.toFixed(2)}` : ''} onClick={() => nav('/utilities/cpu-memory')} />
        <Stat label="Memory" value={fmtPct(data.system.mem_pct)} sub={`disk ${fmtPct(data.system.disk_pct)}`} onClick={() => nav('/utilities/cpu-memory')} />
      </StatGrid>

      {data.discovery && (() => {
        const ds = data.discovery
        const dh = ds.health
        const tone = dh.level === 'ok' ? 'ok' : dh.level === 'fail' ? 'failed' : dh.level === 'unknown' ? 'unknown' : 'warning'
        return (
          <Panel title={<span className="flex items-center gap-2">LAN discovery <Badge status={tone} label={dh.level === 'ok' ? 'Discovery healthy' : dh.level === 'fail' ? 'Cannot see the LAN' : dh.level === 'unknown' ? 'Not checked yet' : 'Discovery degraded'} /></span>}
            subtitle={`Scanner health, separate from device health${dh.lan?.cidr ? ` · ${dh.lan.cidr} on ${dh.lan.interface}` : ''} · last discovery ${fmtAgo(ds.last_discovery)}`}
            actions={<Link className="text-accent text-[12px]" to="/ipam/discovery">Discovery</Link>} bodyClass="">
            {dh.reasons.length > 0 && <div className="px-3 pt-2 text-[12.5px] text-muted">{dh.reasons.join(' · ')}</div>}
            <StatGrid cols="grid-cols-2 sm:grid-cols-5 xl:grid-cols-10">
              <Stat label="Discovered devices" value={ds.total} onClick={() => nav('/devices')} />
              <Stat label="Online" value={ds.online} onClick={() => nav('/devices?category=online')} />
              <Stat label="Offline" value={ds.offline} tone={ds.offline ? 'var(--crit)' : undefined} onClick={() => nav('/devices?category=offline')} />
              <Stat label="New" value={ds.new} sub={`last ${ds.new_window_hours} h`} onClick={() => nav('/devices?category=new')} />
              <Stat label="Unknown type" value={ds.unknown_type} onClick={() => nav('/devices?category=unknown')} />
              <Stat label="Managed switches" value={ds.managed_switches} onClick={() => nav('/devices?category=switches')} />
              <Stat label="Unmanaged switches" value={ds.unmanaged_switches} onClick={() => nav('/devices?category=unmanaged')} />
              <Stat label="IP conflicts" value={ds.ip_conflicts} tone={ds.ip_conflicts ? 'var(--crit)' : undefined} onClick={() => nav('/ipam/conflicts')} />
              <Stat label="Discovered today" value={ds.discovered_today} />
              <Stat label="Last discovery" value={<span className="text-[14px]">{fmtAgo(ds.last_discovery)}</span>} sub={ds.running.length ? `scan running ${Math.round(ds.running[0].progress)}%` : ds.last_scan ? `${ds.last_scan.mode} · ${ds.last_scan.found_hosts} hosts` : 'never'} />
            </StatGrid>
          </Panel>
        )
      })()}

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-3">
        <Panel title="Network latency (24 h)" subtitle="Average across all heartbeat samples">
          {latSeries[0]?.data.length ? <TimeChart series={latSeries} height={170} zoom={false} yFormat={fmtMsAxis} /> : <Empty title="No heartbeat samples yet">Add devices and enable monitoring.</Empty>}
        </Panel>
        <Panel title="Packet loss (24 h)">
          {lossSeries[0]?.data.length ? <TimeChart series={lossSeries} height={170} zoom={false} yFormat={fmtPctAxis} yMin={0} /> : <Empty title="No heartbeat samples yet" />}
        </Panel>
        <Panel title={`Bandwidth (24 h)${data.traffic.interface ? ` · ${data.traffic.interface}` : ''}`} subtitle="Monitoring host interface counters">
          {bwSeries[0]?.data.length ? <TimeChart series={bwSeries} height={170} zoom={false} yFormat={(v) => fmtBps(v, 0)} /> : <Empty title="No traffic samples yet" />}
        </Panel>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 xl:grid-cols-4 gap-3">
        <Panel title="Device status">
          <div className="space-y-2">
            {(['online', 'warning', 'offline', 'unknown', 'disabled'] as const).map((s) => (
              <div key={s} className="flex items-center gap-2">
                <span className="w-20"><Badge status={s} /></span>
                <div className="flex-1 h-1.5 rounded bg-panel2 overflow-hidden"><div className="h-full" style={{ width: `${d.total ? (100 * d[s]) / d.total : 0}%`, background: statusColor(s) }} /></div>
                <span className="tabular w-8 text-right">{d[s]}</span>
              </div>
            ))}
          </div>
          <div className="grid grid-cols-2 gap-x-4 gap-y-1 mt-3 pt-3 border-t border-line text-[12.5px]">
            {types.filter((t) => d.by_type[t]).map((t) => (
              <Link key={t} to={`/devices?device_type=${t}`} className="flex justify-between hover:text-accent"><span className="text-muted">{typeLabel(t)}</span><span className="tabular">{d.by_type[t]}</span></Link>
            ))}
            {!Object.keys(d.by_type).length && <span className="text-muted col-span-2">No devices in inventory.</span>}
          </div>
        </Panel>
        <Panel title="IPAM utilization">
          {ip.subnets ? (
            <>
              <div className="flex items-end justify-between mb-1">
                <span className="text-[22px] font-semibold tabular">{fmtPct(ip.total_capacity ? (100 * (ip.used + ip.reserved)) / ip.total_capacity : 0)}</span>
                <span className="text-muted text-[12px]">{ip.used + ip.reserved} of {ip.total_capacity.toLocaleString()}</span>
              </div>
              <Meter value={ip.total_capacity ? (100 * (ip.used + ip.reserved)) / ip.total_capacity : 0} />
              <KV cols={1} items={[['Online', ip.online], ['Used (online + offline)', ip.used], ['Reserved', ip.reserved], ['Available', ip.available ?? 'not verified']]} />
            </>
          ) : <Empty title="No subnets">Auto-detect or add subnets in IPAM.</Empty>}
        </Panel>
        <Panel title="Monitoring host resources" subtitle={`Scope: ${data.system.scope}`}>
          <div className="space-y-2.5">
            {[['CPU', data.system.cpu_pct], ['Memory', data.system.mem_pct], ['Disk (fullest)', data.system.disk_pct], ['Swap', data.system.swap_pct]].map(([l, v]) => (
              <div key={l as string}>
                <div className="flex justify-between text-[12px] mb-1"><span className="text-muted">{l}</span><span className="tabular">{fmtPct(v as number)}</span></div>
                <Meter value={v as number} />
              </div>
            ))}
          </div>
          {sysSeries[0]?.data.length > 1 && <div className="mt-2"><TimeChart series={sysSeries} height={90} zoom={false} yFormat={fmtPctAxis} yMin={0} yMax={100} legend={false} bare /></div>}
        </Panel>
        <Panel title="Monitoring host">
          <KV cols={1} items={[
            ['Hostname', data.host.hostname], ['IP', <span className="mono">{data.host.ip ?? '—'}</span>], ['Interface', data.host.interface],
            ['Subnet', <span className="mono">{data.host.subnet ?? '—'}</span>], ['Gateway', <span className="mono">{data.host.gateway ?? '—'}</span>],
            ['DNS', (data.host.dns_servers ?? []).join(', ') || '—'], ['OS', data.host.os], ['Uptime', fmtDuration(data.host.uptime_s)],
          ]} />
        </Panel>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-3">
        <Panel title="Open alerts" actions={<Link className="text-accent text-[12px]" to="/alerts">View all</Link>} bodyClass="">
          {data.open_alerts.items.length ? (
            <ul className="divide-y divide-line">
              {data.open_alerts.items.map((a: D) => (
                <li key={a.id} className="px-3 py-2 flex gap-2 items-start">
                  <Badge status={a.severity} />
                  <div className="min-w-0"><div className="truncate">{a.title}</div><div className="text-[11.5px] text-muted">{fmtAgo(a.last_triggered)} · {a.status}</div></div>
                </li>
              ))}
            </ul>
          ) : <Empty title="No open alerts" />}
        </Panel>
        <Panel title="Recent outages" actions={<Link className="text-accent text-[12px]" to="/heartbeat">Heartbeat</Link>} bodyClass="">
          {data.recent_outages.length ? (
            <ul className="divide-y divide-line">
              {data.recent_outages.map((o: D, i: number) => (
                <li key={i} className="px-3 py-2 flex items-center gap-2">
                  <Badge status={o.end ? 'resolved' : 'offline'} label={o.end ? 'Recovered' : 'Ongoing'} />
                  <Link to={`/devices/${o.device_id}`} className="truncate hover:text-accent flex-1">{o.device} <span className="text-muted mono">{o.ip}</span></Link>
                  <span className="text-[12px] text-muted tabular whitespace-nowrap">{fmtDuration(o.duration_s)} · {fmtAgo(o.start)}</span>
                </li>
              ))}
            </ul>
          ) : <Empty title="No outages recorded" />}
        </Panel>
        <Panel title="Recent events" actions={<Link className="text-accent text-[12px]" to="/events">Timeline</Link>} bodyClass="">
          {data.recent_events.length ? (
            <ul className="divide-y divide-line max-h-[300px] overflow-y-auto">
              {data.recent_events.map((e: D) => (
                <li key={e.id} className="px-3 py-1.5 flex gap-2 text-[12.5px]">
                  <span className="mt-1.5"><span className="block w-1.5 h-1.5 rounded-full" style={{ background: statusColor(e.severity) }} /></span>
                  <div className="min-w-0 flex-1"><div className="truncate" title={e.message}>{e.message}</div><div className="text-[11px] text-faint">{fmtTime(e.ts)}</div></div>
                </li>
              ))}
            </ul>
          ) : <Empty title="No events yet" />}
        </Panel>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
        <Panel title="Recently discovered" actions={<Link className="text-accent text-[12px]" to="/ipam/discovery">Discovery</Link>} bodyClass="">
          {data.recent_discoveries.length ? (
            <table className="dt"><thead><tr><th>IP</th><th>Hostname</th><th>Vendor</th><th>First seen</th><th>Status</th></tr></thead><tbody>
              {data.recent_discoveries.map((r: D) => (
                <tr key={r.ip}><td className="mono">{r.ip}</td><td>{r.hostname ?? '—'}</td><td className="truncate max-w-[180px]">{r.vendor ?? '—'}</td><td>{fmtAgo(r.first_seen)}</td><td><Badge status={r.status} /></td></tr>
              ))}
            </tbody></table>
          ) : <Empty title="Nothing discovered yet">Run a discovery scan from IPAM.</Empty>}
        </Panel>
        <Panel title="Interface status" actions={<Link className="text-accent text-[12px]" to="/bandwidth">Bandwidth</Link>}>
          {data.interfaces.down.length ? (
            <ul className="space-y-1">{data.interfaces.down.map((i: D) => (
              <li key={i.id} className="flex items-center gap-2"><Badge status={i.status} /><Link to={`/interfaces/${i.id}`} className="hover:text-accent">{i.name}</Link><span className="text-muted text-[12px]">{i.source === 'host' ? 'monitoring host' : 'SNMP'}</span></li>
            ))}</ul>
          ) : <div className="text-muted">{data.interfaces.monitored ? `All ${data.interfaces.monitored} monitored interfaces are up.` : 'No monitored interfaces yet.'}</div>}
        </Panel>
      </div>
    </div>
  )
}
