import { ShieldAlert, Wifi } from 'lucide-react'
import { useState } from 'react'
import { Badge, DataTable, Empty, ErrorBox, KV, Loading, Mono, Note, Panel } from '../../components/ui'
import { useApi } from '../../lib/hooks'

/* eslint-disable @typescript-eslint/no-explicit-any */
type R = any

export function WifiInfo() {
  const d = useApi<R>('/api/wifi', undefined, { interval: 15000 })
  if (!d.data) return d.error ? <ErrorBox error={d.error} onRetry={d.reload} /> : <Loading />
  const x = d.data
  return (
    <div className="space-y-3">
      <Note>Read-only: NexTrace reads the current link from sysfs, /proc/net/wireless, <span className="mono">iw dev … link</span> and NetworkManager when present. It never scans for, joins or changes networks. Tools available: iw {x.tools.iw ? 'yes' : 'no'}, nmcli {x.tools.nmcli ? 'yes' : 'no'}.</Note>
      {x.notes.map((n: string) => <Note key={n} tone="warn">{n}</Note>)}
      {!x.available && <Panel><Empty title="No Wi-Fi on the monitoring host">This host connects over wired interfaces only, or the container cannot see wireless devices (needs host networking).</Empty></Panel>}
      {x.interfaces.map((i: R) => (
        <Panel key={i.interface} title={<span className="flex items-center gap-2"><Wifi size={14} />{i.interface} <Badge status={i.connected ? 'ok' : 'unknown'} label={i.connected ? 'connected' : i.status} /></span>}>
          <KV cols={2} items={[
            ['SSID', i.ssid], ['BSSID (access point)', <Mono>{i.bssid}</Mono>], ['Signal', i.signal_dbm !== undefined ? `${i.signal_dbm} dBm` : i.signal_pct !== undefined ? `${i.signal_pct}%` : '—'],
            ['Noise', i.noise_dbm !== undefined ? `${i.noise_dbm} dBm` : '—'], ['Link quality', i.link_quality ?? '—'], ['Band / channel', [i.band, i.channel ? `ch ${i.channel}` : null].filter(Boolean).join(' · ') || '—'],
            ['Frequency', i.freq_mhz ? `${i.freq_mhz} MHz` : '—'], ['Link speed', i.tx_bitrate ?? i.rate ?? '—'], ['RX bitrate', i.rx_bitrate], ['Security', i.security],
            ['Mode', i.type], ['TX power', i.txpower], ['MAC', <Mono>{i.mac}</Mono>],
          ]} />
          {i.iw_error && <div className="text-[12px] text-muted mt-2">iw: {i.iw_error}</div>}
        </Panel>
      ))}
    </div>
  )
}

export function Listening() {
  const d = useApi<R>('/api/system/listening', undefined, { interval: 30000 })
  const [q, setQ] = useState('')
  const [scope, setScope] = useState('')
  if (!d.data) return d.error ? <ErrorBox error={d.error} onRetry={d.reload} /> : <Loading />
  const rows = d.data.items.filter((r: R) => (!scope || r.scope === scope) && (!q || [r.port, r.protocol, r.service, ...(r.processes ?? []), ...(r.addresses ?? [])].some((v) => String(v ?? '').toLowerCase().includes(q.toLowerCase()))))
  const exposed = d.data.items.filter((r: R) => r.scope !== 'loopback only' && r.risky).length
  return (
    <div className="space-y-3">
      {!d.data.process_info && <Note tone="warn">Process names are unavailable: NexTrace needs to share the host's PID namespace to map sockets to programs. Ports are still listed.</Note>}
      {d.data.note && <Note>{d.data.note}</Note>}
      {exposed > 0 && <Note tone="warn">{exposed} sensitive service{exposed === 1 ? '' : 's'} listen on a non-loopback address. Check that a firewall restricts who can reach them.</Note>}
      <Panel bodyClass="" title={`Listening sockets on the monitoring host (${d.data.items.length})`} subtitle="From the kernel socket tables (/proc/net/tcp, udp and their IPv6 versions); read-only"
        actions={<>
          <select className="inp" value={scope} onChange={(e) => setScope(e.target.value)} aria-label="Scope"><option value="">Any scope</option><option>all interfaces</option><option>specific address</option><option>loopback only</option></select>
          <input className="inp w-52" placeholder="Port, process, address" value={q} onChange={(e) => setQ(e.target.value)} />
        </>}>
        <DataTable rows={rows} rowKey={(r: R) => `${r.protocol}${r.port}`} clientSort maxHeight={640} columns={[
          { key: 'protocol', label: 'Proto', sortable: true }, { key: 'port', label: 'Port', sortable: true, className: 'tabular' },
          { key: 'service', label: 'Service', render: (r: R) => <span className="inline-flex items-center gap-1">{r.risky && <ShieldAlert size={12} className="text-warn" aria-label={r.risky} />}{r.service ?? '—'}</span> },
          { key: 'processes', label: 'Process', render: (r: R) => (r.processes ?? []).join(', ') || <span className="text-faint">unknown</span> },
          { key: 'addresses', label: 'Bound to', render: (r: R) => <span className="mono text-[12px]">{(r.addresses ?? []).join(', ')}</span> },
          { key: 'scope', label: 'Exposure', sortable: true, render: (r: R) => <Badge status={r.scope === 'loopback only' ? 'ok' : r.scope === 'all interfaces' ? 'warning' : 'info'} label={r.scope} /> },
        ]} empty={<Empty title="No listening sockets match" />} />
      </Panel>
    </div>
  )
}
