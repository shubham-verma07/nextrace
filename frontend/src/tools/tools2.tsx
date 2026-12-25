import { Square } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { TimeChart } from '../components/charts'
import { Badge, DataTable, ErrorBox, Field, KV, Mono, Note, Panel, Stat, StatGrid } from '../components/ui'
import { post, stream } from '../lib/api'
import { fmtMs, fmtPct, fmtTime } from '../lib/format'
import { ToolForm, useRunner } from './tools'

/* eslint-disable @typescript-eslint/no-explicit-any */
type R = any

const fam = (v: string) => v || null

/** Continuous ping over an NDJSON stream; the chart updates per reply. */
export function LivePing({ initial = '', compact = false, autoStart = false }: { initial?: string; compact?: boolean; autoStart?: boolean }) {
  const [f, setF] = useState({ target: initial, count: 60, interval_s: 1, timeout_s: 2, size: '', family: '' })
  const [pts, setPts] = useState<{ t: number; seq: number; rtt: number | null }[]>([])
  const [sum, setSum] = useState<R>(null)
  const [err, setErr] = useState<string | null>(null)
  const [running, setRunning] = useState(false)
  const ctl = useRef<{ abort: () => void } | null>(null)
  const start = () => {
    setPts([]); setSum(null); setErr(null); setRunning(true)
    const s = stream('/api/diagnostics/ping/stream', { target: f.target.trim(), count: Number(f.count), interval_s: Number(f.interval_s), timeout_s: Number(f.timeout_s), size: f.size === '' ? null : Number(f.size), family: fam(f.family) }, (o: R) => {
      if (o.type === 'reply') setPts((p) => [...p, { t: Date.now(), seq: o.seq, rtt: o.rtt_ms }])
      else if (o.type === 'timeout') setPts((p) => [...p, { t: Date.now(), seq: o.seq, rtt: null }])
      else if (o.type === 'summary') setSum(o)
      else if (o.type === 'error') setErr(o.message ?? 'Ping failed')
    })
    ctl.current = s
    s.done.catch((e) => setErr((e as Error).message)).finally(() => { setRunning(false); ctl.current = null; window.dispatchEvent(new Event('nextrace-diag-run')) })
  }
  useEffect(() => { if (autoStart && initial) start(); return () => ctl.current?.abort() }, []) // eslint-disable-line react-hooks/exhaustive-deps
  const ok = pts.filter((p) => p.rtt !== null).map((p) => p.rtt as number)
  const lost = pts.length - ok.length
  const avg = ok.length ? ok.reduce((a, b) => a + b, 0) / ok.length : null
  const jit = ok.length > 1 ? ok.slice(1).reduce((a, v, i) => a + Math.abs(v - ok[i]), 0) / (ok.length - 1) : null
  return (
    <Panel title="Continuous ping" subtitle={compact ? undefined : 'Streams each reply as it arrives. Stop at any time; the run is recorded in the diagnostic history.'}>
      <form className="flex flex-wrap items-end gap-2" onSubmit={(e) => { e.preventDefault(); if (running) ctl.current?.abort(); else start() }}>
        {!compact && <Field label="Host or IP"><input className="inp w-60 mono" value={f.target} onChange={(e) => setF({ ...f, target: e.target.value })} placeholder="192.168.1.1" /></Field>}
        <Field label="Count"><input className="inp w-20" type="number" min={1} max={3600} value={f.count} onChange={(e) => setF({ ...f, count: Number(e.target.value) })} /></Field>
        <Field label="Interval (s)"><input className="inp w-20" type="number" step="0.2" min={0.2} value={f.interval_s} onChange={(e) => setF({ ...f, interval_s: Number(e.target.value) })} /></Field>
        {!compact && <>
          <Field label="Timeout (s)"><input className="inp w-20" type="number" step="0.5" value={f.timeout_s} onChange={(e) => setF({ ...f, timeout_s: Number(e.target.value) })} /></Field>
          <Field label="Size"><input className="inp w-20" type="number" placeholder="56" value={f.size} onChange={(e) => setF({ ...f, size: e.target.value })} /></Field>
          <Field label="IP version"><select className="inp" value={f.family} onChange={(e) => setF({ ...f, family: e.target.value })}><option value="">Auto</option><option value="4">IPv4</option><option value="6">IPv6</option></select></Field>
        </>}
        <button className={`btn ${running ? 'btn-danger' : 'btn-primary'}`} type="submit" disabled={!f.target.trim()}>{running ? <><Square size={12} />Stop</> : 'Start'}</button>
      </form>
      <ErrorBox error={err} />
      {(pts.length > 0 || sum) && (
        <div className="mt-3 space-y-3">
          <StatGrid cols="grid-cols-3 sm:grid-cols-6">
            <Stat label="Replies" value={`${ok.length} / ${pts.length}`} />
            <Stat label="Loss" value={fmtPct(pts.length ? (100 * lost) / pts.length : null, 1)} tone={lost ? 'var(--warn)' : undefined} />
            <Stat label="Last" value={fmtMs(pts[pts.length - 1]?.rtt, 2)} />
            <Stat label="Avg" value={fmtMs(avg, 2)} />
            <Stat label="Min / Max" value={<span className="text-[14px]">{ok.length ? `${Math.min(...ok).toFixed(2)} / ${Math.max(...ok).toFixed(2)}` : '—'}</span>} sub="ms" />
            <Stat label="Jitter" value={fmtMs(jit, 2)} />
          </StatGrid>
          <TimeChart height={200} zoom={false} yFormat={(v) => `${v} ms`} series={[{ name: 'RTT', data: pts.map((p) => [p.t, p.rtt]), color: '--s1' }]}
            markers={pts.filter((p) => p.rtt === null).map((p) => ({ ts: p.t, kind: 'outage' as const, label: `seq ${p.seq} lost` }))} />
          {sum && <div className="text-[12px] text-muted">Finished: {sum.received}/{sum.sent} replies, {fmtPct(sum.loss_pct, 1)} loss, TTL {sum.ttl ?? '—'}{sum.errors?.length ? ` · ${sum.errors.join(', ')}` : ''}</div>}
        </div>
      )}
    </Panel>
  )
}

export function MtrTool({ initial = '' }: { initial?: string }) {
  const [f, setF] = useState({ target: initial, cycles: 10, interval_s: 1, max_hops: 30, family: '' })
  const [d, setD] = useState<R>(null)
  const [err, setErr] = useState<string | null>(null)
  const [running, setRunning] = useState(false)
  const ctl = useRef<{ abort: () => void } | null>(null)
  useEffect(() => () => ctl.current?.abort(), [])
  const start = () => {
    setD(null); setErr(null); setRunning(true)
    const s = stream('/api/diagnostics/mtr', { target: f.target.trim(), cycles: Number(f.cycles), interval_s: Number(f.interval_s), max_hops: Number(f.max_hops), family: fam(f.family) }, (o: R) => {
      if (o.type === 'error') setErr(o.message ?? 'MTR failed'); else if (o.hops) setD(o)
    })
    ctl.current = s
    s.done.catch((e) => setErr((e as Error).message)).finally(() => { setRunning(false); window.dispatchEvent(new Event('nextrace-diag-run')) })
  }
  return (
    <Panel title="MTR route analysis" subtitle="Repeated per-hop probing: loss and latency for every router on the path. Uses mtr when installed, otherwise traceroute plus ICMP to each hop.">
      <form className="flex flex-wrap items-end gap-2" onSubmit={(e) => { e.preventDefault(); if (running) ctl.current?.abort(); else start() }}>
        <Field label="Host or IP"><input className="inp w-60 mono" value={f.target} onChange={(e) => setF({ ...f, target: e.target.value })} /></Field>
        <Field label="Cycles"><input className="inp w-20" type="number" min={1} value={f.cycles} onChange={(e) => setF({ ...f, cycles: Number(e.target.value) })} /></Field>
        <Field label="Interval (s)"><input className="inp w-20" type="number" min={0.5} step="0.5" value={f.interval_s} onChange={(e) => setF({ ...f, interval_s: Number(e.target.value) })} /></Field>
        <Field label="Max hops"><input className="inp w-20" type="number" value={f.max_hops} onChange={(e) => setF({ ...f, max_hops: Number(e.target.value) })} /></Field>
        <Field label="IP version"><select className="inp" value={f.family} onChange={(e) => setF({ ...f, family: e.target.value })}><option value="">Auto</option><option value="4">IPv4</option><option value="6">IPv6</option></select></Field>
        <button className={`btn ${running ? 'btn-danger' : 'btn-primary'}`} type="submit" disabled={!f.target.trim()}>{running ? <><Square size={12} />Stop</> : 'Start'}</button>
      </form>
      <ErrorBox error={err} />
      {d && (
        <div className="mt-3">
          <div className="text-[12px] text-muted mb-2">Cycle {d.cycle}{running ? ' · running' : ' · finished'} · mode {d.mode === 'mtr' ? 'mtr (TTL-limited probes)' : 'traceroute + ICMP per hop'}</div>
          <DataTable rows={d.hops} rowKey={(h: R) => h.hop} columns={[
            { key: 'hop', label: 'Hop', className: 'tabular' },
            { key: 'ip', label: 'Host', render: (h: R) => h.ip ? <span><Mono>{h.ip}</Mono>{h.hostname && <span className="text-muted ml-1">{h.hostname}</span>}</span> : <span className="text-faint">no reply (*)</span> },
            { key: 'loss_pct', label: 'Loss', className: 'tabular', render: (h: R) => <span style={{ color: h.loss_pct > 0 ? 'var(--warn)' : undefined }}>{fmtPct(h.loss_pct, 1)}</span> },
            { key: 'sent', label: 'Sent', className: 'tabular' },
            { key: 'last_ms', label: 'Last', className: 'tabular', render: (h: R) => fmtMs(h.last_ms, 2) },
            { key: 'avg_ms', label: 'Avg', className: 'tabular', render: (h: R) => fmtMs(h.avg_ms, 2) },
            { key: 'best_ms', label: 'Best', className: 'tabular', render: (h: R) => fmtMs(h.best_ms, 2) },
            { key: 'worst_ms', label: 'Worst', className: 'tabular', render: (h: R) => fmtMs(h.worst_ms, 2) },
            { key: 'stdev_ms', label: 'StDev', className: 'tabular', render: (h: R) => fmtMs(h.stdev_ms, 2) },
          ]} />
          <div className="text-[11.5px] text-faint mt-2">Loss at an intermediate hop that does not continue to later hops usually means that router rate-limits ICMP replies, not that traffic is dropped.</div>
        </div>
      )}
    </Panel>
  )
}

export function MtuTool({ initial = '' }: { initial?: string }) {
  const [f, setF] = useState({ target: initial, max_mtu: 1500, family: '' })
  const r = useRunner()
  const x = r.res
  return (
    <Panel title="Path MTU test" subtitle="Binary search with Don't Fragment pings to find the largest packet that crosses the path unfragmented.">
      <ToolForm onSubmit={() => r.run(() => post('/api/diagnostics/mtu', { target: f.target.trim(), max_mtu: Number(f.max_mtu), family: fam(f.family) }))} busy={r.busy} disabled={!f.target.trim()} label="Test">
        <Field label="Host or IP"><input className="inp w-60 mono" value={f.target} onChange={(e) => setF({ ...f, target: e.target.value })} /></Field>
        <Field label="Upper bound"><input className="inp w-24" type="number" min={576} max={9216} value={f.max_mtu} onChange={(e) => setF({ ...f, max_mtu: Number(e.target.value) })} /></Field>
        <Field label="IP version"><select className="inp" value={f.family} onChange={(e) => setF({ ...f, family: e.target.value })}><option value="">Auto</option><option value="4">IPv4</option><option value="6">IPv6</option></select></Field>
      </ToolForm>
      <ErrorBox error={r.err} />
      {x && (
        <div className="mt-3 space-y-3">
          <StatGrid cols="grid-cols-2 sm:grid-cols-4">
            <Stat label="Path MTU" value={x.path_mtu ?? '—'} sub="bytes incl. IP header" tone={x.path_mtu && x.path_mtu < 1500 ? 'var(--warn)' : undefined} />
            <Stat label="Max ICMP payload" value={x.max_payload ?? '—'} sub={`+${x.overhead} header bytes`} />
            <Stat label="Probes" value={x.probes?.length} /><Stat label="Duration" value={fmtMs(x.duration_ms, 0)} />
          </StatGrid>
          {x.diagnosis && <Note tone={x.path_mtu && x.path_mtu < 1500 ? 'warn' : 'info'}>{x.diagnosis}</Note>}
          <DataTable rows={x.probes ?? []} rowKey={(_: R, i: number) => i} maxHeight={280} columns={[
            { key: 'size', label: 'Packet size', className: 'tabular' }, { key: 'payload', label: 'Payload', className: 'tabular' },
            { key: 'ok', label: 'Result', render: (p: R) => <Badge status={p.ok ? 'ok' : 'failed'} label={p.ok ? 'passed' : 'blocked'} /> },
            { key: 'error', label: 'Detail', render: (p: R) => p.error ?? (p.hint_mtu ? `next-hop MTU ${p.hint_mtu}` : '—') },
          ]} />
        </div>
      )}
    </Panel>
  )
}

export function HttpTool({ initial = '' }: { initial?: string }) {
  const [f, setF] = useState({ url: initial ? (initial.includes('://') ? initial : `http://${initial}/`) : '', method: 'GET', verify_tls: true, max_redirects: 10 })
  const r = useRunner()
  const x = r.res
  return (
    <Panel title="HTTP / HTTPS check" subtitle="Requests the URL, follows redirects one by one (each hop is validated against the diagnostics policy) and reports status, timing, headers and TLS.">
      <ToolForm onSubmit={() => r.run(() => post('/api/diagnostics/http', { url: f.url.trim(), method: f.method, verify_tls: f.verify_tls, max_redirects: Number(f.max_redirects) }))} busy={r.busy} disabled={!f.url.trim()} label="Request">
        <Field label="URL"><input className="inp w-80 mono" value={f.url} onChange={(e) => setF({ ...f, url: e.target.value })} placeholder="https://intranet.lan/health" /></Field>
        <Field label="Method"><select className="inp" value={f.method} onChange={(e) => setF({ ...f, method: e.target.value })}><option>GET</option><option>HEAD</option></select></Field>
        <Field label="Redirects"><input className="inp w-20" type="number" min={0} max={20} value={f.max_redirects} onChange={(e) => setF({ ...f, max_redirects: Number(e.target.value) })} /></Field>
        <label className="flex items-center gap-1.5 text-[12.5px] pb-2"><input type="checkbox" checked={f.verify_tls} onChange={(e) => setF({ ...f, verify_tls: e.target.checked })} />Verify certificate</label>
      </ToolForm>
      <ErrorBox error={r.err} />
      {x && (
        <div className="mt-3 space-y-3">
          {x.error && <ErrorBox error={x.error} />}
          <StatGrid cols="grid-cols-2 sm:grid-cols-5">
            <Stat label="Status" value={x.status ?? '—'} sub={x.reason} tone={x.status >= 500 ? 'var(--crit)' : x.status >= 400 ? 'var(--warn)' : x.status ? 'var(--ok)' : undefined} />
            <Stat label="Response" value={fmtMs(x.response_ms, 1)} sub="final request" />
            <Stat label="Total" value={fmtMs(x.total_ms, 1)} sub={`${x.redirect_count ?? 0} redirect(s)`} />
            <Stat label="Size" value={x.content_length ?? '—'} sub={x.content_type} />
            <Stat label="Protocol" value={<span className="text-[14px]">{x.http_version ?? '—'}</span>} sub={x.tls?.protocol} />
          </StatGrid>
          {x.title && <div className="text-[12.5px]"><span className="text-muted">Page title:</span> {x.title}</div>}
          {x.redirects?.length > 1 && (
            <div><div className="lbl">Redirect chain</div>
              <ol className="text-[12px] space-y-0.5 list-decimal ml-5">{x.redirects.map((h: R, i: number) => <li key={i}><Badge status={h.status < 400 ? 'ok' : 'warning'} label={String(h.status)} /> <span className="mono">{h.url}</span> <span className="text-faint">{fmtMs(h.response_ms, 1)}</span></li>)}</ol>
            </div>
          )}
          {x.tls && <TlsSummary t={x.tls} />}
          {x.headers && <details><summary className="cursor-pointer text-muted text-[12px]">Response headers ({Object.keys(x.headers).length})</summary>
            <KV cols={1} items={Object.entries(x.headers).map(([k, v]) => [k, <span className="mono text-[11.5px]">{String(v)}</span>])} /></details>}
        </div>
      )}
    </Panel>
  )
}

function TlsSummary({ t }: { t: R }) {
  const c = t.certificate ?? t
  return (
    <KV cols={2} items={[
      ['Certificate', <Badge status={t.status === 'valid' ? 'ok' : t.status === 'expired' ? 'critical' : t.status === 'untrusted' ? 'warning' : t.verified === false ? 'warning' : 'ok'} label={t.status ?? (t.verified ? 'valid' : 'not verified')} />],
      ['Verification', t.verify_error ?? (t.verified ? 'trusted chain' : '—')],
      ['Subject', c.subject], ['Issuer', c.issuer], ['Valid until', c.not_after ? `${fmtTime(c.not_after, false)} (${Math.floor(c.days_left)} days)` : '—'],
      ['Names (SAN)', (c.san ?? []).join(', ') || '—'], ['Protocol / cipher', [t.protocol, t.cipher].filter(Boolean).join(' · ') || '—'],
      ['Chain length', t.chain_length ?? '—'], ['Hostname match', t.hostname_match === undefined ? '—' : t.hostname_match ? 'yes' : <span className="text-crit">no</span>],
      ['Self-signed', c.self_signed ? 'yes' : 'no'],
    ]} />
  )
}

export function TlsTool({ initial = '' }: { initial?: string }) {
  const [f, setF] = useState({ host: initial, port: 443, server_name: '' })
  const r = useRunner()
  const x = r.res
  return (
    <Panel title="SSL / TLS certificate check" subtitle="Performs a verified and an unverified handshake so self-signed or expired certificates are still shown with the reason they fail.">
      <ToolForm onSubmit={() => r.run(() => post('/api/diagnostics/tls', { host: f.host.trim(), port: Number(f.port), server_name: f.server_name.trim() || null }))} busy={r.busy} disabled={!f.host.trim()} label="Check">
        <Field label="Host"><input className="inp w-60 mono" value={f.host} onChange={(e) => setF({ ...f, host: e.target.value })} /></Field>
        <Field label="Port"><input className="inp w-20" type="number" value={f.port} onChange={(e) => setF({ ...f, port: Number(e.target.value) })} /></Field>
        <Field label="Server name (SNI)" hint="optional"><input className="inp w-48 mono" value={f.server_name} onChange={(e) => setF({ ...f, server_name: e.target.value })} /></Field>
      </ToolForm>
      <ErrorBox error={r.err} />
      {x && <div className="mt-3 space-y-2">{x.error && <ErrorBox error={x.error} />}{x.connected && <><div className="text-[12px] text-muted">Handshake {fmtMs(x.handshake_ms, 1)} with <Mono>{x.resolved_ip}:{x.port}</Mono></div><TlsSummary t={x} /></>}</div>}
    </Panel>
  )
}

export function SshTool({ initial = '' }: { initial?: string }) {
  const [f, setF] = useState({ host: initial, port: 22 })
  const r = useRunner()
  const x = r.res
  return (
    <Panel title="SSH availability" subtitle="Connects and reads the server's identification banner. No login is attempted and no credentials are sent.">
      <ToolForm onSubmit={() => r.run(() => post('/api/diagnostics/ssh', { host: f.host.trim(), port: Number(f.port) }))} busy={r.busy} disabled={!f.host.trim()} label="Check">
        <Field label="Host"><input className="inp w-60 mono" value={f.host} onChange={(e) => setF({ ...f, host: e.target.value })} /></Field>
        <Field label="Port"><input className="inp w-20" type="number" value={f.port} onChange={(e) => setF({ ...f, port: Number(e.target.value) })} /></Field>
      </ToolForm>
      <ErrorBox error={r.err} />
      {x && <div className="mt-3 space-y-2">
        <Badge status={x.status === 'ssh' ? 'ok' : x.reachable ? 'warning' : 'failed'} label={x.status === 'ssh' ? 'SSH server answering' : x.reachable ? 'Port open, no SSH banner' : 'Unreachable'} />
        {x.error && <ErrorBox error={x.error} />}
        <KV cols={2} items={[['Banner', <span className="mono">{x.banner}</span>], ['Protocol', x.protocol_version], ['Software', x.software], ['Comments', x.comments], ['Connect', fmtMs(x.connect_ms, 2)], ['Banner after', fmtMs(x.banner_ms, 2)]]} />
      </div>}
    </Panel>
  )
}

export function WolTool({ initial = '' }: { initial?: string }) {
  const [f, setF] = useState({ mac: initial, broadcast: '255.255.255.255', port: 9 })
  const r = useRunner()
  return (
    <Panel title="Wake-on-LAN" subtitle="Sends a magic packet (UDP 7 or 9) to the limited broadcast or a local/IPAM subnet's broadcast address. Each send is audited.">
      <ToolForm onSubmit={() => r.run(() => post('/api/diagnostics/wol', { mac: f.mac.trim(), broadcast: f.broadcast.trim(), port: Number(f.port) }))} busy={r.busy} disabled={!f.mac.trim()} label="Send">
        <Field label="MAC address"><input className="inp w-48 mono" value={f.mac} onChange={(e) => setF({ ...f, mac: e.target.value })} placeholder="aa:bb:cc:dd:ee:ff" /></Field>
        <Field label="Broadcast"><input className="inp w-40 mono" value={f.broadcast} onChange={(e) => setF({ ...f, broadcast: e.target.value })} /></Field>
        <Field label="Port"><select className="inp" value={f.port} onChange={(e) => setF({ ...f, port: Number(e.target.value) })}><option value={9}>9</option><option value={7}>7</option></select></Field>
      </ToolForm>
      <ErrorBox error={r.err} />
      {r.res && <Note>Magic packet sent to <Mono>{r.res.broadcast}:{r.res.port}</Mono> for <Mono>{r.res.mac}</Mono>. The device only wakes if WoL is enabled in its firmware and the packet can reach its segment (routers do not forward broadcasts).</Note>}
    </Panel>
  )
}

export function DnsCompareTool({ initial = '' }: { initial?: string }) {
  const [f, setF] = useState({ name: initial, type: 'A', servers: '' })
  const r = useRunner()
  const m = useRunner()
  const x = r.res
  return (
    <div className="space-y-3">
      <Panel title="Compare DNS servers" subtitle="Asks each server the same question and highlights differing answers and response times.">
        <ToolForm onSubmit={() => r.run(() => post('/api/diagnostics/dns/compare', { name: f.name.trim(), type: f.type, servers: f.servers.split(/[\s,]+/).filter(Boolean) }))} busy={r.busy} disabled={!f.name.trim() || !f.servers.trim()} label="Compare">
          <Field label="Name"><input className="inp w-56 mono" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} placeholder="intranet.lan" /></Field>
          <Field label="Type"><select className="inp" value={f.type} onChange={(e) => setF({ ...f, type: e.target.value })}>{['A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT', 'SOA', 'PTR'].map((t) => <option key={t}>{t}</option>)}</select></Field>
          <Field label="Servers" hint="up to 8, comma separated"><input className="inp w-72 mono" value={f.servers} onChange={(e) => setF({ ...f, servers: e.target.value })} placeholder="192.168.1.1, 1.1.1.1" /></Field>
        </ToolForm>
        <ErrorBox error={r.err} />
        {x && (
          <div className="mt-3">
            <div className="mb-2"><Badge status={x.consistent ? 'ok' : 'warning'} label={x.consistent ? 'All servers agree' : `${x.distinct_answers} different answers`} />{x.fastest && <span className="ml-2 text-[12px] text-muted">fastest: <Mono>{x.fastest}</Mono></span>}</div>
            <DataTable rows={x.results} rowKey={(r: R) => r.server} columns={[
              { key: 'server', label: 'Server', render: (r: R) => <Mono>{r.server}</Mono> }, { key: 'status', label: 'Status', render: (r: R) => <Badge status={r.status === 'NOERROR' ? 'ok' : r.status === 'NXDOMAIN' ? 'info' : 'failed'} label={r.status} /> },
              { key: 'response_ms', label: 'Time', className: 'tabular', render: (r: R) => fmtMs(r.response_ms, 1) },
              { key: 'records', label: 'Answer', render: (r: R) => <span className="mono text-[12px]">{(r.records ?? []).map((x: R) => x.value).join(', ') || '—'}</span> },
              { key: 'ttl', label: 'TTL', className: 'tabular', render: (r: R) => r.ttl ?? '—' },
            ]} />
          </div>
        )}
      </Panel>
      <Panel title="All record types" subtitle="A, AAAA, CNAME, MX, NS, TXT and SOA in one go; an IP address is looked up in reverse (PTR).">
        <ToolForm onSubmit={() => m.run(() => post('/api/diagnostics/dns/multi', { name: f.name.trim() }))} busy={m.busy} disabled={!f.name.trim()} label="Look up">
          <Field label="Name or IP"><input className="inp w-56 mono" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></Field>
        </ToolForm>
        <ErrorBox error={m.err} />
        {m.res && <DataTable rows={m.res.results} rowKey={(r: R) => r.type} columns={[
          { key: 'type', label: 'Type' }, { key: 'status', label: 'Status', render: (r: R) => <Badge status={r.status === 'NOERROR' ? 'ok' : r.status === 'NOANSWER' || r.status === 'NXDOMAIN' ? 'info' : 'failed'} label={r.status} /> },
          { key: 'records', label: 'Records', render: (r: R) => <span className="mono text-[12px] whitespace-pre-wrap">{(r.records ?? []).map((x: R) => x.value).join('\n') || '—'}</span> },
          { key: 'response_ms', label: 'Time', className: 'tabular', render: (r: R) => fmtMs(r.response_ms, 1) },
        ]} />}
      </Panel>
    </div>
  )
}
