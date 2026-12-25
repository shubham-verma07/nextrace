import { GraphChart } from 'echarts/charts'
import { LegendComponent, TooltipComponent } from 'echarts/components'
import * as echarts from 'echarts/core'
import { CanvasRenderer } from 'echarts/renderers'
import { CheckCircle2, Download, GitBranch, Image as ImageIcon, Link2, Maximize2, RefreshCw, Search, Trash2, X } from 'lucide-react'
import { useEffect, useMemo, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { can, useAuth } from '../App'
import { cssVar, SERIES_VARS, useThemeKey } from '../components/charts'
import { Badge, Empty, ErrorBox, KV, Loading, Modal, Mono, Note, PageHeader, Panel, Stat, StatGrid, useToast } from '../components/ui'
import { del, patch, post } from '../lib/api'
import { downloadBlob, fmtAgo, fmtMs, fmtTime, typeLabel } from '../lib/format'
import { useApi, useLocalState } from '../lib/hooks'

echarts.use([GraphChart, TooltipComponent, LegendComponent, CanvasRenderer])

/* eslint-disable @typescript-eslint/no-explicit-any */
type R = any

const TYPE_SYMBOL: Record<string, string> = {
  router: 'diamond', gateway: 'diamond', firewall: 'diamond', switch: 'rect', managed_switch: 'rect', access_point: 'triangle',
  server: 'roundRect', linux_server: 'roundRect', windows_server: 'roundRect', docker_host: 'roundRect', nas: 'roundRect', virtual_machine: 'roundRect',
}
const infra = (t: string) => ['router', 'gateway', 'firewall', 'switch', 'managed_switch'].includes(t)
const STATUS_VAR: Record<string, string> = { online: '--ok', warning: '--warn', offline: '--crit', unknown: '--off', disabled: '--off', inventory_only: '--info' }

/** Layered layout: Internet -> gateway -> switches -> endpoints, following links outward from the Internet node. */
function treePositions(nodes: R[], links: R[]): Record<string, [number, number]> {
  const adj: Record<string, string[]> = {}
  for (const l of links) { (adj[l.source] ??= []).push(l.target); (adj[l.target] ??= []).push(l.source) }
  // root order: the Internet node, then gateways, routers, switches, then the best-connected node of each remaining component
  const rank = (n: R) => (n.kind === 'internet' ? 0 : n.is_gateway ? 1 : n.type === 'router' ? 2 : String(n.type ?? '').includes('switch') ? 3 : 4)
  const candidates = [...nodes].sort((x, y) => rank(x) - rank(y) || (adj[y.id]?.length ?? 0) - (adj[x.id]?.length ?? 0) || String(x.id).localeCompare(String(y.id)))
  const level: Record<string, number> = {}
  const order: string[] = []
  for (const r of candidates) {
    if (level[r.id] !== undefined || !(adj[r.id]?.length)) continue
    level[r.id] = 0; const q = [r.id]
    while (q.length) { const c = q.shift()!; order.push(c); for (const n of adj[c] ?? []) if (level[n] === undefined) { level[n] = level[c] + 1; q.push(n) } }
  }
  const maxL = Math.max(0, ...Object.values(level))
  for (const n of nodes) if (level[n.id] === undefined) { level[n.id] = maxL + 1; order.push(n.id) }  // unlinked nodes go to the bottom row
  const rows: Record<number, string[]> = {}
  for (const id of order) (rows[level[id]] ??= []).push(id)  // BFS order keeps children under their parent
  const pos: Record<string, [number, number]> = {}
  const per = 12, gap = 160
  const width = Math.min(Math.max(...Object.values(rows).map((r) => r.length), 1), per) * gap
  let y = 0
  for (const lv of Object.keys(rows).map(Number).sort((x, z) => x - z)) {
    const ids = rows[lv]
    ids.forEach((id, i) => {
      const row = Math.floor(i / per), inRow = Math.min(per, ids.length - row * per), col = i % per
      pos[id] = [width / 2 + (col - (inRow - 1) / 2) * gap, y + row * 80]
    })
    y += (Math.ceil(ids.length / per) - 1) * 80 + 140
  }
  return pos
}

function linkLabel(l: R) {
  const ev = l.evidence ?? {}
  if (l.kind === 'fdb' || l.kind === 'fdb_shared') return `${ev.switch_port ?? l.a_port ?? ''}${ev.macs_on_port ? ` · ${ev.macs_on_port} MAC${ev.macs_on_port > 1 ? 's' : ''}` : ''}`
  return [l.a_port, l.b_port].filter(Boolean).join(' ↔ ')
}

export default function Topology() {
  const { user } = useAuth()
  const toast = useToast()
  const theme = useThemeKey()
  const [unmanaged, setUnmanaged] = useLocalState('nt-topo-unmanaged', true)
  const t = useApi<R>('/api/topology', { include_unmanaged: unmanaged }, { interval: 60000 })
  const [groupBy, setGroupBy] = useLocalState<'subnet' | 'vlan' | 'type'>('nt-topo-group', 'subnet')
  const [showInferred, setShowInferred] = useLocalState('nt-topo-inferred', true)
  const [layout, setLayout] = useLocalState<'tree' | 'force'>('nt-topo-layout', 'tree')
  const [picker, setPicker] = useState<R | null>(null)
  const [status, setStatus] = useState('')
  const [type, setType] = useState('')
  const [subnet, setSubnet] = useState('')
  const [q, setQ] = useState('')
  const [sel, setSel] = useState<{ kind: 'node' | 'link'; id: string } | null>(null)
  const [busy, setBusy] = useState(false)
  const el = useRef<HTMLDivElement>(null)
  const chart = useRef<echarts.ECharts | null>(null)

  const data = t.data
  const view = useMemo(() => {
    if (!data) return null
    const nodes = (data.nodes as R[]).filter((n) => (!status || n.status === status) && (!type || n.type === type) && (!subnet || n.subnet === subnet))
    const ids = new Set(nodes.map((n) => n.id))
    const links = (data.links as R[]).filter((l) => ids.has(l.source) && ids.has(l.target) && (showInferred || l.confidence === 'confirmed'))
    const groupOf = (n: R) => (groupBy === 'vlan' ? (n.vlan ? `VLAN ${n.vlan}` : 'No VLAN') : groupBy === 'type' ? typeLabel(n.type) : n.subnet ?? (n.kind === 'external' ? 'External (LLDP/CDP)' : 'Other'))
    const groups = [...new Set(nodes.map(groupOf))].sort()
    const pos = layout === 'tree' ? treePositions(nodes, links) : null
    return { nodes, links, groups, groupOf, pos }
  }, [data, status, type, subnet, showInferred, groupBy, layout])

  const ql = q.trim().toLowerCase()
  const matches = useMemo(() => !view || !ql ? [] : view.nodes.filter((n) => [n.name, n.ip, n.mac, n.vendor].some((v) => v && String(v).toLowerCase().includes(ql))).map((n) => n.id), [view, ql])

  // the chart element only exists once data has loaded, so the instance is created lazily
  const ensureChart = () => {
    if (chart.current || !el.current) return chart.current
    const c = echarts.init(el.current, undefined, { renderer: 'canvas' })
    chart.current = c
    const ro = new ResizeObserver(() => c.resize())
    ro.observe(el.current)
    c.on('click', (p: R) => {
      if (p.dataType === 'node') setSel({ kind: 'node', id: p.data.id })
      else if (p.dataType === 'edge') setSel({ kind: 'link', id: String(p.data.linkId) })
    })
    ;(c as R).__ro = ro
    return c
  }
  useEffect(() => () => { const c = chart.current as R; c?.__ro?.disconnect(); c?.dispose(); chart.current = null }, [])

  useEffect(() => {
    const c = view ? ensureChart() : null
    if (!c || !view) return
    const text = cssVar('--text'), muted = cssVar('--muted'), line = cssVar('--line'), panel = cssVar('--panel')
    const palette = SERIES_VARS.map(cssVar)
    const mset = new Set(matches)
    c.setOption({
      backgroundColor: 'transparent',
      tooltip: {
        backgroundColor: cssVar('--panel-2'), borderColor: line, textStyle: { color: text, fontSize: 12 },
        formatter: (p: R) => p.dataType === 'node'
          ? `<b>${p.data.raw.name}</b><br/>${p.data.raw.ip ?? (p.data.raw.kind === 'device' ? 'no IP' : '')}${p.data.raw.mac ? `<br/>${p.data.raw.mac}` : ''}${p.data.raw.vendor ? `<br/>${p.data.raw.vendor}` : ''}<br/>${typeLabel(p.data.raw.type)} · ${p.data.raw.status === 'inventory_only' ? 'inventory only' : p.data.raw.status}`
          : `${p.data.raw.confidence === 'confirmed' ? 'Confirmed' : 'Inferred'} · ${(data.legend?.[p.data.raw.kind] ?? p.data.raw.kind)}${linkLabel(p.data.raw) ? `<br/>${linkLabel(p.data.raw)}` : ''}`,
      },
      legend: { type: 'scroll', bottom: 0, textStyle: { color: muted }, data: view.groups, pageTextStyle: { color: muted } },
      animationDurationUpdate: 300,
      series: [{
        type: 'graph', layout: view.pos ? 'none' : 'force', roam: true, draggable: true, zoom: 1,
        force: { repulsion: view.nodes.length > 80 ? 160 : 260, edgeLength: [60, 140], gravity: 0.08, friction: 0.2 },
        categories: view.groups.map((g, i) => ({ name: g, itemStyle: { color: palette[i % palette.length] } })),
        label: { show: view.nodes.length <= 120, position: 'bottom', color: text, fontSize: 11, formatter: (p: R) => p.data.raw.name },
        emphasis: { focus: 'adjacency', lineStyle: { width: 3 } },
        edgeSymbol: ['none', 'none'],
        data: view.nodes.map((n) => {
          const hit = mset.size === 0 || mset.has(n.id)
          const isHost = n.kind === 'host' || n.is_local
          const p = view.pos?.[n.id]
          return {
            id: n.id, name: n.id, raw: n, category: view.groups.indexOf(view.groupOf(n)), ...(p ? { x: p[0], y: p[1] } : {}),
            symbol: n.kind === 'internet' ? 'emptyCircle' : n.kind === 'external' ? 'circle' : isHost ? 'pin' : TYPE_SYMBOL[n.type] ?? 'circle',
            symbolSize: n.kind === 'internet' ? 34 : isHost ? 30 : infra(n.type) || n.is_gateway ? 26 : n.kind === 'external' ? 14 : 16,
            itemStyle: {
              borderColor: cssVar(STATUS_VAR[n.status] ?? '--off'), borderWidth: n.kind === 'external' ? 1 : 3,
              opacity: hit ? 1 : 0.15, ...(n.kind === 'external' ? { color: panel } : {}),
            },
            label: { opacity: hit ? 1 : 0.2, fontWeight: mset.has(n.id) ? 'bold' : 'normal' },
          }
        }),
        links: view.links.map((l) => ({
          source: l.source, target: l.target, linkId: l.id, raw: l,
          lineStyle: { color: l.confidence === 'confirmed' ? text : muted, width: l.confidence === 'confirmed' ? 2 : 1.2,
            type: l.confidence === 'confirmed' ? 'solid' : 'dashed', opacity: mset.size ? 0.25 : 0.75, curveness: 0.05 },
        })),
      }],
    }, { notMerge: true })
  }, [view, matches, theme, data]) // eslint-disable-line react-hooks/exhaustive-deps

  const fit = () => chart.current?.dispatchAction({ type: 'restore' })
  useEffect(() => {
    if (matches.length === 1 && chart.current) chart.current.dispatchAction({ type: 'highlight', seriesIndex: 0, name: matches[0] })
  }, [matches])

  const exportPng = () => {
    const url = chart.current?.getDataURL({ type: 'png', pixelRatio: 2, backgroundColor: cssVar('--panel') })
    if (!url) return
    const a = document.createElement('a'); a.href = url; a.download = `nextrace-topology-${new Date().toISOString().slice(0, 10)}.png`; a.click()
  }
  const exportJson = () => downloadBlob(`nextrace-topology-${new Date().toISOString().slice(0, 10)}.json`, JSON.stringify({ exported_at: new Date().toISOString(), nodes: view?.nodes, links: view?.links, legend: data?.legend }, null, 2))
  const reloadAll = () => { t.reload() }
  const verifyLink = async (l: R) => {
    try { await patch(`/api/topology/links/${l.evidence.link_id}`, { verified: !l.evidence.verified }); toast(l.evidence.verified ? 'Marked unverified' : 'Marked physically verified'); reloadAll() } catch (e) { toast((e as Error).message, 'error') }
  }
  const removeLink = async (l: R) => {
    try { await del(`/api/topology/links/${l.evidence.link_id}`); toast('Link removed'); setSel(null); reloadAll() } catch (e) { toast((e as Error).message, 'error') }
  }
  const rebuild = async () => {
    setBusy(true)
    try { const r: R = await post('/api/topology/rebuild'); toast(`Topology rebuilt: ${r.links ?? 0} links`); t.reload() } catch (e) { toast((e as Error).message, 'error') } finally { setBusy(false) }
  }

  const node = sel?.kind === 'node' ? data?.nodes.find((n: R) => n.id === sel.id) : null
  const link = sel?.kind === 'link' ? data?.links.find((l: R) => String(l.id) === sel.id) : null
  const nodeLinks = node ? ((data?.links ?? []) as R[]).filter((l) => l.source === node.id || l.target === node.id) : []
  const nameOf = (id: string) => data?.nodes.find((n: R) => n.id === id)?.name ?? id
  const types = useMemo(() => [...new Set<string>((data?.nodes ?? []).map((n: R) => n.type))].sort(), [data])

  return (
    <div className="space-y-3">
      <PageHeader title="Network Topology" subtitle="Solid lines are confirmed (LLDP/CDP, single-MAC switch ports, or a link a user physically verified). Dashed lines are inferred: routing, subnet membership, and manual associations such as devices attached to an unmanaged switch. Switch ports are never guessed."
        actions={<>
          <button className="btn" onClick={exportPng}><ImageIcon size={13} />PNG</button>
          <button className="btn" onClick={exportJson}><Download size={13} />JSON</button>
          {can(user, 'operator') && <button className="btn" disabled={busy} onClick={rebuild}><RefreshCw size={13} className={busy ? 'animate-spin' : ''} />Rebuild now</button>}
        </>} />
      <ErrorBox error={t.error} onRetry={t.reload} />
      {!data ? <Loading /> : (
        <>
          <StatGrid cols="grid-cols-2 sm:grid-cols-5">
            <Stat label="Nodes" value={view?.nodes.length} sub={`${data.nodes.length} total`} />
            <Stat label="Confirmed links" value={data.stats.confirmed} sub="LLDP, CDP, single-MAC switch port" />
            <Stat label="Inferred links" value={data.stats.inferred} sub={`incl. ${data.stats.manual ?? 0} manual · route, subnet`} />
            <Stat label="SNMP-polled devices" value={data.stats.snmp_devices} sub="sources of layer-2 evidence" />
            <Stat label="Last built" value={<span className="text-[14px]">{fmtAgo(data.built_at)}</span>} sub={fmtTime(data.built_at)} />
          </StatGrid>
          {data.stats.confirmed === 0 && (
            <Note tone="warn">No confirmed physical links yet. Confirmed links need SNMP access to switches or routers that expose LLDP, CDP or bridge forwarding tables. An unmanaged switch exposes none of these: select it and use <b>Attach devices</b> to place endpoints behind it (drawn dashed), or select devices in Device Inventory and choose <b>Attach to switch</b>.</Note>
          )}
          <div className="grid grid-cols-1 xl:grid-cols-[1fr_320px] gap-3">
            <Panel bodyClass="" title={<div className="flex flex-wrap items-center gap-2 font-normal">
              <div className="relative"><Search size={13} className="absolute left-2 top-2 text-faint" /><input className="inp pl-7 w-52" placeholder="Find name, IP, MAC, vendor" value={q} onChange={(e) => setQ(e.target.value)} /></div>
              {ql && <span className="text-[12px] text-muted">{matches.length} match{matches.length === 1 ? '' : 'es'}</span>}
              <select className="inp" value={groupBy} onChange={(e) => setGroupBy(e.target.value as 'subnet')} aria-label="Group by"><option value="subnet">Group by subnet</option><option value="vlan">Group by VLAN</option><option value="type">Group by type</option></select>
              <select className="inp" value={subnet} onChange={(e) => setSubnet(e.target.value)} aria-label="Subnet"><option value="">All subnets</option>{data.groups.subnets.map((s: string) => <option key={s}>{s}</option>)}</select>
              <select className="inp" value={type} onChange={(e) => setType(e.target.value)} aria-label="Type"><option value="">All types</option>{types.map((x) => <option key={x} value={x}>{typeLabel(x)}</option>)}</select>
              <select className="inp" value={status} onChange={(e) => setStatus(e.target.value)} aria-label="Status"><option value="">Any status</option>{['online', 'warning', 'offline', 'unknown'].map((x) => <option key={x}>{x}</option>)}</select>
              <select className="inp" value={layout} onChange={(e) => setLayout(e.target.value as 'tree')} aria-label="Layout"><option value="tree">Hierarchy</option><option value="force">Force layout</option></select>
              <label className="flex items-center gap-1 text-[12px]"><input type="checkbox" checked={showInferred} onChange={(e) => setShowInferred(e.target.checked)} />Inferred links</label>
              <label className="flex items-center gap-1 text-[12px]"><input type="checkbox" checked={unmanaged} onChange={(e) => setUnmanaged(e.target.checked)} />Discovered (unmanaged) hosts</label>
            </div>} actions={<button className="btn btn-sm" onClick={fit} title="Reset zoom"><Maximize2 size={12} /></button>}>
              <div className="relative">
                <div ref={el} style={{ height: 'min(72vh, 680px)' }} role="img" aria-label="Network topology graph" />
                {view && view.nodes.length === 0 && <div className="absolute inset-0 flex items-center justify-center"><Empty title="Nothing to draw">Adjust the filters, or run a discovery scan to find hosts.</Empty></div>}
                <div className="absolute top-2 left-2 bg-panel/90 border border-line rounded px-2 py-1.5 text-[11px] text-muted space-y-1 pointer-events-none">
                  <div className="flex items-center gap-2"><svg width="28" height="6"><line x1="0" y1="3" x2="28" y2="3" stroke="var(--text)" strokeWidth="2" /></svg>Confirmed</div>
                  <div className="flex items-center gap-2"><svg width="28" height="6"><line x1="0" y1="3" x2="28" y2="3" stroke="var(--muted)" strokeWidth="1.5" strokeDasharray="4 3" /></svg>Inferred / manual (unverified)</div>
                  <div>Ring colour = status · ◆ router · ■ switch · ▲ AP</div>
                </div>
              </div>
            </Panel>
            <Panel title={node ? node.name : link ? 'Link' : 'Details'} actions={sel && <button className="btn btn-sm" onClick={() => setSel(null)} aria-label="Close details"><X size={12} /></button>}>
              {!sel && <div className="text-muted text-[12.5px]">Click a node or a link to see its details and the evidence behind it. Scroll to zoom, drag the background to pan, drag nodes to rearrange.</div>}
              {node && (
                <div className="space-y-3">
                  <KV cols={1} items={[
                    ['Status', <Badge status={node.status} label={node.status === 'inventory_only' ? 'Inventory Only' : undefined} />],
                    ['IP', node.ip ? <Mono>{node.ip}</Mono> : node.kind === 'device' ? <span className="text-faint">none (unmanaged)</span> : null], ['MAC', <Mono>{node.mac}</Mono>],
                    ...(node.model ? [['Model', node.model] as [string, string]] : []), ...(node.location ? [['Location', node.location] as [string, string]] : []),
                    ...(node.management_mode === 'unmanaged' ? [['Management', 'Unmanaged · monitoring not supported'] as [string, string]] : []),
                    ['Type', `${typeLabel(node.type)}${node.type_confidence ? ` (${node.type_confidence}%)` : ''}`], ['Vendor', node.vendor], ['OS', node.os],
                    ['Subnet', <Mono>{node.subnet}</Mono>], ['VLAN', node.vlan], ['Latency', fmtMs(node.latency_ms)],
                    ['Role', node.kind === 'internet' ? 'Internet (upstream of the gateway)' : node.is_local ? 'NexTrace monitoring host' : node.is_gateway ? 'Default gateway' : node.kind === 'external' ? 'External neighbor' : node.kind === 'address' ? 'Discovered address (not in inventory)' : 'Inventory device'],
                  ]} />
                  {node.addresses && <div className="text-[12px] text-muted">Addresses: <span className="mono">{node.addresses.join(', ')}</span></div>}
                  {node.note && <div className="text-[12px] text-muted">{node.note}</div>}
                  <div>
                    <div className="lbl">Links ({nodeLinks.length})</div>
                    {nodeLinks.length === 0 ? <div className="text-faint text-[12px]">No links. Without SNMP layer-2 data, unmanaged hosts are only linked through their subnet gateway.</div> : (
                      <ul className="space-y-1 text-[12px]">
                        {nodeLinks.map((l) => (
                          <li key={l.id} className="flex items-center justify-between gap-2 border-b border-line/60 pb-1 cursor-pointer hover:text-accent" onClick={() => setSel({ kind: 'link', id: String(l.id) })}>
                            <span className="truncate">{nameOf(l.source === node.id ? l.target : l.source)}</span>
                            <Badge status={l.confidence === 'confirmed' ? 'ok' : 'unknown'} label={`${l.confidence} · ${l.kind}`} />
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                  {node.device_id && can(user, 'operator') && (infra(node.type) || node.type === 'access_point') && (
                    <button className="btn btn-sm w-full justify-center" onClick={() => setPicker(node)}><Link2 size={12} />Attach devices to {node.name}</button>
                  )}
                  {node.device_id && <Link className="btn btn-sm w-full justify-center" to={`/devices/${node.device_id}`}>Open device</Link>}
                  {!node.device_id && node.ip && <Link className="btn btn-sm w-full justify-center" to={`/ipam/addresses?q=${encodeURIComponent(node.ip)}`}>Open in IPAM</Link>}
                </div>
              )}
              {link && (
                <div className="space-y-3">
                  <div className="text-[13px]"><b>{nameOf(link.source)}</b> ↔ <b>{nameOf(link.target)}</b></div>
                  <KV cols={1} items={[
                    ['Confidence', <Badge status={link.confidence === 'confirmed' ? 'ok' : 'unknown'} label={link.confidence} />], ['Evidence type', link.kind],
                    ['Meaning', data.legend?.[link.kind]], ['Local port', link.a_port], ['Remote port', link.b_port],
                    ['First seen', fmtTime(link.first_seen)], ['Last seen', fmtTime(link.last_seen)],
                  ]} />
                  {link.kind === 'manual' && link.evidence?.link_id && can(user, 'operator') && (
                    <div className="flex gap-2">
                      <button className="btn btn-sm flex-1 justify-center" onClick={() => verifyLink(link)}><CheckCircle2 size={12} />{link.evidence.verified ? 'Mark unverified' : 'Mark physically verified'}</button>
                      <button className="btn btn-sm btn-danger" onClick={() => removeLink(link)} aria-label="Remove link"><Trash2 size={12} /></button>
                    </div>
                  )}
                  {link.evidence && Object.keys(link.evidence).length > 0 && (
                    <div><div className="lbl">Raw evidence</div><pre className="mono text-[11px] p-2 bg-panel2 border border-line rounded overflow-auto max-h-56">{JSON.stringify(link.evidence, null, 2)}</pre></div>
                  )}
                </div>
              )}
            </Panel>
          </div>
        </>
      )}
      {picker && <AttachPicker parent={picker} topo={data} onClose={() => setPicker(null)} onDone={() => { setPicker(null); reloadAll() }} />}
    </div>
  )
}

function AttachPicker({ parent, topo, onClose, onDone }: { parent: R; topo: R; onClose: () => void; onDone: () => void }) {
  const toast = useToast()
  const [q, setQ] = useState('')
  const [onlyFree, setOnlyFree] = useState(true)
  const [pick, setPick] = useState<Set<number>>(new Set())
  const [busy, setBusy] = useState(false)
  const attached = new Set<string>(((topo?.links ?? []) as R[]).filter((l) => l.kind === 'manual').map((l) => l.target))
  const mine = new Set<string>(((topo?.links ?? []) as R[]).filter((l) => l.kind === 'manual' && l.source === parent.id).map((l) => l.target))
  const cands = ((topo?.nodes ?? []) as R[]).filter((n) => n.device_id && n.id !== parent.id && !n.is_gateway && !mine.has(n.id)
    && (!onlyFree || !attached.has(n.id)) && (!q || [n.name, n.ip, n.mac, n.vendor].some((v) => v && String(v).toLowerCase().includes(q.toLowerCase()))))
  const save = async () => {
    setBusy(true)
    try { const r: R = await post('/api/topology/links', { parent_id: parent.device_id, child_ids: [...pick] }); toast(`Attached ${r.created.length} device(s) to ${parent.name}`); onDone() } catch (e) { toast((e as Error).message, 'error') } finally { setBusy(false) }
  }
  return (
    <Modal title={`Attach devices to ${parent.name}`} width={640} onClose={onClose}
      footer={<><button className="btn" onClick={onClose}>Cancel</button><button className="btn btn-primary" disabled={!pick.size || busy} onClick={save}><GitBranch size={12} />Attach {pick.size || ''}</button></>}>
      <Note>{parent.management_mode === 'unmanaged' || !parent.ip ? 'This switch is unmanaged: NexTrace cannot see its ports or MAC table. ' : ''}Attached devices are linked to {parent.name} as a <b>manual, unverified</b> relationship (dashed line); no switch port is recorded unless you enter one.</Note>
      <div className="flex gap-2 my-2">
        <div className="relative flex-1"><Search size={13} className="absolute left-2 top-2 text-faint" /><input className="inp pl-7 w-full" placeholder="Filter name, IP, MAC, vendor" value={q} onChange={(e) => setQ(e.target.value)} /></div>
        <label className="flex items-center gap-1 text-[12px]"><input type="checkbox" checked={onlyFree} onChange={(e) => setOnlyFree(e.target.checked)} />Only unattached</label>
        <button className="btn btn-sm" onClick={() => setPick(new Set(cands.map((n) => n.device_id)))}>Select all ({cands.length})</button>
      </div>
      <ul className="max-h-[360px] overflow-y-auto divide-y divide-line border border-line rounded">
        {cands.map((n) => (
          <li key={n.id} className="flex items-center gap-2 px-2 py-1.5 text-[12.5px]">
            <input type="checkbox" checked={pick.has(n.device_id)} onChange={(e) => { const s = new Set(pick); if (e.target.checked) s.add(n.device_id); else s.delete(n.device_id); setPick(s) }} />
            <Badge status={n.status} label=" " /><span className="font-medium truncate">{n.name}</span>
            <span className="mono text-muted">{n.ip}</span><span className="mono text-faint">{n.mac}</span><span className="text-faint truncate">{n.vendor}</span>
          </li>
        ))}
        {!cands.length && <li className="p-3 text-muted text-[12.5px]">No devices to attach. Run a discovery scan first.</li>}
      </ul>
    </Modal>
  )
}
