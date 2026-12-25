import { Copy, Download, KeyRound, Plus, RefreshCw, ShieldOff, Trash2 } from 'lucide-react'
import { useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { can, useAuth } from '../App'
import { Badge, Confirm, DataTable, Empty, ErrorBox, Field, KV, Loading, Modal, Mono, Note, PageHeader, Panel, Stat, StatGrid, Tabs, useToast, type Column } from '../components/ui'
import { del, download, patch, post } from '../lib/api'
import { fmtAgo, fmtBps, fmtBytes, fmtTime } from '../lib/format'
import { useApi } from '../lib/hooks'

/* eslint-disable @typescript-eslint/no-explicit-any */
type R = any

const tokenBadge = (s: string) => <Badge status={s === 'active' ? 'ok' : s === 'used' ? 'info' : 'disabled'} label={s.charAt(0).toUpperCase() + s.slice(1)} />
const agentBadge = (s: string) => <Badge status={s === 'revoked' ? 'disabled' : s} label={s === 'revoked' ? 'Revoked' : undefined} />

function copy(text: string, toast: (m: string, t?: 'ok' | 'error') => void) {
  navigator.clipboard?.writeText(text).then(() => toast('Copied'), () => toast('Copy failed: select and copy manually', 'error'))
}

function AgentList() {
  const nav = useNavigate()
  const [state, setState] = useState('')
  const [platform, setPlatform] = useState('')
  const list = useApi<R[]>('/api/agents', { state: state || undefined, platform: platform || undefined }, { interval: 15000 })
  const cols: Column<R>[] = [
    { key: 'hostname', label: 'Hostname', sortable: true, render: (r) => <span className="font-medium">{r.hostname}</span> },
    { key: 'state', label: 'Status', sortable: true, render: (r) => agentBadge(r.state) },
    { key: 'platform', label: 'OS', sortable: true, render: (r) => <span>{r.os_name ?? r.platform} {r.os_version ?? ''}</span> },
    { key: 'primary_ip', label: 'IP', render: (r) => <Mono>{r.primary_ip ?? '—'}</Mono> },
    { key: 'primary_mac', label: 'MAC', render: (r) => <Mono>{r.primary_mac ?? '—'}</Mono> },
    { key: 'agent_version', label: 'Version', sortable: true },
    { key: 'last_heartbeat', label: 'Last heartbeat', sortable: true, render: (r) => fmtAgo(r.last_heartbeat) },
    { key: 'last_metrics_at', label: 'Last metrics', sortable: true, render: (r) => fmtAgo(r.last_metrics_at) },
    { key: 'app_collector', label: 'App capture', render: (r) => r.health?.app_collector ?? '—' },
    { key: 'device_id', label: 'Device', render: (r) => r.device_id ? <Link className="link" to={`/devices/${r.device_id}`} onClick={(e) => e.stopPropagation()}>#{r.device_id}</Link> : '—' },
  ]
  return (
    <Panel title="Agents" actions={
      <div className="flex gap-2">
        <select className="inp" value={state} onChange={(e) => setState(e.target.value)} aria-label="Filter by status">
          <option value="">All statuses</option>{['online', 'offline', 'pending', 'revoked'].map((s) => <option key={s} value={s}>{s}</option>)}
        </select>
        <select className="inp" value={platform} onChange={(e) => setPlatform(e.target.value)} aria-label="Filter by platform">
          <option value="">All platforms</option><option value="windows">Windows</option><option value="linux">Linux</option>
        </select>
      </div>} bodyClass="">
      {list.loading && !list.data ? <Loading /> : !list.data ? <ErrorBox error={list.error} onRetry={list.reload} /> :
        <DataTable columns={cols} rows={list.data} rowKey={(r) => r.id} clientSort onRowClick={(r) => nav(`/agents/${r.id}`)}
          empty={<Empty title="No agents enrolled">Create an enrollment token, then install the agent on a Windows or Linux endpoint.</Empty>} />}
    </Panel>
  )
}

function Tokens() {
  const toast = useToast()
  const { user } = useAuth()
  const admin = can(user, 'admin')
  const tokens = useApi<R[]>(admin ? '/api/agents/tokens' : null)
  const [creating, setCreating] = useState(false)
  const [form, setForm] = useState({ label: '', ttl_hours: 24, max_uses: 1 })
  const [shown, setShown] = useState<R | null>(null)
  if (!admin) return <Note>Only administrators can view and create enrollment tokens.</Note>
  const create = async () => {
    try { setShown(await post('/api/agents/tokens', form)); setCreating(false); tokens.reload() } catch (e) { toast((e as Error).message, 'error') }
  }
  const revoke = async (id: number) => { try { await del(`/api/agents/tokens/${id}`); tokens.reload(); toast('Token revoked') } catch (e) { toast((e as Error).message, 'error') } }
  const cols: Column<R>[] = [
    { key: 'prefix', label: 'Token', render: (r) => <Mono>{r.prefix}…</Mono> },
    { key: 'label', label: 'Label' },
    { key: 'state', label: 'State', render: (r) => tokenBadge(r.state) },
    { key: 'uses', label: 'Uses', render: (r) => `${r.uses} / ${r.max_uses}` },
    { key: 'expires_at', label: 'Expires', render: (r) => fmtTime(r.expires_at, false) },
    { key: 'created_by', label: 'Created by' },
    { key: 'created_at', label: 'Created', render: (r) => fmtAgo(r.created_at) },
    { key: 'x', label: '', render: (r) => r.state === 'active' ? <button className="btn btn-sm" onClick={() => revoke(r.id)}>Revoke</button> : null },
  ]
  return (
    <Panel title="Enrollment tokens" subtitle="Tokens are single-use by default, expire, and are stored only as hashes." bodyClass=""
      actions={<button className="btn btn-sm btn-primary" onClick={() => setCreating(true)}><Plus size={13} /> New token</button>}>
      {tokens.loading && !tokens.data ? <Loading /> : !tokens.data ? <ErrorBox error={tokens.error} onRetry={tokens.reload} /> :
        <DataTable columns={cols} rows={tokens.data} rowKey={(r) => r.id} empty={<Empty title="No tokens yet" />} />}
      {creating && (
        <Modal title="New enrollment token" onClose={() => setCreating(false)}
          footer={<><button className="btn" onClick={() => setCreating(false)}>Cancel</button><button className="btn btn-primary" onClick={create}>Create</button></>}>
          <div className="space-y-3">
            <Field label="Label" hint="For example the site or batch of machines"><input className="inp w-full" value={form.label} onChange={(e) => setForm({ ...form, label: e.target.value })} /></Field>
            <div className="grid grid-cols-2 gap-3">
              <Field label="Valid for (hours)"><input type="number" min={1} max={720} className="inp w-full" value={form.ttl_hours} onChange={(e) => setForm({ ...form, ttl_hours: Number(e.target.value) })} /></Field>
              <Field label="Maximum enrollments" hint="Use more than 1 only for a bulk rollout"><input type="number" min={1} max={500} className="inp w-full" value={form.max_uses} onChange={(e) => setForm({ ...form, max_uses: Number(e.target.value) })} /></Field>
            </div>
          </div>
        </Modal>
      )}
      {shown && (
        <Modal title="Enrollment token created" onClose={() => setShown(null)} footer={<button className="btn btn-primary" onClick={() => setShown(null)}>I have copied it</button>}>
          <Note tone="warn">{shown.note}</Note>
          <div className="mt-3 flex items-center gap-2">
            <code className="flex-1 break-all rounded bg-panel2 p-2 text-[12.5px]">{shown.token}</code>
            <button className="btn btn-sm" onClick={() => copy(shown.token, toast)} aria-label="Copy token"><Copy size={13} /></button>
          </div>
          <div className="mt-2 text-[12px] text-muted">Valid until {fmtTime(shown.expires_at)} · {shown.max_uses} enrollment{shown.max_uses === 1 ? '' : 's'}</div>
        </Modal>
      )}
    </Panel>
  )
}

function Installers() {
  const rel = useApi<R>('/api/agents/releases')
  const server = `${window.location.protocol}//${window.location.host}`
  return (
    <div className="space-y-3">
      <Panel title="Installers and update packages" bodyClass="">
        {rel.loading && !rel.data ? <Loading /> : !rel.data ? <ErrorBox error={rel.error} onRetry={rel.reload} /> : rel.data.files.length === 0 ?
          <Empty title="No installers published">Build the MSI/DEB (see docs/ENDPOINT_AGENT.md) and copy them to <Mono>{rel.data.directory}</Mono>.</Empty> :
          <DataTable rows={rel.data.files} rowKey={(r: R) => r.name} columns={[
            { key: 'name', label: 'File', render: (r: R) => <Mono>{r.name}</Mono> },
            { key: 'release', label: 'Release' },
            { key: 'size', label: 'Size', render: (r: R) => fmtBytes(r.size) },
            { key: 'modified', label: 'Modified', render: (r: R) => fmtTime(r.modified, false) },
            { key: 'x', label: '', render: (r: R) => <button className="btn btn-sm" onClick={() => download(`/api/agents/releases/${encodeURIComponent(r.name)}`)}><Download size={13} /> Download</button> },
          ]} />}
        {rel.data?.manifests?.length > 0 && (
          <div className="p-3 text-[12.5px] text-muted border-t border-line">Update manifests: {rel.data.manifests.map((m: R) => `${m.version} (${m.signed ? 'signed' : 'UNSIGNED, agents will refuse it'})`).join(', ')}</div>
        )}
      </Panel>
      <Panel title="Install">
        <div className="space-y-3 text-[13px]">
          <div>
            <div className="font-medium mb-1">Windows (run as Administrator)</div>
            <pre className="rounded bg-panel2 p-2 overflow-x-auto text-[12px]">{`msiexec /i NexTraceAgentSetup-x64.msi /qn SERVER_URL="${server}" ENROLLMENT_TOKEN="ntenr_..."`}</pre>
          </div>
          <div>
            <div className="font-medium mb-1">Debian / Ubuntu</div>
            <pre className="rounded bg-panel2 p-2 overflow-x-auto text-[12px]">{`sudo apt install ./nextrace-agent_1.0.0_amd64.deb
sudo nextrace-agent enroll --server ${server} --token ntenr_...
sudo systemctl enable --now nextrace-agent`}</pre>
          </div>
          <Note>Agents connect outbound over HTTPS only. If NexTrace uses a private CA, add <Mono>--ca-file</Mono> (or the MSI property <Mono>CA_FILE</Mono>), or pin the certificate with <Mono>--pin-sha256</Mono>. The agent collects interface counters, routes, and per-process byte counts. It never collects browser history, keystrokes, screenshots or file contents.</Note>
        </div>
      </Panel>
    </div>
  )
}

function Diagnostics() {
  const sum = useApi<R>('/api/agents/summary', undefined, { interval: 15000 })
  const flows = useApi<R>('/api/flows/status')
  if (!sum.data) return sum.loading ? <Loading /> : <ErrorBox error={sum.error} onRetry={sum.reload} />
  const s = sum.data
  return (
    <Panel title="Ingestion health">
      <KV items={[
        ['Last heartbeat received', fmtAgo(s.last_heartbeat)],
        ['Last metrics received', fmtAgo(s.last_metrics)],
        ['HTTPS required for agents', s.require_https ? 'Yes' : 'No (only for testing)'],
        ['Signed updates', s.updates_enabled ? `Enabled · target ${s.target_version || 'latest signed'}` : 'Disabled'],
        ['Agent versions', Object.entries(s.versions).map(([v, n]) => `${v}: ${n}`).join(', ') || '—'],
        ['Flow collector', flows.data?.health?.state ?? flows.data?.health ?? '—'],
      ]} />
    </Panel>
  )
}

export function AgentDetail() {
  const { id } = useParams()
  const nav = useNavigate()
  const toast = useToast()
  const { user } = useAuth()
  const admin = can(user, 'admin')
  const a = useApi<R>(`/api/agents/${id}`, undefined, { interval: 15000 })
  const [confirm, setConfirm] = useState<'revoke' | 'delete' | null>(null)
  const [linkId, setLinkId] = useState('')
  if (a.loading && !a.data) return <Loading />
  if (!a.data) return <ErrorBox error={a.error} onRetry={a.reload} />
  const d = a.data
  const act = async (fn: () => Promise<unknown>, msg: string) => { try { await fn(); toast(msg); a.reload() } catch (e) { toast((e as Error).message, 'error') } }
  return (
    <div className="space-y-3">
      <PageHeader title={<span className="flex items-center gap-2">{d.hostname} {agentBadge(d.state)}</span>}
        subtitle={<Link className="link" to="/agents">← Endpoint Agents</Link>}
        actions={admin && <>
          {d.status === 'active' && <button className="btn btn-sm" onClick={() => act(() => post(`/api/agents/${d.id}/rotate`), 'Rotation requested')}><KeyRound size={13} /> Rotate credential</button>}
          {d.status === 'active' && <button className="btn btn-sm" onClick={() => setConfirm('revoke')}><ShieldOff size={13} /> Revoke</button>}
          {d.status === 'revoked' && <button className="btn btn-sm" onClick={() => setConfirm('delete')}><Trash2 size={13} /> Delete</button>}
        </>} />
      {d.pending_rotation && <Note>Credential rotation is pending: the agent rotates at its next heartbeat.</Note>}
      <div className="grid gap-3 lg:grid-cols-2">
        <Panel title="Agent">
          <KV items={[
            ['Agent ID', <Mono key="u">{d.uuid}</Mono>], ['Platform', `${d.os_name ?? d.platform} ${d.os_version ?? ''}`],
            ['Architecture', d.arch ?? '—'], ['Version', d.agent_version ?? '—'],
            ['Primary IP', <Mono key="i">{d.primary_ip ?? '—'}</Mono>], ['Primary MAC', <Mono key="m">{d.primary_mac ?? '—'}</Mono>],
            ['App capture', d.health?.app_collector ?? '—'], ['Enrolled', fmtTime(d.enrolled_at)],
            ['Last heartbeat', fmtAgo(d.last_heartbeat)], ['Last metrics', fmtAgo(d.last_metrics_at)],
            ['Last source address', <Mono key="s">{d.last_source_ip ?? '—'}</Mono>], ['Credential issued', fmtAgo(d.credential_issued_at)],
            ['Buffered on agent', d.health ? `${d.health.buffer_batches ?? 0} batches (${fmtBytes(d.health.buffer_bytes)}), ${d.health.buffer_dropped ?? 0} dropped` : '—'],
            ['Agent CPU / memory', d.health ? `${d.health.cpu_pct ?? '—'}% · ${fmtBytes(d.health.rss_bytes)}` : '—'],
            ['Uploads ok / failed', d.health ? `${d.health.uploads_ok ?? 0} / ${d.health.uploads_failed ?? 0}` : '—'],
            ['Samples rejected', d.health?.samples_rejected ?? '—'],
            ['Device Inventory', d.device_id ? <Link key="d" className="link" to={`/devices/${d.device_id}`}>Device #{d.device_id}</Link> : 'Not linked'],
          ]} />
          {admin && d.status === 'active' && (
            <div className="mt-3 flex items-end gap-2">
              <Field label="Link to device ID" hint="Use when automatic MAC matching was ambiguous"><input className="inp w-28" value={linkId} onChange={(e) => setLinkId(e.target.value)} /></Field>
              <button className="btn btn-sm" disabled={!linkId} onClick={() => act(() => patch(`/api/agents/${d.id}`, { device_id: Number(linkId) }), 'Linked')}>Link</button>
              {d.device_id && <button className="btn btn-sm" onClick={() => act(() => patch(`/api/agents/${d.id}`, { device_id: null }), 'Unlinked')}>Unlink</button>}
            </div>
          )}
        </Panel>
        <Panel title="Effective configuration" subtitle="Global settings with this agent's overrides applied">
          <KV items={Object.entries(d.config).filter(([k]) => k !== 'hash').map(([k, v]) => [k, Array.isArray(v) ? (v.join(', ') || '—') : String(v)])} />
          <div className="mt-2 text-[12px] text-muted">Config hash <Mono>{d.config.hash}</Mono>{d.health?.last_error ? <> · last agent error: {d.health.last_error}</> : null}</div>
        </Panel>
      </div>
      <Panel title="Interfaces" bodyClass="">
        <DataTable rows={d.interfaces} rowKey={(r: R) => r.name} columns={[
          { key: 'name', label: 'Interface', render: (r: R) => <span>{r.name}{r.is_default_route ? <span className="ml-1 text-[11px] text-muted">(default route)</span> : null}</span> },
          { key: 'if_type', label: 'Type' },
          { key: 'counted', label: 'Counted in totals', render: (r: R) => r.counted ? 'Yes' : 'No' },
          { key: 'state', label: 'State', render: (r: R) => <Badge status={r.state} /> },
          { key: 'speed_mbps', label: 'Speed', render: (r: R) => r.speed_mbps ? `${r.speed_mbps} Mbps` : '—' },
          { key: 'mac', label: 'MAC', render: (r: R) => <Mono>{r.mac ?? '—'}</Mono> },
          { key: 'addresses', label: 'Addresses', render: (r: R) => <Mono>{(r.addresses ?? []).join(', ') || '—'}</Mono> },
          { key: 'rx', label: 'Download', render: (r: R) => r.rate ? fmtBps(r.rate.rx_bps) : '—' },
          { key: 'tx', label: 'Upload', render: (r: R) => r.rate ? fmtBps(r.rate.tx_bps) : '—' },
        ]} />
      </Panel>
      <Panel title="Events" bodyClass="">
        <DataTable rows={d.events} rowKey={(r: R) => r.id} maxHeight={360} columns={[
          { key: 'ts', label: 'Time', render: (r: R) => fmtTime(r.ts) },
          { key: 'kind', label: 'Event' },
          { key: 'message', label: 'Details' },
          { key: 'actor', label: 'By' },
        ]} empty={<Empty title="No events" />} />
      </Panel>
      <div className="text-[12.5px]"><Link className="link" to={`/bandwidth?tab=devices&agent=${d.id}`}>Open this endpoint's bandwidth →</Link></div>
      {confirm === 'revoke' && <Confirm title="Revoke agent" danger confirmLabel="Revoke" message={<>The agent's credential stops working immediately and the agent shuts itself down. Its history is kept. To bring the machine back, enroll it again with a new token.</>}
        onConfirm={() => act(() => post(`/api/agents/${d.id}/revoke`, {}), 'Agent revoked')} onClose={() => setConfirm(null)} />}
      {confirm === 'delete' && <Confirm title="Delete agent" danger confirmLabel="Delete" message="The agent record is removed. Its telemetry ages out through retention."
        onConfirm={async () => { await del(`/api/agents/${d.id}`); toast('Agent deleted'); nav('/agents') }} onClose={() => setConfirm(null)} />}
    </div>
  )
}

export default function Agents() {
  const { id } = useParams()
  const [tab, setTab] = useState('agents')
  const sum = useApi<R>('/api/agents/summary', undefined, { interval: 15000 })
  if (id) return <AgentDetail />
  const s = sum.data
  return (
    <div className="space-y-3">
      <PageHeader title="Endpoint Agents" subtitle="Lightweight Windows and Linux agents that measure each endpoint's own traffic, classify it as Internet, LAN or VPN from the routing table, and attribute it to applications."
        actions={<button className="btn btn-sm" onClick={() => sum.reload()}><RefreshCw size={13} /> Refresh</button>} />
      {s && (
        <StatGrid cols="grid-cols-2 sm:grid-cols-4 lg:grid-cols-8">
          <Stat label="Enrolled" value={s.total} />
          <Stat label="Online" value={s.online} tone="var(--ok)" />
          <Stat label="Offline" value={s.offline} tone={s.offline ? 'var(--crit)' : undefined} />
          <Stat label="Pending" value={s.pending} />
          <Stat label="Revoked" value={s.revoked} />
          <Stat label="Windows" value={s.windows} />
          <Stat label="Linux" value={s.linux} />
          <Stat label="Last metrics" value={fmtAgo(s.last_metrics)} />
        </StatGrid>
      )}
      <Tabs value={tab} onChange={setTab} tabs={[{ id: 'agents', label: 'Agents' }, { id: 'tokens', label: 'Enrollment tokens' }, { id: 'installers', label: 'Installers' }, { id: 'diagnostics', label: 'Diagnostics' }]} />
      {tab === 'agents' && <AgentList />}
      {tab === 'tokens' && <Tokens />}
      {tab === 'installers' && <Installers />}
      {tab === 'diagnostics' && <Diagnostics />}
    </div>
  )
}
