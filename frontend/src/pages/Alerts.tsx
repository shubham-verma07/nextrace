import { Check, CheckCheck, Pencil, Plus, Send, Trash2 } from 'lucide-react'
import { useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { can, useAuth } from '../App'
import { Badge, Confirm, DataTable, Empty, ErrorBox, Field, KV, Loading, Modal, Mono, Note, PageHeader, Pagination, Panel, Stat, StatGrid, Tabs, useToast } from '../components/ui'
import { del, patch, post } from '../lib/api'
import { fmtAgo, fmtDuration, fmtTime } from '../lib/format'
import { useApi } from '../lib/hooks'

/* eslint-disable @typescript-eslint/no-explicit-any */
type R = any

export default function Alerts() {
  const { tab = 'active' } = useParams()
  const { user } = useAuth()
  const nav = useNavigate()
  const tabs = [{ id: 'active', label: 'Active' }, { id: 'history', label: 'History' }, { id: 'rules', label: 'Rules' },
    ...(can(user, 'admin') ? [{ id: 'channels', label: 'Notification channels' }] : []),
    ...(can(user, 'operator') ? [{ id: 'deliveries', label: 'Delivery history' }] : [])]
  return (
    <div className="space-y-3">
      <PageHeader title="Alerts" subtitle="Deduplicated alerts with cooldowns, acknowledgement and notification delivery tracking" />
      <Tabs tabs={tabs} value={tab} onChange={(t) => nav(`/alerts/${t}`)} />
      {tab === 'active' && <AlertList status="open" />}
      {tab === 'history' && <AlertList status="" />}
      {tab === 'rules' && <Rules />}
      {tab === 'channels' && <Channels />}
      {tab === 'deliveries' && <Deliveries />}
    </div>
  )
}

function AlertList({ status }: { status: string }) {
  const { user } = useAuth()
  const toast = useToast()
  const [page, setPage] = useState(1)
  const [sev, setSev] = useState('')
  const [st, setSt] = useState(status)
  const d = useApi<R>('/api/alerts', { status: st || undefined, severity: sev || undefined, page, page_size: 50 }, { interval: 15000 })
  const counts = useApi<R[]>('/api/alerts/counts', undefined, { interval: 15000 })
  const [act, setAct] = useState<{ a: R; kind: 'acknowledge' | 'resolve' } | null>(null)
  const [view, setView] = useState<R | null>(null)
  const op = can(user, 'operator')
  const c = (s: string) => (counts.data ?? []).filter((x) => x.severity === s).reduce((a, x) => a + x.count, 0)
  return (
    <div className="space-y-3">
      {status === 'open' && <StatGrid cols="grid-cols-2 sm:grid-cols-4">
        <Stat label="Critical" value={c('critical')} tone="var(--crit)" onClick={() => setSev('critical')} /><Stat label="Warning" value={c('warning')} tone="var(--warn)" onClick={() => setSev('warning')} />
        <Stat label="Info" value={c('info')} tone="var(--info)" onClick={() => setSev('info')} />
        <Stat label="Acknowledged" value={(counts.data ?? []).filter((x) => x.status === 'acknowledged').reduce((a, x) => a + x.count, 0)} />
      </StatGrid>}
      <Panel bodyClass="" title={`${d.data?.total ?? 0} alerts`} actions={<div className="flex gap-2">
        {status !== 'open' && <select className="inp" value={st} onChange={(e) => { setSt(e.target.value); setPage(1) }}><option value="">All statuses</option><option value="active">Active</option><option value="acknowledged">Acknowledged</option><option value="resolved">Resolved</option></select>}
        <select className="inp" value={sev} onChange={(e) => { setSev(e.target.value); setPage(1) }}><option value="">All severities</option><option value="critical">Critical</option><option value="warning">Warning</option><option value="info">Info</option></select>
      </div>}>
        <ErrorBox error={d.error} />
        {d.loading && !d.data ? <Loading /> : <DataTable rows={d.data?.items ?? []} rowKey={(a) => a.id} onRowClick={setView} columns={[
          { key: 'severity', label: 'Severity', render: (a) => <Badge status={a.severity} /> },
          { key: 'status', label: 'Status', render: (a) => <Badge status={a.status} /> },
          { key: 'title', label: 'Alert', render: (a) => <div><div className="font-medium">{a.title}</div><div className="text-muted text-[12px]">{a.message}</div></div> },
          { key: 'device_name', label: 'Device', render: (a) => a.device_id ? <Link className="text-accent" onClick={(e) => e.stopPropagation()} to={`/devices/${a.device_id}`}>{a.device_name}</Link> : '—' },
          { key: 'first_triggered', label: 'First', render: (a) => <span title={fmtTime(a.first_triggered)}>{fmtAgo(a.first_triggered)}</span> },
          { key: 'last_triggered', label: 'Last', render: (a) => <span title={fmtTime(a.last_triggered)}>{fmtAgo(a.last_triggered)}</span> },
          { key: 'occurrences', label: 'Count', className: 'tabular' },
          { key: 'a', label: '', render: (a) => op && a.status !== 'resolved' ? (
            <div className="flex gap-1 justify-end" onClick={(e) => e.stopPropagation()}>
              {a.status === 'active' && <button className="btn btn-sm" onClick={() => setAct({ a, kind: 'acknowledge' })}><Check size={12} />Ack</button>}
              <button className="btn btn-sm" onClick={() => setAct({ a, kind: 'resolve' })}><CheckCheck size={12} />Resolve</button>
            </div>) : null },
        ]} empty={<Empty title={status === 'open' ? 'No open alerts' : 'No alerts'} />} />}
        <Pagination page={page} pageSize={50} total={d.data?.total ?? 0} onPage={setPage} />
      </Panel>
      {act && <AckModal {...act} onClose={() => setAct(null)} onDone={() => { setAct(null); d.reload(); counts.reload(); toast(act.kind === 'resolve' ? 'Alert resolved' : 'Alert acknowledged') }} />}
      {view && <AlertView a={view} onClose={() => setView(null)} />}
    </div>
  )
}

function AckModal({ a, kind, onClose, onDone }: { a: R; kind: 'acknowledge' | 'resolve'; onClose: () => void; onDone: () => void }) {
  const [note, setNote] = useState('')
  const [err, setErr] = useState<string | null>(null)
  return (
    <Modal title={kind === 'resolve' ? 'Resolve alert' : 'Acknowledge alert'} onClose={onClose} footer={<><button className="btn" onClick={onClose}>Cancel</button>
      <button className="btn btn-primary" onClick={async () => { try { await post(`/api/alerts/${a.id}/${kind}`, { note: note || null }); onDone() } catch (e) { setErr((e as Error).message) } }}>{kind === 'resolve' ? 'Resolve' : 'Acknowledge'}</button></>}>
      <div className="mb-2 font-medium">{a.title}</div>
      <Field label={kind === 'resolve' ? 'Resolution note (optional)' : 'Note (optional)'}><textarea className="inp w-full h-20" maxLength={500} value={note} onChange={(e) => setNote(e.target.value)} /></Field>
      {kind === 'resolve' && <Note>If the condition is still present, the alert will be raised again by the next check (cooldown rules prevent repeated notifications).</Note>}
      <ErrorBox error={err} />
    </Modal>
  )
}

function AlertView({ a, onClose }: { a: R; onClose: () => void }) {
  const dl = useApi<R>('/api/alerts/deliveries', { alert_id: a.id })
  return (
    <Modal title={a.title} onClose={onClose} width={680}>
      <KV cols={2} items={[['Type', <Mono>{a.type}</Mono>], ['Severity', <Badge status={a.severity} />], ['Status', <Badge status={a.status} />], ['Occurrences', a.occurrences],
        ['First triggered', fmtTime(a.first_triggered)], ['Last triggered', fmtTime(a.last_triggered)], ['Acknowledged', a.acknowledged_at ? `${a.acknowledged_by} · ${fmtTime(a.acknowledged_at)}` : '—'],
        ['Resolved', a.resolved_at ? `${a.resolved_by} · ${fmtTime(a.resolved_at)}` : '—'], ['Open for', fmtDuration(((a.resolved_at ? new Date(a.resolved_at).getTime() : Date.now()) - new Date(a.first_triggered).getTime()) / 1000)], ['Last notified', fmtTime(a.last_notified_at)]]} />
      <div className="mt-2 text-[13px]">{a.message}</div>
      {a.details && <pre className="mono mt-3 p-2 bg-panel2 border border-line rounded overflow-auto max-h-48">{JSON.stringify(a.details, null, 2)}</pre>}
      <div className="lbl mt-3 mb-1">Notifications</div>
      <DataTable rows={dl.data?.items ?? []} rowKey={(x) => x.id} columns={[{ key: 'ts', label: 'Time', render: (x) => fmtTime(x.ts) }, { key: 'channel_name', label: 'Channel' }, { key: 'kind', label: 'Kind' }, { key: 'status', label: 'Status', render: (x) => <Badge status={x.status} /> }, { key: 'attempts', label: 'Attempts' }, { key: 'error', label: 'Error', render: (x) => x.error ?? '—' }]} empty={<Empty title="No notifications for this alert" />} />
    </Modal>
  )
}

const THRESHOLD_UNITS: Record<string, string> = {
  high_latency: 'ms', packet_loss: '%', high_cpu: '%', high_memory: '%', high_disk: '%', high_swap: '%', high_bandwidth: '% utilization',
  interface_errors: 'errors / interval', interface_drops: 'drops / interval', traffic_spike: '× baseline', disk_io_anomaly: '× baseline',
}

function Rules() {
  const { user } = useAuth()
  const toast = useToast()
  const d = useApi<R[]>('/api/alerts/rules')
  const ch = useApi<R[]>(can(user, 'admin') ? '/api/alerts/channels' : null)
  const [edit, setEdit] = useState<R | null>(null)
  const admin = can(user, 'admin')
  return (
    <Panel bodyClass="" title="Alert rules" subtitle="Device-level latency and loss thresholds override these defaults where set">
      <ErrorBox error={d.error} />
      {d.loading ? <Loading /> : <DataTable rows={d.data ?? []} rowKey={(r) => r.id} columns={[
        { key: 'enabled', label: 'On', render: (r) => admin ? <input type="checkbox" checked={r.enabled} onChange={async (e) => { await patch(`/api/alerts/rules/${r.id}`, { enabled: e.target.checked }); d.reload() }} /> : (r.enabled ? 'yes' : 'no') },
        { key: 'name', label: 'Rule', render: (r) => <div><div className="font-medium">{r.name}</div><div className="text-faint text-[11px] mono">{r.type}</div></div> },
        { key: 'severity', label: 'Severity', render: (r) => <Badge status={r.severity} /> },
        { key: 'threshold', label: 'Threshold', render: (r) => r.threshold !== null ? `${r.threshold} ${THRESHOLD_UNITS[r.type] ?? ''}` : '—' },
        { key: 'cooldown_s', label: 'Cooldown', render: (r) => r.cooldown_s ? fmtDuration(r.cooldown_s) : 'none' },
        { key: 'notify', label: 'Notify', render: (r) => r.notify ? `yes${r.notify_on_resolve ? ' + on resolve' : ''}` : 'no' },
        { key: 'channel_ids', label: 'Channels', render: (r) => r.channel_ids?.length ? r.channel_ids.map((id: number) => (ch.data ?? []).find((c) => c.id === id)?.name ?? `#${id}`).join(', ') : 'all matching severity' },
        { key: 'a', label: '', render: (r) => admin && <button className="btn btn-sm" onClick={() => setEdit(r)}><Pencil size={12} /></button> },
      ]} />}
      {edit && <RuleForm rule={edit} channels={ch.data ?? []} onClose={() => setEdit(null)} onSaved={() => { setEdit(null); d.reload(); toast('Rule saved') }} />}
    </Panel>
  )
}

function RuleForm({ rule, channels, onClose, onSaved }: { rule: R; channels: R[]; onClose: () => void; onSaved: () => void }) {
  const [f, setF] = useState<R>({ ...rule, channel_ids: rule.channel_ids ?? [] })
  const [err, setErr] = useState<string | null>(null)
  const save = async () => {
    try {
      await patch(`/api/alerts/rules/${rule.id}`, { enabled: f.enabled, severity: f.severity, threshold: f.threshold === null || f.threshold === '' ? null : Number(f.threshold), cooldown_s: Number(f.cooldown_s), notify: f.notify, notify_on_resolve: f.notify_on_resolve, channel_ids: f.channel_ids.length ? f.channel_ids : null })
      onSaved()
    } catch (e) { setErr((e as Error).message) }
  }
  return (
    <Modal title={rule.name} onClose={onClose} footer={<><button className="btn" onClick={onClose}>Cancel</button><button className="btn btn-primary" onClick={save}>Save</button></>}>
      <div className="grid grid-cols-2 gap-3">
        <Field label="Severity"><select className="inp w-full" value={f.severity} onChange={(e) => setF({ ...f, severity: e.target.value })}><option value="critical">Critical</option><option value="warning">Warning</option><option value="info">Info</option></select></Field>
        {rule.threshold !== null && <Field label={`Threshold (${THRESHOLD_UNITS[rule.type] ?? ''})`}><input className="inp w-full" type="number" value={f.threshold ?? ''} onChange={(e) => setF({ ...f, threshold: e.target.value })} /></Field>}
        <Field label="Cooldown (seconds)" hint="Within this window after resolution, a re-trigger reopens the alert without notifying again"><input className="inp w-full" type="number" min={0} value={f.cooldown_s} onChange={(e) => setF({ ...f, cooldown_s: e.target.value })} /></Field>
        <div className="space-y-1.5 pt-5">
          <label className="flex gap-2 items-center"><input type="checkbox" checked={f.enabled} onChange={(e) => setF({ ...f, enabled: e.target.checked })} />Enabled</label>
          <label className="flex gap-2 items-center"><input type="checkbox" checked={f.notify} onChange={(e) => setF({ ...f, notify: e.target.checked })} />Send notifications</label>
          <label className="flex gap-2 items-center"><input type="checkbox" checked={f.notify_on_resolve} onChange={(e) => setF({ ...f, notify_on_resolve: e.target.checked })} />Notify on resolve</label>
        </div>
      </div>
      <div className="lbl mt-3 mb-1">Channels (none selected = every enabled channel whose minimum severity matches)</div>
      <div className="flex flex-wrap gap-3">{channels.map((c) => <label key={c.id} className="flex gap-1.5 items-center"><input type="checkbox" checked={f.channel_ids.includes(c.id)} onChange={(e) => setF({ ...f, channel_ids: e.target.checked ? [...f.channel_ids, c.id] : f.channel_ids.filter((x: number) => x !== c.id) })} />{c.name} <span className="text-faint">({c.type})</span></label>)}
        {!channels.length && <span className="text-muted">No channels configured.</span>}</div>
      <ErrorBox error={err} />
    </Modal>
  )
}

function Channels() {
  const toast = useToast()
  const d = useApi<R[]>('/api/alerts/channels')
  const [edit, setEdit] = useState<R | null>(null)
  const [rm, setRm] = useState<R | null>(null)
  const test = async (c: R) => {
    try { const r = await post<R>(`/api/alerts/channels/${c.id}/test`); r.status === 'sent' ? toast(`Test sent via ${c.name}`) : toast(`Test failed: ${r.error}`, 'error') } catch (e) { toast((e as Error).message, 'error') }
  }
  return (
    <Panel bodyClass="" title="Notification channels" subtitle="Secrets (SMTP password, bot token, webhook secret) are encrypted at rest and shown masked" actions={<button className="btn btn-sm btn-primary" onClick={() => setEdit({ type: 'email', enabled: true, min_severity: 'warning', config: {} })}><Plus size={13} />Add channel</button>}>
      <ErrorBox error={d.error} />
      {d.loading ? <Loading /> : <DataTable rows={d.data ?? []} rowKey={(c) => c.id} columns={[
        { key: 'name', label: 'Name', render: (c) => <span className="font-medium">{c.name}</span> }, { key: 'type', label: 'Type' },
        { key: 'enabled', label: 'Status', render: (c) => <Badge status={c.enabled ? 'ok' : 'disabled'} label={c.enabled ? 'Enabled' : 'Disabled'} /> },
        { key: 'min_severity', label: 'Min. severity', render: (c) => <Badge status={c.min_severity} /> },
        { key: 'target', label: 'Destination', render: (c) => <Mono>{c.type === 'email' ? (c.config.to_addresses ?? []).join(', ') : c.type === 'telegram' ? `chat ${c.config.chat_id}` : c.config.url}</Mono> },
        { key: 'a', label: '', render: (c) => <div className="flex gap-1 justify-end"><button className="btn btn-sm" onClick={() => test(c)}><Send size={12} />Test</button><button className="btn btn-sm" onClick={() => setEdit(c)}><Pencil size={12} /></button><button className="btn btn-sm btn-danger" onClick={() => setRm(c)}><Trash2 size={12} /></button></div> },
      ]} empty={<Empty title="No notification channels">Add email (SMTP), Telegram or webhook channels to receive alerts.</Empty>} />}
      {edit && <ChannelForm ch={edit} onClose={() => setEdit(null)} onSaved={() => { setEdit(null); d.reload(); toast('Channel saved') }} />}
      {rm && <Confirm title="Delete channel" danger confirmLabel="Delete" message={<>Delete channel <b>{rm.name}</b>?</>} onClose={() => setRm(null)} onConfirm={async () => { await del(`/api/alerts/channels/${rm.id}`); d.reload() }} />}
    </Panel>
  )
}

function ChannelForm({ ch, onClose, onSaved }: { ch: R; onClose: () => void; onSaved: () => void }) {
  const isNew = !ch.id
  const [f, setF] = useState<R>({ name: ch.name ?? '', type: ch.type, enabled: ch.enabled, min_severity: ch.min_severity })
  const [c, setC] = useState<R>({ smtp_port: 587, security: 'starttls', verify_tls: true, ...ch.config, to_addresses: (ch.config.to_addresses ?? []).join(', ') })
  const [err, setErr] = useState<string | null>(null)
  const sc = (k: string, v: unknown) => setC({ ...c, [k]: v })
  const save = async () => {
    const config = { ...c }
    if (f.type === 'email') config.to_addresses = String(c.to_addresses).split(',').map((s: string) => s.trim()).filter(Boolean)
    try {
      if (isNew) await post('/api/alerts/channels', { ...f, config })
      else await patch(`/api/alerts/channels/${ch.id}`, { name: f.name, enabled: f.enabled, min_severity: f.min_severity, config })
      onSaved()
    } catch (e) { setErr((e as Error).message) }
  }
  const secretHint = isNew ? undefined : 'Leave ******** to keep the stored secret'
  return (
    <Modal title={isNew ? 'Add notification channel' : `Edit ${ch.name}`} width={620} onClose={onClose} footer={<><button className="btn" onClick={onClose}>Cancel</button><button className="btn btn-primary" onClick={save}>Save</button></>}>
      <div className="grid grid-cols-2 gap-3">
        <Field label="Name"><input className="inp w-full" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></Field>
        <Field label="Type"><select className="inp w-full" value={f.type} disabled={!isNew} onChange={(e) => setF({ ...f, type: e.target.value })}><option value="email">Email (SMTP)</option><option value="telegram">Telegram</option><option value="webhook">Webhook</option></select></Field>
        <Field label="Minimum severity"><select className="inp w-full" value={f.min_severity} onChange={(e) => setF({ ...f, min_severity: e.target.value })}><option value="info">Info</option><option value="warning">Warning</option><option value="critical">Critical</option></select></Field>
        <label className="flex gap-2 items-center pt-5"><input type="checkbox" checked={f.enabled} onChange={(e) => setF({ ...f, enabled: e.target.checked })} />Enabled</label>
        {f.type === 'email' && <>
          <Field label="SMTP host"><input className="inp w-full" value={c.smtp_host ?? ''} onChange={(e) => sc('smtp_host', e.target.value)} /></Field>
          <Field label="Port / security"><div className="flex gap-2"><input className="inp w-24" type="number" value={c.smtp_port} onChange={(e) => sc('smtp_port', Number(e.target.value))} /><select className="inp flex-1" value={c.security} onChange={(e) => sc('security', e.target.value)}><option value="starttls">STARTTLS</option><option value="ssl">SSL/TLS</option><option value="none">None</option></select></div></Field>
          <Field label="Username"><input className="inp w-full" autoComplete="off" value={c.username ?? ''} onChange={(e) => sc('username', e.target.value)} /></Field>
          <Field label="Password" hint={secretHint}><input className="inp w-full" type="password" autoComplete="new-password" value={c.password ?? ''} onChange={(e) => sc('password', e.target.value)} /></Field>
          <Field label="From address"><input className="inp w-full" value={c.from_address ?? ''} onChange={(e) => sc('from_address', e.target.value)} /></Field>
          <Field label="To addresses" hint="comma separated"><input className="inp w-full" value={c.to_addresses ?? ''} onChange={(e) => sc('to_addresses', e.target.value)} /></Field>
        </>}
        {f.type === 'telegram' && <>
          <Field label="Bot token" hint={secretHint ?? 'From @BotFather, e.g. 123456:ABC…'}><input className="inp w-full" type="password" autoComplete="new-password" value={c.bot_token ?? ''} onChange={(e) => sc('bot_token', e.target.value)} /></Field>
          <Field label="Chat ID"><input className="inp w-full" value={c.chat_id ?? ''} onChange={(e) => sc('chat_id', e.target.value)} /></Field>
        </>}
        {f.type === 'webhook' && <>
          <Field label="URL" className="col-span-2" hint="Receives a JSON POST with the alert"><input className="inp w-full mono" value={c.url ?? ''} onChange={(e) => sc('url', e.target.value)} placeholder="https://…" /></Field>
          <Field label="Secret header name (optional)"><input className="inp w-full" value={c.secret_header ?? ''} onChange={(e) => sc('secret_header', e.target.value)} placeholder="X-NexTrace-Token" /></Field>
          <Field label="Secret header value" hint={secretHint}><input className="inp w-full" type="password" autoComplete="new-password" value={c.secret_value ?? ''} onChange={(e) => sc('secret_value', e.target.value)} /></Field>
          <label className="flex gap-2 items-center"><input type="checkbox" checked={c.verify_tls !== false} onChange={(e) => sc('verify_tls', e.target.checked)} />Verify TLS certificate</label>
        </>}
      </div>
      <ErrorBox error={err} />
    </Modal>
  )
}

function Deliveries() {
  const [page, setPage] = useState(1)
  const d = useApi<R>('/api/alerts/deliveries', { page, page_size: 50 }, { interval: 20000 })
  return (
    <Panel bodyClass="" title="Notification delivery history" subtitle="Failed deliveries are retried with backoff; errors are stored with secrets redacted">
      <ErrorBox error={d.error} />
      {d.loading && !d.data ? <Loading /> : <DataTable rows={d.data?.items ?? []} rowKey={(x) => x.id} columns={[
        { key: 'ts', label: 'Queued', render: (x) => fmtTime(x.ts) }, { key: 'channel_name', label: 'Channel' }, { key: 'kind', label: 'Kind' },
        { key: 'alert_id', label: 'Alert', render: (x) => x.alert_id ? `#${x.alert_id}` : '—' }, { key: 'status', label: 'Status', render: (x) => <Badge status={x.status} /> },
        { key: 'attempts', label: 'Attempts', className: 'tabular' }, { key: 'sent_at', label: 'Sent', render: (x) => fmtTime(x.sent_at) },
        { key: 'next_attempt_at', label: 'Next retry', render: (x) => x.status === 'pending' ? fmtTime(x.next_attempt_at) : '—' }, { key: 'error', label: 'Error', render: (x) => <span className="text-muted">{x.error ?? '—'}</span> },
      ]} empty={<Empty title="No notifications sent yet" />} />}
      <Pagination page={page} pageSize={50} total={d.data?.total ?? 0} onPage={setPage} />
    </Panel>
  )
}
