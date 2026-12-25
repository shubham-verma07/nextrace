import { useNavigate, useParams, useSearchParams } from 'react-router-dom'
import { PageHeader } from '../components/ui'
import { ConflictTool, DiagnosticHistory, DnsTool, PingTool, SnmpTool, SubnetTool, TcpTool, TracerouteTool } from '../tools/tools'
import { DnsCompareTool, HttpTool, LivePing, MtrTool, MtuTool, SshTool, TlsTool, WolTool } from '../tools/tools2'

const GROUPS: [string, [string, string][]][] = [
  ['Reachability', [['ping', 'Ping'], ['live-ping', 'Continuous ping'], ['traceroute', 'Traceroute'], ['mtr', 'MTR'], ['mtu', 'Path MTU']]],
  ['Services', [['tcp', 'TCP port'], ['http', 'HTTP / HTTPS'], ['tls', 'SSL / TLS'], ['ssh', 'SSH'], ['snmp', 'SNMP']]],
  ['Naming & addressing', [['dns', 'DNS lookup'], ['dns-compare', 'DNS compare'], ['subnet', 'Subnet calculator'], ['ip-conflict', 'IP conflict'], ['wol', 'Wake-on-LAN']]],
]
const HISTORY: Record<string, string> = { 'ip-conflict': 'ip_conflict', 'live-ping': 'ping_live', 'dns-compare': 'dns_compare' }

export default function Diagnostics() {
  const { tool = 'ping' } = useParams()
  const [sp] = useSearchParams()
  const nav = useNavigate()
  const target = sp.get('target') ?? ''
  const k = `${tool}-${target}`
  return (
    <div className="space-y-3">
      <PageHeader title="Diagnostic Tools" subtitle="Every tool runs a fixed, allow-listed program or library call on the server with validated arguments. No free-form commands are accepted." />
      <div className="flex flex-wrap gap-x-5 gap-y-2 border-b border-line pb-2">
        {GROUPS.map(([g, tools]) => (
          <div key={g} className="flex items-center gap-1 flex-wrap">
            <span className="text-[11px] uppercase tracking-wide text-faint mr-1">{g}</span>
            {tools.map(([id, label]) => (
              <button key={id} onClick={() => nav(`/diagnostics/${id}${target ? `?target=${encodeURIComponent(target)}` : ''}`)}
                className={`px-2.5 py-1 rounded-md text-[12.5px] ${tool === id ? 'bg-accentsoft text-accent font-medium' : 'text-muted hover:text-fg hover:bg-hover'}`}>{label}</button>
            ))}
          </div>
        ))}
      </div>
      {tool === 'ping' && <PingTool key={k} initial={target} />}
      {tool === 'live-ping' && <LivePing key={k} initial={target} />}
      {tool === 'traceroute' && <TracerouteTool key={k} initial={target} />}
      {tool === 'mtr' && <MtrTool key={k} initial={target} />}
      {tool === 'mtu' && <MtuTool key={k} initial={target} />}
      {tool === 'dns' && <DnsTool key={k} initial={target} />}
      {tool === 'dns-compare' && <DnsCompareTool key={k} initial={target} />}
      {tool === 'tcp' && <TcpTool key={k} initial={target} />}
      {tool === 'http' && <HttpTool key={k} initial={target} />}
      {tool === 'tls' && <TlsTool key={k} initial={target} />}
      {tool === 'ssh' && <SshTool key={k} initial={target} />}
      {tool === 'wol' && <WolTool key={k} initial={target} />}
      {tool === 'subnet' && <SubnetTool key={k} initial={target} />}
      {tool === 'snmp' && <SnmpTool key={k} initial={target} />}
      {tool === 'ip-conflict' && <ConflictTool key={k} initial={target} />}
      <DiagnosticHistory tool={HISTORY[tool] ?? tool} />
    </div>
  )
}
