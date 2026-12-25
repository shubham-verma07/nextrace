import {
  Activity, MonitorSmartphone, AlertTriangle, BarChart3, Bell, ChevronDown, ChevronRight, Cpu, FileText, Gauge, Globe, HeartPulse, LayoutDashboard,
  LogOut, Menu, Moon, Network, Radar, Router, Server, Settings, Share2, ShieldCheck, Stethoscope, Sun, Wrench, X,
} from 'lucide-react'
import { useEffect, useState, type ReactNode } from 'react'
import { NavLink, useLocation, useNavigate } from 'react-router-dom'
import { post } from '../lib/api'
import { useApi } from '../lib/hooks'
import { useAuth } from '../App'

const NAV: { to: string; label: string; icon: ReactNode }[] = [
  { to: '/', label: 'Overview', icon: <LayoutDashboard size={16} /> },
  { to: '/ipam', label: 'IPAM', icon: <Network size={16} /> },
  { to: '/devices', label: 'Devices', icon: <Server size={16} /> },
  { to: '/topology', label: 'Topology', icon: <Share2 size={16} /> },
  { to: '/heartbeat', label: 'Heartbeat', icon: <HeartPulse size={16} /> },
  { to: '/bandwidth', label: 'Bandwidth', icon: <Activity size={16} /> },
  { to: '/agents', label: 'Endpoint Agents', icon: <MonitorSmartphone size={16} /> },
  { to: '/network-devices', label: 'Routers & Switches', icon: <Router size={16} /> },
  { to: '/ports', label: 'Ports & Services', icon: <Radar size={16} /> },
  { to: '/security', label: 'Security & Exposure', icon: <ShieldCheck size={16} /> },
  { to: '/dns', label: 'DNS Intelligence', icon: <Globe size={16} /> },
  { to: '/diagnostics', label: 'Diagnostic Tools', icon: <Stethoscope size={16} /> },
]
const NAV2: { to: string; label: string; icon: ReactNode }[] = [
  { to: '/events', label: 'Events', icon: <FileText size={16} /> },
  { to: '/alerts', label: 'Alerts', icon: <Bell size={16} /> },
  { to: '/analytics', label: 'Analytics', icon: <BarChart3 size={16} /> },
  { to: '/reports', label: 'Reports', icon: <Gauge size={16} /> },
  { to: '/settings', label: 'Settings', icon: <Settings size={16} /> },
]
export const UTILITIES: [string, string][] = [
  ['overview', 'System Overview'], ['cpu-memory', 'CPU & Memory'], ['storage', 'Disk & Storage'], ['interfaces', 'Network Interfaces'],
  ['connections', 'Connections'], ['network-config', 'Network Configuration'], ['routes', 'Routing Table'], ['neighbors', 'ARP & Neighbors'], ['listening', 'Listening Ports'], ['wifi', 'Wi-Fi'],
  ['dns', 'DNS Lookup'], ['ping', 'Ping'], ['traceroute', 'Traceroute'], ['tcp', 'TCP Port Check'], ['subnet', 'Subnet Calculator'],
  ['processes', 'Processes'], ['docker', 'Docker'],
]

function Item({ to, label, icon, onClick }: { to: string; label: string; icon: ReactNode; onClick?: () => void }) {
  return (
    <NavLink to={to} end={to === '/'} onClick={onClick}
      className={({ isActive }) => `flex items-center gap-2.5 px-3 py-[6px] rounded-md mx-2 ${isActive ? 'bg-accentsoft text-accent font-medium' : 'text-muted hover:text-fg hover:bg-hover'}`}>
      {icon}<span className="truncate">{label}</span>
    </NavLink>
  )
}

export function Layout({ children }: { children: ReactNode }) {
  const { user, setUser } = useAuth()
  const loc = useLocation()
  const nav = useNavigate()
  const [utilOpen, setUtilOpen] = useState(loc.pathname.startsWith('/utilities'))
  const [mobile, setMobile] = useState(false)
  const [theme, setTheme] = useState(document.documentElement.dataset.theme ?? 'dark')
  const counts = useApi<{ status: string; severity: string; count: number }[]>('/api/alerts/counts', undefined, { interval: 30000 })
  const openCrit = (counts.data ?? []).filter((c) => c.status === 'active' && c.severity === 'critical').reduce((a, c) => a + c.count, 0)
  const openAll = (counts.data ?? []).reduce((a, c) => a + c.count, 0)

  useEffect(() => { setMobile(false) }, [loc.pathname])
  useEffect(() => { if (loc.pathname.startsWith('/utilities')) setUtilOpen(true) }, [loc.pathname])

  const toggleTheme = () => {
    const t = theme === 'dark' ? 'light' : 'dark'
    document.documentElement.dataset.theme = t
    try { localStorage.setItem('nextrace-theme', t) } catch { /* ignore */ }
    setTheme(t)
  }

  const sidebar = (
    <nav className="flex flex-col h-full py-3 gap-0.5 overflow-y-auto" aria-label="Main navigation">
      <div className="flex items-center gap-2 px-5 pb-3 mb-1 border-b border-line">
        <svg width="22" height="22" viewBox="0 0 32 32" aria-hidden><path d="M3 18h6l3.5-9 5.5 15 3.5-7H29" fill="none" stroke="var(--accent)" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round" /></svg>
        <span className="font-semibold text-[15px] tracking-tight">NexTrace</span>
      </div>
      {NAV.map((n) => <Item key={n.to} {...n} />)}
      <button onClick={() => setUtilOpen(!utilOpen)} aria-expanded={utilOpen}
        className={`flex items-center gap-2.5 px-3 py-[6px] rounded-md mx-2 text-left ${loc.pathname.startsWith('/utilities') ? 'text-fg' : 'text-muted hover:text-fg hover:bg-hover'}`}>
        <Wrench size={16} /><span className="flex-1 truncate">System &amp; Network Utilities</span>
        {utilOpen ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
      </button>
      {utilOpen && (
        <div className="ml-6 border-l border-line pl-1 my-0.5">
          {UTILITIES.map(([id, label]) => (
            <NavLink key={id} to={`/utilities/${id}`}
              className={({ isActive }) => `block px-3 py-[4px] rounded-md mx-1 text-[12.5px] ${isActive ? 'text-accent font-medium bg-accentsoft' : 'text-muted hover:text-fg hover:bg-hover'}`}>
              {label}
            </NavLink>
          ))}
        </div>
      )}
      {NAV2.map((n) => <Item key={n.to} {...n} />)}
    </nav>
  )

  return (
    <div className="flex h-full">
      <aside className="hidden lg:block w-[232px] shrink-0 bg-panel border-r border-line">{sidebar}</aside>
      {mobile && (
        <div className="fixed inset-0 z-40 lg:hidden" onClick={() => setMobile(false)}>
          <div className="absolute inset-0 bg-black/50" />
          <aside className="absolute left-0 top-0 bottom-0 w-[250px] bg-panel border-r border-line" onClick={(e) => e.stopPropagation()}>{sidebar}</aside>
        </div>
      )}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-11 shrink-0 flex items-center gap-2 px-3 border-b border-line bg-panel">
          <button className="lg:hidden btn btn-sm" onClick={() => setMobile(!mobile)} aria-label="Open navigation">{mobile ? <X size={15} /> : <Menu size={15} />}</button>
          <div className="flex-1" />
          {openAll > 0 && (
            <button className="btn btn-sm" onClick={() => nav('/alerts')} title="Open alerts">
              <AlertTriangle size={13} style={{ color: openCrit ? 'var(--crit)' : 'var(--warn)' }} />
              <span className="tabular">{openAll} open</span>
            </button>
          )}
          <button className="btn btn-sm" onClick={toggleTheme} title="Toggle theme" aria-label="Toggle theme">{theme === 'dark' ? <Sun size={14} /> : <Moon size={14} />}</button>
          <div className="flex items-center gap-2 pl-2 ml-1 border-l border-line">
            <Cpu size={14} className="text-faint hidden sm:block" />
            <span className="text-[12.5px] hidden sm:inline">{user?.username}</span>
            <span className="text-[11px] text-faint uppercase hidden sm:inline">{user?.role}</span>
            <button className="btn btn-sm" title="Sign out" aria-label="Sign out" onClick={async () => { await post('/api/auth/logout').catch(() => null); setUser(null) }}>
              <LogOut size={14} />
            </button>
          </div>
        </header>
        <main className="flex-1 overflow-y-auto p-3 sm:p-4">{children}</main>
      </div>
    </div>
  )
}
