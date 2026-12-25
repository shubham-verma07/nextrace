import { Loader2 } from 'lucide-react'
import { createContext, lazy, Suspense, useContext, useEffect, useState } from 'react'
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom'
import { Layout } from './components/Layout'
import { Loading, ToastProvider } from './components/ui'
import { get, onUnauthorized } from './lib/api'
import Login from './pages/Login'

export interface User { id: number; username: string; role: 'admin' | 'operator' | 'viewer' }
const AuthCtx = createContext<{ user: User | null; setUser: (u: User | null) => void }>({ user: null, setUser: () => {} })
export const useAuth = () => useContext(AuthCtx)
export const can = (u: User | null, role: 'viewer' | 'operator' | 'admin') =>
  !!u && { viewer: 0, operator: 1, admin: 2 }[u.role] >= { viewer: 0, operator: 1, admin: 2 }[role]

const Overview = lazy(() => import('./pages/Overview'))
const Agents = lazy(() => import('./pages/Agents'))
const Ipam = lazy(() => import('./pages/Ipam'))
const Devices = lazy(() => import('./pages/Devices'))
const DeviceDetail = lazy(() => import('./pages/DeviceDetail'))
const Heartbeat = lazy(() => import('./pages/Heartbeat'))
const Bandwidth = lazy(() => import('./pages/Bandwidth'))
const NetworkDevices = lazy(() => import('./pages/NetworkDevices'))
const NetworkDeviceDetail = lazy(() => import('./pages/NetworkDeviceDetail'))
const InterfaceDetail = lazy(() => import('./pages/InterfaceDetail'))
const Diagnostics = lazy(() => import('./pages/Diagnostics'))
const Utilities = lazy(() => import('./pages/utilities/Utilities'))
const Events = lazy(() => import('./pages/Events'))
const Topology = lazy(() => import('./pages/Topology'))
const Security = lazy(() => import('./pages/Security'))
const Ports = lazy(() => import('./pages/Ports'))
const Dns = lazy(() => import('./pages/Dns'))
const Alerts = lazy(() => import('./pages/Alerts'))
const Analytics = lazy(() => import('./pages/Analytics'))
const Reports = lazy(() => import('./pages/Reports'))
const SettingsPage = lazy(() => import('./pages/Settings'))

export default function App() {
  const [user, setUser] = useState<User | null>(null)
  const [checked, setChecked] = useState(false)

  useEffect(() => {
    get<User>('/api/auth/me').then(setUser).catch(() => setUser(null)).finally(() => setChecked(true))
    const off = onUnauthorized(() => setUser(null))
    return () => { off() }
  }, [])

  if (!checked) return <div className="h-full flex items-center justify-center text-muted"><Loader2 className="animate-spin" /></div>

  return (
    <AuthCtx.Provider value={{ user, setUser }}>
      <ToastProvider>
        <BrowserRouter>
          {!user ? (
            <Routes><Route path="*" element={<Login />} /></Routes>
          ) : (
            <Layout>
              <Suspense fallback={<Loading />}>
                <Routes>
                  <Route path="/" element={<Overview />} />
                  <Route path="/ipam" element={<Ipam />} />
                  <Route path="/ipam/:tab" element={<Ipam />} />
                  <Route path="/devices" element={<Devices />} />
                  <Route path="/devices/:id" element={<DeviceDetail />} />
                  <Route path="/heartbeat" element={<Heartbeat />} />
                  <Route path="/topology" element={<Topology />} />
                  <Route path="/security" element={<Security />} />
                  <Route path="/ports" element={<Ports />} />
                  <Route path="/ports/:tab" element={<Ports />} />
                  <Route path="/dns" element={<Dns />} />
                  <Route path="/bandwidth" element={<Bandwidth />} />
                  <Route path="/agents" element={<Agents />} />
                  <Route path="/agents/:id" element={<Agents />} />
                  <Route path="/network-devices" element={<NetworkDevices />} />
                  <Route path="/network-devices/:id" element={<NetworkDeviceDetail />} />
                  <Route path="/interfaces/:id" element={<InterfaceDetail />} />
                  <Route path="/diagnostics" element={<Diagnostics />} />
                  <Route path="/diagnostics/:tool" element={<Diagnostics />} />
                  <Route path="/utilities" element={<Navigate to="/utilities/overview" replace />} />
                  <Route path="/utilities/:page" element={<Utilities />} />
                  <Route path="/events" element={<Events />} />
                  <Route path="/alerts" element={<Alerts />} />
                  <Route path="/alerts/:tab" element={<Alerts />} />
                  <Route path="/analytics" element={<Analytics />} />
                  <Route path="/reports" element={<Reports />} />
                  <Route path="/settings" element={<SettingsPage />} />
                  <Route path="/settings/:tab" element={<SettingsPage />} />
                  <Route path="*" element={<Navigate to="/" replace />} />
                </Routes>
              </Suspense>
            </Layout>
          )}
        </BrowserRouter>
      </ToastProvider>
    </AuthCtx.Provider>
  )
}
