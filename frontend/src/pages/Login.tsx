import { Loader2 } from 'lucide-react'
import { useState } from 'react'
import { useAuth, type User } from '../App'
import { ErrorBox } from '../components/ui'
import { post } from '../lib/api'

export default function Login() {
  const { setUser } = useAuth()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  return (
    <div className="min-h-full flex items-center justify-center p-4">
      <form className="w-full max-w-[340px] bg-panel border border-line rounded-lg p-6" onSubmit={async (e) => {
        e.preventDefault()
        setBusy(true)
        setErr(null)
        try {
          const r = await post<{ user: User }>('/api/auth/login', { username, password })
          setUser(r.user)
        } catch (e2) {
          setErr((e2 as Error).message)
        } finally {
          setBusy(false)
        }
      }}>
        <div className="flex items-center gap-2 mb-5">
          <svg width="26" height="26" viewBox="0 0 32 32" aria-hidden><path d="M3 18h6l3.5-9 5.5 15 3.5-7H29" fill="none" stroke="var(--accent)" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round" /></svg>
          <div>
            <div className="font-semibold text-[16px]">NexTrace</div>
            <div className="text-muted text-[12px]">Network &amp; infrastructure monitoring</div>
          </div>
        </div>
        <label className="lbl" htmlFor="u">Username</label>
        <input id="u" className="inp w-full mb-3" autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} autoFocus required />
        <label className="lbl" htmlFor="p">Password</label>
        <input id="p" className="inp w-full mb-4" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required />
        <ErrorBox error={err} />
        <button className="btn btn-primary w-full justify-center" disabled={busy}>{busy && <Loader2 size={14} className="animate-spin" />}Sign in</button>
      </form>
    </div>
  )
}
