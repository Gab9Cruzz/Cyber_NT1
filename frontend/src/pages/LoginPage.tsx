import { useState, type FormEvent } from 'react'
import { useAuth } from '../auth/context.ts'
import StatusBadge from '../components/StatusBadge.tsx'
import { buttonClass, inputClass } from '../components/ui.tsx'
import { useHealth } from '../hooks/useHealth.ts'

export default function LoginPage() {
  const { login, notice } = useAuth()
  const health = useHealth()
  const [username, setUsername] = useState('admin')
  const [password, setPassword] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const submit = async (event: FormEvent) => {
    event.preventDefault()
    setBusy(true)
    setError(null)
    try {
      await login(username, password)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'No se pudo iniciar sesión')
      setBusy(false)
    }
  }

  return (
    <main className="flex min-h-screen items-center justify-center p-6">
      <form
        onSubmit={submit}
        className="w-full max-w-sm space-y-4 rounded-lg border border-soc-border bg-soc-panel p-6 shadow-lg"
      >
        <div>
          <h1 className="text-xl font-semibold tracking-wide text-soc-accent">NetSentinel</h1>
          <p className="text-sm text-soc-muted">Monitoreo de tráfico y detección de amenazas</p>
        </div>
        {notice ? <p className="rounded border border-soc-warn/40 p-2 text-sm text-soc-warn">{notice}</p> : null}
        <label className="block text-sm">
          <span className="mb-1 block text-soc-muted">Usuario</span>
          <input
            className={`${inputClass} w-full`}
            autoComplete="username"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            required
          />
        </label>
        <label className="block text-sm">
          <span className="mb-1 block text-soc-muted">Contraseña</span>
          <input
            className={`${inputClass} w-full`}
            type="password"
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            required
          />
        </label>
        {error ? (
          <p role="alert" className="text-sm text-soc-alert">
            {error}
          </p>
        ) : null}
        <button type="submit" className={`${buttonClass} w-full`} disabled={busy}>
          {busy ? 'Entrando…' : 'Iniciar sesión'}
        </button>
        <div className="pt-1 text-center">
          <StatusBadge state={health} />
        </div>
      </form>
    </main>
  )
}
