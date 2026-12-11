import { useState, type FormEvent } from 'react'
import { useAuth } from '../auth/context.ts'
import { buttonClass, inputClass } from './ui.tsx'

const MIN_LENGTH = 10

/** Formulario de cambio de contraseña (obligatorio tras el primer inicio de sesión). */
export default function ChangePasswordForm({ onDone }: { onDone?: () => void }) {
  const { changePassword } = useAuth()
  const [current, setCurrent] = useState('')
  const [next, setNext] = useState('')
  const [repeat, setRepeat] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [done, setDone] = useState(false)
  const [busy, setBusy] = useState(false)

  const submit = async (event: FormEvent) => {
    event.preventDefault()
    setError(null)
    setDone(false)
    if (next.length < MIN_LENGTH) return setError(`La contraseña nueva debe tener al menos ${MIN_LENGTH} caracteres`)
    if (next !== repeat) return setError('Las contraseñas nuevas no coinciden')
    setBusy(true)
    try {
      await changePassword(current, next)
      setCurrent('')
      setNext('')
      setRepeat('')
      setDone(true)
      onDone?.()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'No se pudo cambiar la contraseña')
    } finally {
      setBusy(false)
    }
  }

  return (
    <form onSubmit={submit} className="space-y-3">
      <label className="block text-sm">
        <span className="mb-1 block text-soc-muted">Contraseña actual</span>
        <input
          className={`${inputClass} w-full`}
          type="password"
          autoComplete="current-password"
          value={current}
          onChange={(e) => setCurrent(e.target.value)}
          required
        />
      </label>
      <label className="block text-sm">
        <span className="mb-1 block text-soc-muted">Contraseña nueva (mín. {MIN_LENGTH} caracteres)</span>
        <input
          className={`${inputClass} w-full`}
          type="password"
          autoComplete="new-password"
          value={next}
          onChange={(e) => setNext(e.target.value)}
          required
        />
      </label>
      <label className="block text-sm">
        <span className="mb-1 block text-soc-muted">Repite la contraseña nueva</span>
        <input
          className={`${inputClass} w-full`}
          type="password"
          autoComplete="new-password"
          value={repeat}
          onChange={(e) => setRepeat(e.target.value)}
          required
        />
      </label>
      {error ? (
        <p role="alert" className="text-sm text-soc-alert">
          {error}
        </p>
      ) : null}
      {done ? (
        <p role="status" className="text-sm text-soc-ok">
          ✓ Contraseña actualizada
        </p>
      ) : null}
      <button type="submit" className={buttonClass} disabled={busy}>
        {busy ? 'Guardando…' : 'Cambiar contraseña'}
      </button>
    </form>
  )
}
