import { useEffect, useState } from 'react'
import { fetchHealth, type HealthResponse } from '../services/api.ts'

export type HealthState =
  | { kind: 'loading' }
  | { kind: 'ok'; data: HealthResponse }
  | { kind: 'error'; message: string }

/** Consulta el estado de la API una vez al montar el componente. */
export function useHealth(): HealthState {
  const [state, setState] = useState<HealthState>({ kind: 'loading' })

  useEffect(() => {
    const controller = new AbortController()
    fetchHealth(controller.signal)
      .then((data) => setState({ kind: 'ok', data }))
      .catch((error: unknown) => {
        if (controller.signal.aborted) return
        const message = error instanceof Error ? error.message : 'Error desconocido'
        setState({ kind: 'error', message })
      })
    return () => controller.abort()
  }, [])

  return state
}
