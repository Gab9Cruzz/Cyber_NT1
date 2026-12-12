import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react'

export type ApiState<T> =
  | { kind: 'loading' }
  | { kind: 'ok'; data: T; refreshing: boolean }
  | { kind: 'error'; message: string; data?: T }

export interface UseApiResult<T> {
  state: ApiState<T>
  reload: () => void
}

/**
 * Carga datos de la API cuando cambia `key` (y cada `refreshMs` si se indica).
 * En las recargas conserva los datos previos para no parpadear.
 */
export function useApi<T>(
  key: string,
  fetcher: (signal: AbortSignal) => Promise<T>,
  options: { refreshMs?: number } = {},
): UseApiResult<T> {
  const [state, setState] = useState<ApiState<T>>({ kind: 'loading' })
  const [tick, setTick] = useState(0)
  const fetcherRef = useRef(fetcher)
  useLayoutEffect(() => {
    fetcherRef.current = fetcher
  })
  const lastKey = useRef(key)
  const lastTick = useRef(tick)

  useEffect(() => {
    const controller = new AbortController()
    const keyChanged = lastKey.current !== key
    const reloading = lastTick.current !== tick
    lastKey.current = key
    lastTick.current = tick
    setState((prev) => {
      // Otra consulta (otros filtros): se muestran «cargando» en lugar de datos ajenos.
      if (keyChanged || prev.kind === 'loading') return { kind: 'loading' }
      if (!reloading) return prev
      if (prev.kind === 'ok') return { ...prev, refreshing: true }
      return prev.data === undefined ? { kind: 'loading' } : { kind: 'ok', data: prev.data, refreshing: true }
    })
    fetcherRef.current(controller.signal)
      .then((data) => {
        if (!controller.signal.aborted) setState({ kind: 'ok', data, refreshing: false })
      })
      .catch((error: unknown) => {
        if (controller.signal.aborted) return
        const message = error instanceof Error ? error.message : 'Error desconocido'
        setState((prev) => ({
          kind: 'error',
          message,
          data: prev.kind === 'ok' ? prev.data : prev.kind === 'error' ? prev.data : undefined,
        }))
      })
    return () => controller.abort()
  }, [key, tick])

  useEffect(() => {
    if (!options.refreshMs) return
    const timer = window.setInterval(() => setTick((t) => t + 1), options.refreshMs)
    return () => window.clearInterval(timer)
  }, [options.refreshMs])

  const reload = useCallback(() => setTick((t) => t + 1), [])
  return { state, reload }
}
