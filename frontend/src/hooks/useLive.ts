import { useEffect, useState } from 'react'
import { tokenStore, type LiveMetrics } from '../services/api.ts'

export type LiveConnectionState = 'connecting' | 'open' | 'closed' | 'unauthorized'

export interface LiveSample {
  ts: number
  bps_in: number
  bps_out: number
}

export const MAX_SAMPLES = 120

/** Añade una muestra a la ventana móvil (ignora duplicados y respeta el máximo). */
export function appendSample(samples: LiveSample[], metrics: LiveMetrics): LiveSample[] {
  const last = samples.at(-1)
  if (last && last.ts >= metrics.ts) return samples
  const next = [...samples, { ts: metrics.ts, bps_in: metrics.bps_in, bps_out: metrics.bps_out }]
  return next.length > MAX_SAMPLES ? next.slice(next.length - MAX_SAMPLES) : next
}

export function liveSocketUrl(location: Pick<Location, 'protocol' | 'host'> = window.location): string {
  const scheme = location.protocol === 'https:' ? 'wss' : 'ws'
  return `${scheme}://${location.host}/ws/live`
}

/**
 * Suscripción al WebSocket /ws/live. El token viaja como subprotocolo
 * ("bearer", token) porque el navegador no permite cabeceras en WebSocket.
 * Reconecta con espera creciente (máx. 30 s) salvo si el servidor rechaza el token.
 */
export function useLive(): {
  state: LiveConnectionState
  latest: LiveMetrics | null
  samples: LiveSample[]
} {
  const [state, setState] = useState<LiveConnectionState>('connecting')
  const [latest, setLatest] = useState<LiveMetrics | null>(null)
  const [samples, setSamples] = useState<LiveSample[]>([])

  useEffect(() => {
    let socket: WebSocket | null = null
    let retry = 0
    let timer: number | undefined
    let stopped = false

    const connect = () => {
      const token = tokenStore.get()
      if (!token) {
        setState('unauthorized')
        return
      }
      setState('connecting')
      socket = new WebSocket(liveSocketUrl(), ['bearer', token])
      socket.onopen = () => {
        retry = 0
        setState('open')
      }
      socket.onmessage = (event: MessageEvent<string>) => {
        try {
          const metrics = JSON.parse(event.data) as LiveMetrics
          setLatest(metrics)
          setSamples((prev) => appendSample(prev, metrics))
        } catch {
          // mensaje no válido: se ignora
        }
      }
      socket.onclose = (event: CloseEvent) => {
        if (stopped) return
        if (event.code === 1008) {
          setState('unauthorized')
          return
        }
        setState('closed')
        retry += 1
        timer = window.setTimeout(connect, Math.min(30_000, 1000 * 2 ** Math.min(retry, 5)))
      }
    }

    connect()
    return () => {
      stopped = true
      window.clearTimeout(timer)
      socket?.close()
    }
  }, [])

  return { state, latest, samples }
}
