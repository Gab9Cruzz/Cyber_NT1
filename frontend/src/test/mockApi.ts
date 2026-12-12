import { vi } from 'vitest'

export interface Call {
  method: string
  path: string
  query: URLSearchParams
  body: unknown
  headers: Record<string, string>
}

type Handler = (call: Call) => { status?: number; body?: unknown } | undefined

/**
 * Sustituye `fetch` por un enrutador de pruebas: "MÉTODO /ruta" -> respuesta.
 * Devuelve la lista de llamadas para comprobar lo que envió la interfaz.
 */
export function mockApi(routes: Record<string, Handler | { status?: number; body?: unknown }>): Call[] {
  const calls: Call[] = []
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: string, init: RequestInit = {}) => {
      const url = new URL(input, 'http://localhost')
      const method = (init.method ?? 'GET').toUpperCase()
      const path = url.pathname.replace(/^\/api\/v1/, '')
      const call: Call = {
        method,
        path,
        query: url.searchParams,
        body: typeof init.body === 'string' ? JSON.parse(init.body) : undefined,
        headers: (init.headers ?? {}) as Record<string, string>,
      }
      calls.push(call)
      const route = routes[`${method} ${path}`]
      const result = typeof route === 'function' ? route(call) : route
      if (!result) return new Response(JSON.stringify({ detail: 'No encontrado' }), { status: 404 })
      const status = result.status ?? 200
      return new Response(status === 204 ? null : JSON.stringify(result.body ?? null), {
        status,
        headers: { 'Content-Type': 'application/json' },
      })
    }),
  )
  return calls
}
