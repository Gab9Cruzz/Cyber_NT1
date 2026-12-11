import { afterEach, describe, expect, it, vi } from 'vitest'
import { mockApi } from '../test/mockApi.ts'
import { ApiError, apiFetch, buildQuery, downloadFile, setUnauthorizedHandler, tokenStore } from './api.ts'

afterEach(() => {
  vi.unstubAllGlobals()
  tokenStore.clear()
  setUnauthorizedHandler(null)
})

describe('buildQuery', () => {
  it('omite vacíos y repite las listas', () => {
    expect(buildQuery({ range: '24h', status: ['open', 'acknowledged'], ip: '', device: undefined, page: 2 })).toBe(
      '?range=24h&status=open&status=acknowledged&page=2',
    )
    expect(buildQuery({})).toBe('')
  })
})

describe('apiFetch', () => {
  it('envía el token Bearer guardado', async () => {
    tokenStore.set('abc')
    const calls = mockApi({ 'GET /devices': { body: { items: [] } } })
    await apiFetch('/devices', { query: { q: 'pc' } })
    expect(calls[0].headers.Authorization).toBe('Bearer abc')
    expect(calls[0].query.get('q')).toBe('pc')
  })

  it('convierte el detalle de FastAPI en un mensaje legible', async () => {
    mockApi({ 'PUT /settings': { status: 422, body: { detail: [{ loc: ['body'], msg: 'minutos <= horas' }] } } })
    await expect(apiFetch('/settings', { method: 'PUT', body: {} })).rejects.toMatchObject({
      status: 422,
      message: 'minutos <= horas',
    })
  })

  it('avisa de la sesión caducada solo si había token', async () => {
    const handler = vi.fn<() => void>()
    setUnauthorizedHandler(handler)
    mockApi({ 'GET /alerts': { status: 401, body: { detail: 'No autenticado o sesión caducada' } } })
    await expect(apiFetch('/alerts')).rejects.toBeInstanceOf(ApiError)
    expect(handler).not.toHaveBeenCalled()
    tokenStore.set('caducado')
    await expect(apiFetch('/alerts')).rejects.toThrow('sesión caducada')
    expect(handler).toHaveBeenCalledOnce()
  })

  it('distingue la API caída de un error HTTP', async () => {
    vi.stubGlobal('fetch', vi.fn<() => Promise<Response>>(() => Promise.reject(new TypeError('Failed to fetch'))))
    await expect(apiFetch('/health', { auth: false })).rejects.toMatchObject({
      status: 0,
      message: 'No se pudo contactar con la API',
    })
  })
})

describe('downloadFile', () => {
  it('descarga con token y usa el nombre del servidor', async () => {
    tokenStore.set('tok')
    const fetchMock = vi.fn<(input: string, init?: RequestInit) => Promise<Response>>(
      async () =>
        new Response('a,b\r\n', {
          status: 200,
          headers: { 'Content-Disposition': 'attachment; filename="netsentinel-flows-1.csv"' },
        }),
    )
    vi.stubGlobal('fetch', fetchMock)
    const createUrl = vi.fn<() => string>(() => 'blob:x')
    vi.stubGlobal('URL', Object.assign(URL, { createObjectURL: createUrl, revokeObjectURL: vi.fn<() => void>() }))
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})

    const name = await downloadFile('/export/flows', { format: 'csv', range: '24h' }, 'x.csv')
    expect(name).toBe('netsentinel-flows-1.csv')
    expect(fetchMock).toHaveBeenCalledWith('/api/v1/export/flows?format=csv&range=24h', {
      headers: { Authorization: 'Bearer tok' },
    })
    expect(createUrl).toHaveBeenCalledOnce()
    expect(click).toHaveBeenCalledOnce()
    click.mockRestore()
  })
})
