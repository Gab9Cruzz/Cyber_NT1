import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { AppRoutes } from './App.tsx'
import AuthProvider from './auth/AuthProvider.tsx'
import { tokenStore } from './services/api.ts'
import { mockApi } from './test/mockApi.ts'

afterEach(() => {
  vi.unstubAllGlobals()
  tokenStore.clear()
})

function renderApp() {
  return render(
    <MemoryRouter initialEntries={['/settings']}>
      <AuthProvider>
        <AppRoutes />
      </AuthProvider>
    </MemoryRouter>,
  )
}

const SETTINGS = {
  settings: {
    retention_minute_days: 7,
    retention_hour_days: 90,
    retention_day_days: 730,
    retention_flows_days: 30,
    retention_alerts_days: 365,
    retention_reports_days: 365,
    daily_report_enabled: true,
    daily_report_hour: 1,
  },
  readonly: { api_host: '127.0.0.1', timezone: 'UTC', llm_enabled: false, visibility_scope: 'host_local' },
}

describe('flujo de autenticación', () => {
  it('obliga a cambiar la contraseña inicial antes de entrar al panel', async () => {
    let mustChange = true
    const calls = mockApi({
      'GET /health': { body: { status: 'ok', version: '0.1.0' } },
      'POST /auth/login': { body: { access_token: 'tok', token_type: 'bearer', expires_in: 3600, must_change_password: true } },
      'GET /auth/me': () => ({ body: { username: 'admin', must_change_password: mustChange, last_login: null } }),
      'POST /auth/change-password': () => {
        mustChange = false
        return { body: { access_token: 'tok-nuevo', token_type: 'bearer', expires_in: 3600, must_change_password: false } }
      },
      'GET /settings': { body: SETTINGS },
    })
    renderApp()

    fireEvent.change(await screen.findByLabelText('Contraseña'), { target: { value: 'inicial-generada' } })
    fireEvent.click(screen.getByRole('button', { name: 'Iniciar sesión' }))
    expect(await screen.findByText('Cambia la contraseña inicial')).toBeInTheDocument()
    expect(screen.queryByRole('navigation', { name: 'Secciones' })).not.toBeInTheDocument()
    expect(tokenStore.get()).toBe('tok')

    fireEvent.change(screen.getByLabelText('Contraseña actual'), { target: { value: 'inicial-generada' } })
    fireEvent.change(screen.getByLabelText(/Contraseña nueva/), { target: { value: 'corta' } })
    fireEvent.change(screen.getByLabelText('Repite la contraseña nueva'), { target: { value: 'corta' } })
    fireEvent.click(screen.getByRole('button', { name: 'Cambiar contraseña' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('al menos 10 caracteres')
    expect(calls.some((c) => c.path === '/auth/change-password')).toBe(false)

    fireEvent.change(screen.getByLabelText(/Contraseña nueva/), { target: { value: 'una-clave-larga-1' } })
    fireEvent.change(screen.getByLabelText('Repite la contraseña nueva'), { target: { value: 'una-clave-larga-1' } })
    fireEvent.click(screen.getByRole('button', { name: 'Cambiar contraseña' }))

    expect(await screen.findByRole('navigation', { name: 'Secciones' })).toBeInTheDocument()
    expect(await screen.findByText('Retención de datos (días)')).toBeInTheDocument()
    const change = calls.find((c) => c.path === '/auth/change-password')
    expect(change?.body).toEqual({ current_password: 'inicial-generada', new_password: 'una-clave-larga-1' })
    // El servidor invalida el token anterior: el panel debe usar el nuevo.
    expect(tokenStore.get()).toBe('tok-nuevo')
    const afterChange = calls.filter((c) => c.path === '/settings')
    expect(afterChange.length).toBeGreaterThan(0)
    expect(afterChange.every((c) => c.headers.Authorization === 'Bearer tok-nuevo')).toBe(true)
  })

  it('muestra el error del servidor si las credenciales no son válidas', async () => {
    mockApi({
      'GET /health': { body: { status: 'ok', version: '0.1.0' } },
      'POST /auth/login': { status: 401, body: { detail: 'Usuario o contraseña incorrectos' } },
    })
    renderApp()
    fireEvent.change(await screen.findByLabelText('Contraseña'), { target: { value: 'mala' } })
    fireEvent.click(screen.getByRole('button', { name: 'Iniciar sesión' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Usuario o contraseña incorrectos')
    expect(tokenStore.get()).toBeNull()
  })

  it('vuelve al login con aviso cuando el token caduca', async () => {
    tokenStore.set('viejo')
    let meCalls = 0
    mockApi({
      'GET /health': { body: { status: 'ok', version: '0.1.0' } },
      'GET /auth/me': () => {
        meCalls += 1
        return { body: { username: 'admin', must_change_password: false, last_login: null } }
      },
      'GET /settings': { status: 401, body: { detail: 'No autenticado o sesión caducada' } },
    })
    renderApp()
    expect(await screen.findByText('La sesión ha caducado. Vuelve a iniciar sesión.')).toBeInTheDocument()
    expect(meCalls).toBe(1)
    expect(tokenStore.get()).toBeNull()
    await waitFor(() => expect(screen.getByRole('button', { name: 'Iniciar sesión' })).toBeInTheDocument())
  })
})
