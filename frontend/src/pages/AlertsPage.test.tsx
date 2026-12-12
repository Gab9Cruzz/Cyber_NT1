import { fireEvent, render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { afterEach, describe, expect, it, vi } from 'vitest'
import type { Alert } from '../services/api.ts'
import { mockApi } from '../test/mockApi.ts'
import AlertsPage from './AlertsPage.tsx'

afterEach(() => vi.unstubAllGlobals())

const ALERT: Alert = {
  id: 7,
  rule_id: 'beaconing',
  title: 'Beaconing hacia 203.0.113.99:8443',
  behavior: 'Conexiones periódicas',
  description: 'El equipo 192.168.1.10 contacta cada 30 s con 203.0.113.99.',
  reason: 'La regularidad sugiere un implante que consulta a su servidor de control.',
  classification: 'malicious',
  classification_label: 'Malicioso confirmado',
  severity: 'critical',
  confidence: 0.95,
  status: 'open',
  first_seen: '2026-01-01T10:00:00Z',
  last_seen: '2026-01-01T10:10:00Z',
  created_at: '2026-01-01T10:00:00Z',
  updated_at: '2026-01-01T10:10:00Z',
  src_ip: '192.168.1.10',
  dst_ip: '203.0.113.99',
  dst_port: 8443,
  device_mac: '02:00:00:00:00:10',
  domain: null,
  evidence: { interval_seconds: 30 },
  count: 20,
  notes: null,
}

function page(items: Alert[]) {
  return { items, total: items.length, page: 1, page_size: 25 }
}

describe('AlertsPage', () => {
  it('lee los filtros de la URL y los envía a la API', async () => {
    const calls = mockApi({ 'GET /alerts': { body: page([]) } })
    render(
      <MemoryRouter initialEntries={['/alerts?classification=malicious&rule=beaconing&range=30d']}>
        <AlertsPage />
      </MemoryRouter>,
    )
    expect(await screen.findByText('No hay alertas con estos filtros')).toBeInTheDocument()
    const query = calls[0].query
    expect(query.getAll('classification')).toEqual(['malicious'])
    expect(query.get('rule')).toBe('beaconing')
    expect(query.get('range')).toBe('30d')
    expect(screen.getByRole('button', { name: 'Malicioso confirmado' })).toHaveAttribute('aria-pressed', 'true')
  })

  it('muestra la explicación y permite reconocer una alerta', async () => {
    const calls = mockApi({
      'GET /alerts': { body: page([ALERT]) },
      'PATCH /alerts/7': (call) => ({ body: { ...ALERT, ...(call.body as object) } }),
    })
    render(
      <MemoryRouter initialEntries={['/alerts']}>
        <AlertsPage />
      </MemoryRouter>,
    )
    fireEvent.click(await screen.findByText(ALERT.title))
    expect(screen.getByText(ALERT.description)).toBeInTheDocument()
    expect(screen.getByText(ALERT.reason)).toBeInTheDocument()

    fireEvent.change(screen.getByLabelText('Notas'), { target: { value: 'Equipo aislado' } })
    fireEvent.click(screen.getByRole('button', { name: 'Reconocer' }))
    expect(await screen.findByText('Reconocida')).toBeInTheDocument()
    const patch = calls.find((c) => c.method === 'PATCH')
    expect(patch?.body).toEqual({ status: 'acknowledged', notes: 'Equipo aislado' })
    expect(screen.queryByRole('button', { name: 'Reconocer' })).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Resolver' })).toBeInTheDocument()
  })
})
