import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import StatusBadge from './StatusBadge.tsx'

describe('StatusBadge', () => {
  it('muestra la versión cuando la API está operativa', () => {
    render(<StatusBadge state={{ kind: 'ok', data: { status: 'ok', version: '0.1.0' } }} />)
    expect(screen.getByRole('status')).toHaveTextContent('API operativa · v0.1.0')
  })

  it('muestra el error cuando la API no responde', () => {
    render(<StatusBadge state={{ kind: 'error', message: 'La API respondió 502' }} />)
    expect(screen.getByRole('status')).toHaveTextContent('API no disponible: La API respondió 502')
  })
})
