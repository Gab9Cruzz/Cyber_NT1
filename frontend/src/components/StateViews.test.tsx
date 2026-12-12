import { fireEvent, render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { AsyncView } from './StateViews.tsx'

describe('AsyncView', () => {
  it('muestra carga, vacío, contenido y error con reintento', () => {
    const child = (data: number[]) => <p>{data.length} elementos</p>
    const isEmpty = (data: number[]) => data.length === 0

    const { rerender } = render(
      <AsyncView state={{ kind: 'loading' }} isEmpty={isEmpty}>
        {child}
      </AsyncView>,
    )
    expect(screen.getByRole('status')).toHaveTextContent('Cargando')

    rerender(
      <AsyncView state={{ kind: 'ok', data: [], refreshing: false }} isEmpty={isEmpty}>
        {child}
      </AsyncView>,
    )
    expect(screen.getByText('Sin datos')).toBeInTheDocument()

    rerender(
      <AsyncView state={{ kind: 'ok', data: [1, 2], refreshing: false }} isEmpty={isEmpty}>
        {child}
      </AsyncView>,
    )
    expect(screen.getByText('2 elementos')).toBeInTheDocument()

    const retry = vi.fn<() => void>()
    rerender(
      <AsyncView state={{ kind: 'error', message: 'La API respondió 500', data: [1] }} onRetry={retry}>
        {child}
      </AsyncView>,
    )
    expect(screen.getByRole('alert')).toHaveTextContent('La API respondió 500')
    expect(screen.getByText('1 elementos')).toBeInTheDocument() // conserva los últimos datos
    fireEvent.click(screen.getByRole('button', { name: 'Reintentar' }))
    expect(retry).toHaveBeenCalledOnce()
  })
})
