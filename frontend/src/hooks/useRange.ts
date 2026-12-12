import { useCallback } from 'react'
import { useSearchParams } from 'react-router'
import type { RangeName } from '../services/api.ts'

const VALID: RangeName[] = ['1h', '6h', '24h', '7d', '30d', '90d', '365d']

/** Periodo seleccionado, guardado en la URL (?range=) para poder compartir o recargar. */
export function useRange(fallback: RangeName = '24h'): [RangeName, (range: RangeName) => void] {
  const [params, setParams] = useSearchParams()
  const raw = params.get('range')
  const range = VALID.includes(raw as RangeName) ? (raw as RangeName) : fallback
  const setRange = useCallback(
    (next: RangeName) => {
      setParams(
        (prev) => {
          const copy = new URLSearchParams(prev)
          copy.set('range', next)
          copy.delete('page')
          return copy
        },
        { replace: true },
      )
    },
    [setParams],
  )
  return [range, setRange]
}
