import type { ReactNode } from 'react'
import type { ApiState } from '../hooks/useApi.ts'

export function Loading({ label = 'Cargando…' }: { label?: string }) {
  return (
    <div role="status" aria-live="polite" className="flex items-center gap-3 p-6 text-sm text-soc-muted">
      <span className="h-4 w-4 animate-spin rounded-full border-2 border-soc-border border-t-soc-accent" />
      {label}
    </div>
  )
}

export function EmptyState({ title, hint }: { title: string; hint?: ReactNode }) {
  return (
    <div className="p-6 text-center text-sm">
      <p className="font-medium text-soc-text">{title}</p>
      {hint ? <p className="mt-1 text-soc-muted">{hint}</p> : null}
    </div>
  )
}

export function ErrorState({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div role="alert" className="flex flex-wrap items-center gap-3 p-6 text-sm text-soc-alert">
      <span>⚠ {message}</span>
      {onRetry ? (
        <button
          type="button"
          onClick={onRetry}
          className="rounded border border-soc-border px-2 py-1 text-soc-text hover:border-soc-accent"
        >
          Reintentar
        </button>
      ) : null}
    </div>
  )
}

interface AsyncViewProps<T> {
  state: ApiState<T>
  onRetry?: () => void
  isEmpty?: (data: T) => boolean
  empty?: ReactNode
  loadingLabel?: string
  children: (data: T) => ReactNode
}

/** Muestra carga, error (con reintento), vacío o el contenido según el estado. */
export function AsyncView<T>({ state, onRetry, isEmpty, empty, loadingLabel, children }: AsyncViewProps<T>) {
  if (state.kind === 'loading') return <Loading label={loadingLabel} />
  if (state.kind === 'error') {
    return (
      <>
        <ErrorState message={state.message} onRetry={onRetry} />
        {state.data !== undefined ? children(state.data) : null}
      </>
    )
  }
  if (isEmpty?.(state.data)) return <>{empty ?? <EmptyState title="Sin datos" />}</>
  return <>{children(state.data)}</>
}
