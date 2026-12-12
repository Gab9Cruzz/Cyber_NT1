import type { ReactNode } from 'react'
import type { AlertStatus, Classification, RangeName, Severity } from '../services/api.ts'
import { CLASSIFICATION_LABELS, SEVERITY_LABELS, STATUS_LABELS } from '../services/format.ts'

export function Panel({
  title,
  actions,
  children,
  className = '',
}: {
  title?: ReactNode
  actions?: ReactNode
  children: ReactNode
  className?: string
}) {
  return (
    <section className={`rounded-lg border border-soc-border bg-soc-panel ${className}`}>
      {title || actions ? (
        <header className="flex flex-wrap items-center justify-between gap-2 border-b border-soc-border px-4 py-3">
          {title ? <h2 className="text-sm font-semibold tracking-wide text-soc-text">{title}</h2> : <span />}
          {actions}
        </header>
      ) : null}
      <div>{children}</div>
    </section>
  )
}

export function PageHeader({ title, subtitle, actions }: { title: string; subtitle?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="mb-5 flex flex-wrap items-end justify-between gap-3">
      <div>
        <h1 className="text-xl font-semibold text-soc-text">{title}</h1>
        {subtitle ? <p className="mt-1 text-sm text-soc-muted">{subtitle}</p> : null}
      </div>
      {actions}
    </div>
  )
}

export function StatTile({ label, value, hint }: { label: string; value: ReactNode; hint?: ReactNode }) {
  return (
    <div className="rounded-lg border border-soc-border bg-soc-panel px-4 py-3">
      <p className="text-xs uppercase tracking-wider text-soc-muted">{label}</p>
      <p className="mt-1 font-mono text-2xl text-soc-text">{value}</p>
      {hint ? <p className="mt-1 text-xs text-soc-muted">{hint}</p> : null}
    </div>
  )
}

// Colores de estado reservados (bueno/aviso/serio/crítico), siempre con icono y texto.
const SEVERITY_STYLE: Record<Severity, { color: string; icon: string }> = {
  low: { color: 'text-soc-muted border-soc-border', icon: '•' },
  medium: { color: 'text-soc-warn border-soc-warn/50', icon: '▲' },
  high: { color: 'text-soc-serious border-soc-serious/50', icon: '◆' },
  critical: { color: 'text-soc-alert border-soc-alert/60', icon: '■' },
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  const style = SEVERITY_STYLE[severity]
  return (
    <span className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-xs font-medium ${style.color}`}>
      <span aria-hidden="true">{style.icon}</span>
      {SEVERITY_LABELS[severity]}
    </span>
  )
}

export function ClassificationBadge({ classification }: { classification: Classification }) {
  const color =
    classification === 'malicious'
      ? 'bg-soc-alert/15 text-soc-alert'
      : classification === 'suspicious'
        ? 'bg-soc-warn/10 text-soc-warn'
        : 'bg-soc-ok/10 text-soc-ok'
  const icon = classification === 'malicious' ? '⛔' : classification === 'suspicious' ? '⚠' : '✓'
  return (
    <span className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-xs font-medium ${color}`}>
      <span aria-hidden="true">{icon}</span>
      {CLASSIFICATION_LABELS[classification]}
    </span>
  )
}

export function AlertStatusBadge({ status }: { status: AlertStatus }) {
  const color = status === 'open' ? 'text-soc-accent' : status === 'acknowledged' ? 'text-soc-text' : 'text-soc-muted'
  return <span className={`text-xs ${color}`}>{STATUS_LABELS[status]}</span>
}

const RANGE_OPTIONS: { value: RangeName; label: string }[] = [
  { value: '1h', label: '1 h' },
  { value: '6h', label: '6 h' },
  { value: '24h', label: '24 h' },
  { value: '7d', label: '7 días' },
  { value: '30d', label: '30 días' },
  { value: '90d', label: '90 días' },
  { value: '365d', label: '1 año' },
]

export function RangeSelect({
  value,
  onChange,
  options = RANGE_OPTIONS.map((o) => o.value),
}: {
  value: RangeName
  onChange: (value: RangeName) => void
  options?: RangeName[]
}) {
  return (
    <div role="group" aria-label="Periodo" className="inline-flex overflow-hidden rounded-md border border-soc-border">
      {RANGE_OPTIONS.filter((o) => options.includes(o.value)).map((option) => (
        <button
          key={option.value}
          type="button"
          aria-pressed={value === option.value}
          onClick={() => onChange(option.value)}
          className={`px-2.5 py-1 text-xs ${
            value === option.value ? 'bg-soc-accent/20 text-soc-accent' : 'text-soc-muted hover:text-soc-text'
          }`}
        >
          {option.label}
        </button>
      ))}
    </div>
  )
}

export function Pagination({
  page,
  pageSize,
  total,
  onPage,
}: {
  page: number
  pageSize: number
  total: number
  onPage: (page: number) => void
}) {
  const pages = Math.max(1, Math.ceil(total / pageSize))
  const from = total === 0 ? 0 : (page - 1) * pageSize + 1
  const to = Math.min(total, page * pageSize)
  return (
    <nav aria-label="Paginación" className="flex items-center justify-between gap-3 px-4 py-3 text-xs text-soc-muted">
      <span>
        {from}–{to} de {total}
      </span>
      <span className="flex items-center gap-2">
        <button
          type="button"
          disabled={page <= 1}
          onClick={() => onPage(page - 1)}
          className="rounded border border-soc-border px-2 py-1 enabled:hover:border-soc-accent disabled:opacity-40"
        >
          Anterior
        </button>
        <span>
          Página {page} de {pages}
        </span>
        <button
          type="button"
          disabled={page >= pages}
          onClick={() => onPage(page + 1)}
          className="rounded border border-soc-border px-2 py-1 enabled:hover:border-soc-accent disabled:opacity-40"
        >
          Siguiente
        </button>
      </span>
    </nav>
  )
}

export const inputClass =
  'rounded-md border border-soc-border bg-soc-bg px-2.5 py-1.5 text-sm text-soc-text placeholder:text-soc-muted focus:border-soc-accent focus:outline-none'

export const buttonClass =
  'rounded-md border border-soc-accent/60 bg-soc-accent/15 px-3 py-1.5 text-sm text-soc-accent hover:bg-soc-accent/25 disabled:opacity-50'

export const tableClass = 'w-full text-left text-sm'
export const thClass = 'px-4 py-2 text-xs font-medium uppercase tracking-wider text-soc-muted'
export const tdClass = 'px-4 py-2 align-top'
