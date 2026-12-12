import type { ReactNode } from 'react'
import type { BreakdownItem } from '../services/api.ts'
import { formatBytes, formatPercent } from '../services/format.ts'
import { EmptyState } from '../components/StateViews.tsx'
import { CHART } from './colors.ts'

/**
 * Ranking horizontal de una sola magnitud (un tono): etiqueta, barra y valor.
 * Es HTML accesible (lista), con el detalle de subida/bajada en el título.
 */
export default function BarList({
  items,
  label = (item) => item.key || '(sin valor)',
  emptyTitle = 'Sin datos en este periodo',
}: {
  items: BreakdownItem[]
  label?: (item: BreakdownItem) => ReactNode
  emptyTitle?: string
}) {
  if (items.length === 0) return <EmptyState title={emptyTitle} />
  const max = Math.max(...items.map((i) => i.bytes), 1)
  return (
    <ul className="space-y-2.5 p-4">
      {items.map((item) => (
        <li
          key={item.key}
          title={`Subida ${formatBytes(item.upload_bytes)} · Bajada ${formatBytes(item.download_bytes)} · ${item.packets} paquetes`}
        >
          <div className="mb-1 flex items-baseline justify-between gap-3 text-sm">
            <span className="truncate text-soc-text">{label(item)}</span>
            <span className="shrink-0 font-mono text-xs text-soc-muted">
              {formatBytes(item.bytes)} · {formatPercent(item.share)}
            </span>
          </div>
          <div className="h-2 rounded-sm bg-soc-border/60">
            <div
              className="h-2 rounded-sm"
              style={{ width: `${Math.max(1.5, (item.bytes / max) * 100)}%`, background: CHART.bar }}
            />
          </div>
        </li>
      ))}
    </ul>
  )
}
