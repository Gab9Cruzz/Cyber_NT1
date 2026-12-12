import { useState } from 'react'
import {
  Area,
  AreaChart,
  CartesianGrid,
  ReferenceDot,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import type { SeriesPoint } from '../services/api.ts'
import { formatBytes, formatDateTime, formatTick } from '../services/format.ts'
import { EmptyState } from '../components/StateViews.tsx'
import { tableClass, tdClass, thClass } from '../components/ui.tsx'
import { CHART } from './colors.ts'

interface Row {
  start: string
  upload: number
  download: number
  total: number
}

interface TooltipProps {
  active?: boolean
  payload?: ReadonlyArray<{ payload?: unknown }>
}

function ChartTooltip({ active, payload }: TooltipProps) {
  const row = payload?.[0]?.payload as Row | undefined
  if (!active || !row) return null
  return (
    <div className="rounded-md border border-soc-border bg-soc-bg/95 px-3 py-2 text-xs shadow-lg">
      <p className="mb-1 text-soc-muted">{formatDateTime(row.start)}</p>
      <p className="flex items-center gap-2 text-soc-text">
        <span className="inline-block h-2 w-2 rounded-sm" style={{ background: CHART.up }} />
        Subida <span className="ml-auto font-mono">{formatBytes(row.upload)}</span>
      </p>
      <p className="flex items-center gap-2 text-soc-text">
        <span className="inline-block h-2 w-2 rounded-sm" style={{ background: CHART.down }} />
        Bajada <span className="ml-auto font-mono">{formatBytes(row.download)}</span>
      </p>
      <p className="mt-1 border-t border-soc-border pt-1 text-soc-text">
        Total <span className="font-mono">{formatBytes(row.total)}</span>
      </p>
    </div>
  )
}

function Legend() {
  return (
    <div className="flex items-center gap-4 text-xs text-soc-muted">
      <span className="flex items-center gap-1.5">
        <span className="inline-block h-2.5 w-2.5 rounded-sm" style={{ background: CHART.up }} />
        Subida (saliente)
      </span>
      <span className="flex items-center gap-1.5">
        <span className="inline-block h-2.5 w-2.5 rounded-sm" style={{ background: CHART.down }} />
        Bajada (entrante)
      </span>
    </div>
  )
}

/**
 * Tráfico en el tiempo: subida y bajada apiladas (su suma es el total).
 * Los picos detectados se marcan con un punto; hay vista de tabla accesible.
 */
export default function TrafficChart({
  points,
  peaks = [],
  step,
  height = 260,
}: {
  points: SeriesPoint[]
  peaks?: SeriesPoint[]
  step: string
  height?: number
}) {
  const [asTable, setAsTable] = useState(false)
  const rows: Row[] = points.map((p) => ({
    start: p.start,
    upload: p.upload_bytes,
    download: p.download_bytes,
    total: p.upload_bytes + p.download_bytes,
  }))
  const hasTraffic = rows.some((r) => r.total > 0)
  const peakStarts = new Set(peaks.map((p) => p.start))

  return (
    <div className="p-4">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <Legend />
        <button
          type="button"
          onClick={() => setAsTable((v) => !v)}
          className="text-xs text-soc-muted underline-offset-2 hover:text-soc-text hover:underline"
        >
          {asTable ? 'Ver gráfico' : 'Ver tabla'}
        </button>
      </div>
      {!hasTraffic ? (
        <EmptyState title="Sin tráfico en este periodo" hint="Comprueba que el agente de captura y el worker estén en marcha." />
      ) : asTable ? (
        <div className="max-h-72 overflow-auto">
          <table className={tableClass}>
            <thead>
              <tr>
                <th className={thClass}>Inicio</th>
                <th className={`${thClass} text-right`}>Subida</th>
                <th className={`${thClass} text-right`}>Bajada</th>
                <th className={`${thClass} text-right`}>Total</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.start} className="border-t border-soc-border">
                  <td className={tdClass}>
                    {formatDateTime(r.start)}
                    {peakStarts.has(r.start) ? <span className="ml-2 text-soc-warn">▲ pico</span> : null}
                  </td>
                  <td className={`${tdClass} text-right font-mono`}>{formatBytes(r.upload)}</td>
                  <td className={`${tdClass} text-right font-mono`}>{formatBytes(r.download)}</td>
                  <td className={`${tdClass} text-right font-mono`}>{formatBytes(r.total)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <div style={{ height }} aria-label="Gráfico de tráfico en el tiempo" role="img">
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={rows} margin={{ top: 8, right: 8, bottom: 0, left: 0 }}>
              <CartesianGrid stroke={CHART.grid} strokeDasharray="0" vertical={false} />
              <XAxis
                dataKey="start"
                tickFormatter={(v: string) => formatTick(v, step)}
                stroke={CHART.axis}
                tick={{ fill: CHART.axis, fontSize: 11 }}
                tickLine={false}
                minTickGap={32}
              />
              <YAxis
                tickFormatter={(v: number) => formatBytes(v)}
                stroke={CHART.axis}
                tick={{ fill: CHART.axis, fontSize: 11 }}
                tickLine={false}
                axisLine={false}
                width={72}
              />
              <Tooltip content={<ChartTooltip />} cursor={{ stroke: CHART.axis, strokeWidth: 1 }} />
              <Area
                type="monotone"
                dataKey="upload"
                stackId="t"
                stroke={CHART.up}
                strokeWidth={2}
                fill={CHART.up}
                fillOpacity={0.35}
                isAnimationActive={false}
              />
              <Area
                type="monotone"
                dataKey="download"
                stackId="t"
                stroke={CHART.down}
                strokeWidth={2}
                fill={CHART.down}
                fillOpacity={0.35}
                isAnimationActive={false}
              />
              {rows
                .filter((r) => peakStarts.has(r.start))
                .map((r) => (
                  <ReferenceDot
                    key={r.start}
                    x={r.start}
                    y={r.total}
                    r={5}
                    fill={CHART.peak}
                    stroke={CHART.surface}
                    strokeWidth={2}
                  />
                ))}
            </AreaChart>
          </ResponsiveContainer>
        </div>
      )}
      {peaks.length > 0 && !asTable ? (
        <p className="mt-2 text-xs text-soc-muted">
          <span className="text-soc-warn">●</span> {peaks.length} pico(s) de tráfico inusual respecto a la media del periodo.
        </p>
      ) : null}
    </div>
  )
}
