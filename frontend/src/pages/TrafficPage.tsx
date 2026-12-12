import { useState } from 'react'
import BarList from '../charts/BarList.tsx'
import TrafficChart from '../charts/TrafficChart.tsx'
import { AsyncView } from '../components/StateViews.tsx'
import { PageHeader, Panel, RangeSelect, StatTile, tableClass, tdClass, thClass } from '../components/ui.tsx'
import { useApi } from '../hooks/useApi.ts'
import { useRange } from '../hooks/useRange.ts'
import {
  fetchBreakdown,
  fetchSeries,
  fetchTotals,
  type BreakdownItem,
  type Dimension,
  type SeriesStep,
} from '../services/api.ts'
import {
  deviceLabel,
  DIMENSION_LABELS,
  formatBytes,
  formatNumber,
  formatPercent,
  labelFor,
  stepsFor,
} from '../services/format.ts'

const STEP_LABELS: Record<SeriesStep, string> = {
  minute: 'Por minuto',
  hour: 'Por hora',
  day: 'Por día',
  week: 'Por semana',
  month: 'Por mes',
}

const DIMENSIONS: Dimension[] = ['protocol', 'service', 'device', 'ip', 'traffic_scope', 'direction']

function itemLabel(dimension: Dimension) {
  return (item: BreakdownItem) => (dimension === 'device' ? deviceLabel(item) : labelFor(dimension, item.key))
}

export default function TrafficPage() {
  const [range, setRange] = useRange('24h')
  const steps = stepsFor(range)
  const [preferredStep, setStep] = useState<SeriesStep>('hour')
  const step = steps.includes(preferredStep) ? preferredStep : steps[0]
  const [dimension, setDimension] = useState<Dimension>('protocol')

  const totals = useApi(`totals:${range}`, (signal) => fetchTotals(range, undefined, signal))
  const series = useApi(`series:${range}:${step}`, (signal) => fetchSeries(range, step, undefined, signal))
  const breakdown = useApi(`breakdown:${range}:${dimension}`, (signal) =>
    fetchBreakdown(range, dimension, { limit: 15 }, signal),
  )

  return (
    <>
      <PageHeader
        title="Analítica de tráfico"
        subtitle="Consumo de ancho de banda por periodo, protocolo, servicio y dispositivo"
        actions={<RangeSelect value={range} onChange={setRange} />}
      />
      <div className="space-y-5">
        <AsyncView state={totals.state} onRetry={totals.reload}>
          {(data) => (
            <>
              <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
                <StatTile label="Total" value={formatBytes(data.totals.total_bytes)} hint={`${formatNumber(data.totals.packets)} paquetes`} />
                <StatTile label="Subida" value={formatBytes(data.totals.upload_bytes)} />
                <StatTile label="Bajada" value={formatBytes(data.totals.download_bytes)} />
                <StatTile label="Internet" value={formatBytes(data.totals.internet_bytes)} />
                <StatTile label="Red local" value={formatBytes(data.totals.local_bytes)} />
                <StatTile label="Otro (difusión)" value={formatBytes(data.totals.other_bytes)} />
              </div>
              <p className="mt-2 text-xs text-soc-muted">{data.visibility_note}</p>
            </>
          )}
        </AsyncView>

        <Panel
          title="Evolución"
          actions={
            <select
              aria-label="Agrupación"
              value={step}
              onChange={(e) => setStep(e.target.value as SeriesStep)}
              className="rounded border border-soc-border bg-soc-bg px-2 py-1 text-xs"
            >
              {steps.map((s) => (
                <option key={s} value={s}>
                  {STEP_LABELS[s]}
                </option>
              ))}
            </select>
          }
        >
          <AsyncView state={series.state} onRetry={series.reload}>
            {(data) => <TrafficChart points={data.points} peaks={data.peaks} step={data.step} height={300} />}
          </AsyncView>
        </Panel>

        <Panel
          title="Reparto del tráfico"
          actions={
            <div role="tablist" aria-label="Dimensión" className="flex flex-wrap gap-1">
              {DIMENSIONS.map((d) => (
                <button
                  key={d}
                  type="button"
                  role="tab"
                  aria-selected={dimension === d}
                  onClick={() => setDimension(d)}
                  className={`rounded px-2 py-1 text-xs ${
                    dimension === d ? 'bg-soc-accent/20 text-soc-accent' : 'text-soc-muted hover:text-soc-text'
                  }`}
                >
                  {DIMENSION_LABELS[d]}
                </button>
              ))}
            </div>
          }
        >
          <AsyncView state={breakdown.state} onRetry={breakdown.reload}>
            {(data) => (
              <div className="grid grid-cols-1 gap-2 lg:grid-cols-2">
                <BarList items={data.items} label={itemLabel(dimension)} />
                {data.items.length > 0 ? (
                  <div className="overflow-x-auto">
                    <table className={tableClass}>
                      <thead>
                        <tr>
                          <th className={thClass}>{DIMENSION_LABELS[dimension]}</th>
                          <th className={`${thClass} text-right`}>Subida</th>
                          <th className={`${thClass} text-right`}>Bajada</th>
                          <th className={`${thClass} text-right`}>Cuota</th>
                        </tr>
                      </thead>
                      <tbody>
                        {data.items.map((item) => (
                          <tr key={item.key} className="border-t border-soc-border">
                            <td className={`${tdClass} max-w-56 truncate`}>{itemLabel(dimension)(item)}</td>
                            <td className={`${tdClass} text-right font-mono`}>{formatBytes(item.upload_bytes)}</td>
                            <td className={`${tdClass} text-right font-mono`}>{formatBytes(item.download_bytes)}</td>
                            <td className={`${tdClass} text-right font-mono`}>{formatPercent(item.share)}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : null}
              </div>
            )}
          </AsyncView>
        </Panel>
      </div>
    </>
  )
}
