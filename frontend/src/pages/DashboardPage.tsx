import { Link } from 'react-router'
import BarList from '../charts/BarList.tsx'
import TrafficChart from '../charts/TrafficChart.tsx'
import CaptureBadge from '../components/CaptureBadge.tsx'
import { AsyncView } from '../components/StateViews.tsx'
import { PageHeader, Panel, RangeSelect, SeverityBadge, StatTile } from '../components/ui.tsx'
import { useApi } from '../hooks/useApi.ts'
import { useRange } from '../hooks/useRange.ts'
import { fetchDashboard, type DashboardSummary } from '../services/api.ts'
import { deviceLabel, formatBps, formatBytes, formatNumber, SEVERITY_ORDER } from '../services/format.ts'

function openAlerts(data: DashboardSummary): number {
  return Object.values(data.alerts_open).reduce((sum, n) => sum + (n ?? 0), 0)
}

export default function DashboardPage() {
  const [range, setRange] = useRange('24h')
  const { state, reload } = useApi(`dashboard:${range}`, (signal) => fetchDashboard(range, signal), {
    refreshMs: 15_000,
  })

  return (
    <>
      <PageHeader
        title="Dashboard"
        subtitle="Resumen del tráfico y de la seguridad de la red"
        actions={<RangeSelect value={range} onChange={setRange} />}
      />
      <AsyncView state={state} onRetry={reload} loadingLabel="Cargando resumen…">
        {(data) => (
          <div className="space-y-5">
            <div className="flex flex-wrap items-center gap-3">
              <CaptureBadge agent={data.capture} />
              {data.alerts_malicious_open > 0 ? (
                <Link
                  to="/alerts?classification=malicious"
                  className="rounded border border-soc-alert/60 bg-soc-alert/15 px-2.5 py-1 text-sm text-soc-alert"
                >
                  ⛔ {data.alerts_malicious_open} amenaza(s) confirmada(s) sin resolver
                </Link>
              ) : null}
            </div>

            <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
              <StatTile label="Tráfico total" value={formatBytes(data.totals.total_bytes)} hint={`${formatNumber(data.totals.packets)} paquetes`} />
              <StatTile label="Subida" value={formatBytes(data.totals.upload_bytes)} />
              <StatTile label="Bajada" value={formatBytes(data.totals.download_bytes)} />
              <StatTile
                label="Internet / local"
                value={formatBytes(data.totals.internet_bytes)}
                hint={`Local: ${formatBytes(data.totals.local_bytes)}`}
              />
              <StatTile
                label="Dispositivos"
                value={formatNumber(data.devices)}
                hint={data.live ? `Conexiones activas: ${formatNumber(data.active_connections)}` : 'Sin datos en vivo'}
              />
              <StatTile
                label="Alertas abiertas"
                value={formatNumber(openAlerts(data))}
                hint={
                  data.live ? `Ahora: ↑ ${formatBps(data.live.bps_out)} · ↓ ${formatBps(data.live.bps_in)}` : undefined
                }
              />
            </div>

            <Panel title="Tráfico en el periodo">
              <TrafficChart points={data.series} step={data.range.step} />
            </Panel>

            <div className="grid grid-cols-1 gap-5 lg:grid-cols-3">
              <Panel title="Dispositivos con más tráfico" actions={<Link to="/devices" className="text-xs text-soc-accent">Ver todos</Link>}>
                <BarList items={data.top_devices} label={deviceLabel} />
              </Panel>
              <Panel title="Protocolos">
                <BarList items={data.protocols} />
              </Panel>
              <Panel title="Servicios">
                <BarList items={data.services} />
              </Panel>
            </div>

            <Panel title="Alertas abiertas por severidad" actions={<Link to="/alerts" className="text-xs text-soc-accent">Ir a alertas</Link>}>
              <ul className="flex flex-wrap gap-4 p-4">
                {SEVERITY_ORDER.map((severity) => (
                  <li key={severity} className="flex items-center gap-2">
                    <SeverityBadge severity={severity} />
                    <span className="font-mono text-lg">{data.alerts_open[severity] ?? 0}</span>
                  </li>
                ))}
              </ul>
            </Panel>
          </div>
        )}
      </AsyncView>
    </>
  )
}
