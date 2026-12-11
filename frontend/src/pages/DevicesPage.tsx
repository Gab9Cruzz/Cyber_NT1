import { useState } from 'react'
import { Link } from 'react-router'
import BarList from '../charts/BarList.tsx'
import TrafficChart from '../charts/TrafficChart.tsx'
import { AsyncView, EmptyState } from '../components/StateViews.tsx'
import {
  inputClass,
  PageHeader,
  Pagination,
  Panel,
  RangeSelect,
  StatTile,
  tableClass,
  tdClass,
  thClass,
} from '../components/ui.tsx'
import { useApi } from '../hooks/useApi.ts'
import { useRange } from '../hooks/useRange.ts'
import {
  fetchBreakdown,
  fetchDevices,
  fetchSeries,
  fetchTotals,
  type Device,
  type DeviceQuery,
} from '../services/api.ts'
import { formatAgo, formatBytes, formatDateTime, stepsFor } from '../services/format.ts'

const PAGE_SIZE = 25

function DeviceDetail({ device, onClose }: { device: Device; onClose: () => void }) {
  const [range, setRange] = useRange('24h')
  const step = stepsFor(range).includes('hour') ? 'hour' : 'day'
  const totals = useApi(`dev-totals:${device.mac}:${range}`, (s) => fetchTotals(range, device.mac, s))
  const series = useApi(`dev-series:${device.mac}:${range}:${step}`, (s) => fetchSeries(range, step, device.mac, s))
  const services = useApi(`dev-services:${device.mac}:${range}`, (s) =>
    fetchBreakdown(range, 'service', { limit: 8, device: device.mac }, s),
  )

  return (
    <Panel
      title={
        <>
          {device.hostname || device.vendor || 'Dispositivo'} <span className="font-mono text-soc-muted">{device.mac}</span>
        </>
      }
      actions={
        <div className="flex items-center gap-3">
          <RangeSelect value={range} onChange={setRange} options={['1h', '24h', '7d', '30d']} />
          <button type="button" onClick={onClose} className="text-xs text-soc-muted hover:text-soc-text">
            Cerrar ✕
          </button>
        </div>
      }
    >
      <div className="grid gap-4 p-4 text-sm md:grid-cols-2">
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1">
          <dt className="text-soc-muted">IP</dt>
          <dd className="font-mono">{device.ips.join(', ') || '—'}</dd>
          <dt className="text-soc-muted">Fabricante</dt>
          <dd>{device.vendor ?? 'Desconocido'}</dd>
          <dt className="text-soc-muted">Primera vez</dt>
          <dd>{formatDateTime(device.first_seen)}</dd>
          <dt className="text-soc-muted">Última vez</dt>
          <dd>{formatDateTime(device.last_seen)}</dd>
          <dt className="text-soc-muted">Visibilidad</dt>
          <dd>
            {device.is_local_host
              ? 'Este equipo (tráfico completo)'
              : 'Solo el tráfico que intercambia con este equipo'}
          </dd>
        </dl>
        <AsyncView state={totals.state} onRetry={totals.reload}>
          {(data) => (
            <div className="grid grid-cols-2 gap-2">
              <StatTile label="Subida" value={formatBytes(data.totals.upload_bytes)} />
              <StatTile label="Bajada" value={formatBytes(data.totals.download_bytes)} />
            </div>
          )}
        </AsyncView>
      </div>
      <AsyncView state={series.state} onRetry={series.reload}>
        {(data) => <TrafficChart points={data.points} peaks={data.peaks} step={data.step} height={200} />}
      </AsyncView>
      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-soc-border px-4 pt-3">
        <h3 className="text-sm font-semibold">Servicios usados</h3>
        <span className="flex gap-3 text-xs">
          <Link className="text-soc-accent" to={`/connections?device=${encodeURIComponent(device.mac)}`}>
            Ver conexiones
          </Link>
          <Link className="text-soc-accent" to={`/alerts?device=${encodeURIComponent(device.mac)}`}>
            Ver alertas
          </Link>
        </span>
      </div>
      <AsyncView state={services.state} onRetry={services.reload}>
        {(data) => <BarList items={data.items} />}
      </AsyncView>
    </Panel>
  )
}

export default function DevicesPage() {
  const [search, setSearch] = useState('')
  const [query, setQuery] = useState<DeviceQuery>({ sort: 'last_seen', page: 1, page_size: PAGE_SIZE })
  const [selected, setSelected] = useState<Device | null>(null)
  const { state, reload } = useApi(`devices:${JSON.stringify(query)}`, (signal) => fetchDevices(query, signal), {
    refreshMs: 30_000,
  })

  return (
    <>
      <PageHeader title="Dispositivos conectados" subtitle="Equipos vistos en la red, con su consumo y actividad" />
      <div className="space-y-5">
        {selected ? <DeviceDetail device={selected} onClose={() => setSelected(null)} /> : null}
        <Panel
          actions={
            <form
              className="flex flex-wrap gap-2"
              onSubmit={(e) => {
                e.preventDefault()
                setQuery((q) => ({ ...q, q: search.trim() || undefined, page: 1 }))
              }}
            >
              <input
                className={inputClass}
                placeholder="Buscar MAC, IP, nombre o fabricante"
                aria-label="Buscar dispositivos"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
              <select
                aria-label="Ordenar por"
                className={inputClass}
                value={query.sort}
                onChange={(e) => setQuery((q) => ({ ...q, sort: e.target.value as DeviceQuery['sort'], page: 1 }))}
              >
                <option value="last_seen">Actividad reciente</option>
                <option value="bytes">Más tráfico</option>
                <option value="first_seen">Más nuevos</option>
                <option value="hostname">Nombre</option>
                <option value="mac">MAC</option>
              </select>
            </form>
          }
        >
          <AsyncView
            state={state}
            onRetry={reload}
            isEmpty={(data) => data.total === 0}
            empty={
              <EmptyState
                title={query.q ? 'Ningún dispositivo coincide con la búsqueda' : 'Aún no se ha visto ningún dispositivo'}
                hint={query.q ? undefined : 'Aparecerán cuando el agente capture tráfico.'}
              />
            }
          >
            {(data) => (
              <>
                <div className="overflow-x-auto">
                  <table className={tableClass}>
                    <thead>
                      <tr>
                        <th className={thClass}>Dispositivo</th>
                        <th className={thClass}>IP</th>
                        <th className={thClass}>Fabricante</th>
                        <th className={`${thClass} text-right`}>Enviado</th>
                        <th className={`${thClass} text-right`}>Recibido</th>
                        <th className={thClass}>Última actividad</th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.items.map((d) => (
                        <tr
                          key={d.mac}
                          className={`cursor-pointer border-t border-soc-border hover:bg-soc-border/30 ${
                            selected?.mac === d.mac ? 'bg-soc-accent/10' : ''
                          }`}
                          onClick={() => setSelected(d)}
                        >
                          <td className={tdClass}>
                            <button type="button" className="text-left hover:text-soc-accent">
                              {d.hostname ?? <span className="text-soc-muted">Sin nombre</span>}
                              {d.is_local_host ? <span className="ml-2 text-xs text-soc-accent">este equipo</span> : null}
                              <span className="block font-mono text-xs text-soc-muted">{d.mac}</span>
                            </button>
                          </td>
                          <td className={`${tdClass} font-mono text-xs`}>{d.ips.join(', ') || '—'}</td>
                          <td className={tdClass}>{d.vendor ?? '—'}</td>
                          <td className={`${tdClass} text-right font-mono`}>{formatBytes(d.bytes_sent)}</td>
                          <td className={`${tdClass} text-right font-mono`}>{formatBytes(d.bytes_received)}</td>
                          <td className={tdClass} title={formatDateTime(d.last_seen)}>
                            {formatAgo(d.last_seen)}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                <Pagination
                  page={data.page}
                  pageSize={data.page_size}
                  total={data.total}
                  onPage={(page) => setQuery((q) => ({ ...q, page }))}
                />
              </>
            )}
          </AsyncView>
        </Panel>
      </div>
    </>
  )
}
