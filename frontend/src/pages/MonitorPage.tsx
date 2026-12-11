import { Line, LineChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { CHART } from '../charts/colors.ts'
import CaptureBadge from '../components/CaptureBadge.tsx'
import { AsyncView, EmptyState } from '../components/StateViews.tsx'
import { PageHeader, Panel, StatTile, tableClass, tdClass, thClass } from '../components/ui.tsx'
import { useApi } from '../hooks/useApi.ts'
import { useLive, type LiveConnectionState, type LiveSample } from '../hooks/useLive.ts'
import { fetchCaptureStatus } from '../services/api.ts'
import { DIRECTION_LABELS, formatBps, formatBytes, formatNumber, SCOPE_LABELS } from '../services/format.ts'

const CONNECTION_LABEL: Record<LiveConnectionState, { text: string; color: string }> = {
  connecting: { text: 'Conectando…', color: 'text-soc-muted' },
  open: { text: '● En vivo', color: 'text-soc-ok' },
  closed: { text: '▲ Reconectando…', color: 'text-soc-warn' },
  unauthorized: { text: '■ Sesión no válida', color: 'text-soc-alert' },
}

const time = new Intl.DateTimeFormat('es-ES', { hour: '2-digit', minute: '2-digit', second: '2-digit' })

interface TooltipProps {
  active?: boolean
  payload?: ReadonlyArray<{ payload?: unknown }>
}

function RateTooltip({ active, payload }: TooltipProps) {
  const row = payload?.[0]?.payload as LiveSample | undefined
  if (!active || !row) return null
  return (
    <div className="rounded-md border border-soc-border bg-soc-bg/95 px-3 py-2 text-xs">
      <p className="mb-1 text-soc-muted">{time.format(new Date(row.ts * 1000))}</p>
      <p>
        <span style={{ color: CHART.up }}>■</span> Subida <span className="font-mono">{formatBps(row.bps_out)}</span>
      </p>
      <p>
        <span style={{ color: CHART.down }}>■</span> Bajada <span className="font-mono">{formatBps(row.bps_in)}</span>
      </p>
    </div>
  )
}

function RateChart({ samples }: { samples: LiveSample[] }) {
  if (samples.length < 2) {
    return <EmptyState title="Esperando datos en vivo" hint="El worker publica métricas cada pocos segundos." />
  }
  return (
    <div className="p-4">
      <div className="mb-2 flex gap-4 text-xs text-soc-muted">
        <span>
          <span style={{ color: CHART.up }}>■</span> Subida
        </span>
        <span>
          <span style={{ color: CHART.down }}>■</span> Bajada
        </span>
      </div>
      <div style={{ height: 220 }} role="img" aria-label="Velocidad en vivo">
        <ResponsiveContainer width="100%" height="100%">
          <LineChart data={samples} margin={{ top: 8, right: 8, bottom: 0, left: 0 }}>
            <CartesianGrid stroke={CHART.grid} vertical={false} />
            <XAxis
              dataKey="ts"
              tickFormatter={(v: number) => time.format(new Date(v * 1000))}
              stroke={CHART.axis}
              tick={{ fill: CHART.axis, fontSize: 11 }}
              tickLine={false}
              minTickGap={40}
            />
            <YAxis
              tickFormatter={(v: number) => formatBps(v)}
              stroke={CHART.axis}
              tick={{ fill: CHART.axis, fontSize: 11 }}
              tickLine={false}
              axisLine={false}
              width={80}
            />
            <Tooltip content={<RateTooltip />} />
            <Line type="monotone" dataKey="bps_out" stroke={CHART.up} strokeWidth={2} dot={false} isAnimationActive={false} />
            <Line type="monotone" dataKey="bps_in" stroke={CHART.down} strokeWidth={2} dot={false} isAnimationActive={false} />
          </LineChart>
        </ResponsiveContainer>
      </div>
    </div>
  )
}

export default function MonitorPage() {
  const live = useLive()
  const capture = useApi('capture', (signal) => fetchCaptureStatus(signal), { refreshMs: 10_000 })
  const latest = live.latest
  const connection = CONNECTION_LABEL[live.state]

  return (
    <>
      <PageHeader
        title="Monitor en vivo"
        subtitle="Velocidad, conexiones activas y protocolos de los últimos segundos"
        actions={<span className={`text-sm ${connection.color}`}>{connection.text}</span>}
      />
      <div className="space-y-5">
        <AsyncView state={capture.state} onRetry={capture.reload} loadingLabel="Consultando el agente…">
          {(data) => (
            <div className="flex flex-wrap items-center gap-3">
              <CaptureBadge agent={data.agent} />
              {data.agent ? (
                <span className="text-xs text-soc-muted">
                  {formatNumber(data.agent.packets)} paquetes capturados · {formatNumber(data.agent.malformed)} malformados
                  {data.agent.dropped > 0 ? ` · ${formatNumber(data.agent.dropped)} descartados (cola llena)` : ''}
                  {data.agent.scope === 'host_local' ? ' · alcance: solo este equipo' : ''}
                </span>
              ) : (
                <span className="text-xs text-soc-muted">
                  Inicia el agente con <code className="text-soc-text">python -m app.capture</code> (requiere Npcap en Windows).
                </span>
              )}
            </div>
          )}
        </AsyncView>

        <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
          <StatTile label="Subida" value={formatBps(latest?.bps_out)} />
          <StatTile label="Bajada" value={formatBps(latest?.bps_in)} />
          <StatTile label="Conexiones activas" value={formatNumber(latest?.active_flows)} />
          <StatTile label="Dispositivos vistos" value={formatNumber(latest?.devices)} />
        </div>

        <Panel title="Velocidad (últimos minutos)">
          <RateChart samples={live.samples} />
        </Panel>

        <div className="grid grid-cols-1 gap-5 lg:grid-cols-3">
          <Panel title="Protocolos (ventana actual)">
            {latest && Object.keys(latest.protocols).length > 0 ? (
              <ul className="divide-y divide-soc-border">
                {Object.entries(latest.protocols).map(([name, bytes]) => (
                  <li key={name} className="flex justify-between px-4 py-2 text-sm">
                    <span>{name}</span>
                    <span className="font-mono text-soc-muted">{formatBytes(bytes)}</span>
                  </li>
                ))}
              </ul>
            ) : (
              <EmptyState title="Sin paquetes en la ventana actual" />
            )}
          </Panel>
          <Panel title="Conexiones con más tráfico" className="lg:col-span-2">
            {latest && latest.top_connections.length > 0 ? (
              <div className="overflow-x-auto">
                <table className={tableClass}>
                  <thead>
                    <tr>
                      <th className={thClass}>Origen</th>
                      <th className={thClass}>Destino</th>
                      <th className={thClass}>Servicio</th>
                      <th className={thClass}>Dirección</th>
                      <th className={`${thClass} text-right`}>Bytes</th>
                    </tr>
                  </thead>
                  <tbody>
                    {latest.top_connections.map((c) => (
                      <tr key={`${c.src_ip}-${c.dst_ip}-${c.dst_port}-${c.protocol}`} className="border-t border-soc-border">
                        <td className={`${tdClass} font-mono text-xs`}>{c.src_ip}</td>
                        <td className={`${tdClass} font-mono text-xs`}>
                          {c.domain ? <span className="font-sans">{c.domain} </span> : null}
                          {c.dst_ip}:{c.dst_port}
                        </td>
                        <td className={tdClass}>
                          {c.service} <span className="text-xs text-soc-muted">({c.protocol})</span>
                        </td>
                        <td className={tdClass}>
                          {DIRECTION_LABELS[c.direction] ?? c.direction}
                          <span className="text-xs text-soc-muted"> · {SCOPE_LABELS[c.scope] ?? c.scope}</span>
                        </td>
                        <td className={`${tdClass} text-right font-mono`}>{formatBytes(c.bytes)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <EmptyState title="Sin conexiones activas" />
            )}
          </Panel>
        </div>
      </div>
    </>
  )
}
