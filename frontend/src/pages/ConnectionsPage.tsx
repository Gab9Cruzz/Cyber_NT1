import { useState, type FormEvent } from 'react'
import { useSearchParams } from 'react-router'
import { AsyncView, EmptyState } from '../components/StateViews.tsx'
import {
  buttonClass,
  inputClass,
  PageHeader,
  Pagination,
  Panel,
  RangeSelect,
  tableClass,
  tdClass,
  thClass,
} from '../components/ui.tsx'
import { useApi } from '../hooks/useApi.ts'
import { useRange } from '../hooks/useRange.ts'
import { fetchFlows, type FlowQuery } from '../services/api.ts'
import { DIRECTION_LABELS, formatBytes, formatDateTime, SCOPE_LABELS } from '../services/format.ts'

const PAGE_SIZE = 50
const TEXT_FILTERS = ['ip', 'port', 'protocol', 'service', 'domain', 'device'] as const
const FILTER_LABELS: Record<(typeof TEXT_FILTERS)[number], string> = {
  ip: 'IP',
  port: 'Puerto',
  protocol: 'Protocolo',
  service: 'Servicio',
  domain: 'Dominio',
  device: 'MAC del dispositivo',
}

export default function ConnectionsPage() {
  const [range, setRange] = useRange('24h')
  const [params, setParams] = useSearchParams()
  const [draft, setDraft] = useState<Record<string, string>>(() =>
    Object.fromEntries(TEXT_FILTERS.map((k) => [k, params.get(k) ?? ''])),
  )

  const port = Number(params.get('port'))
  const scope = params.get('scope')
  const direction = params.get('direction')
  const query: FlowQuery = {
    range,
    ip: params.get('ip') ?? undefined,
    port: params.get('port') && Number.isInteger(port) ? port : undefined,
    protocol: params.get('protocol') ?? undefined,
    service: params.get('service') ?? undefined,
    domain: params.get('domain') ?? undefined,
    device: params.get('device') ?? undefined,
    scope: scope === 'local' || scope === 'internet' ? scope : undefined,
    direction: direction === 'inbound' || direction === 'outbound' || direction === 'other' ? direction : undefined,
    page: Number(params.get('page') ?? 1) || 1,
    page_size: PAGE_SIZE,
  }
  const { state, reload } = useApi(`flows:${JSON.stringify(query)}`, (signal) => fetchFlows(query, signal))

  const update = (mutate: (p: URLSearchParams) => void) =>
    setParams(
      (prev) => {
        const copy = new URLSearchParams(prev)
        mutate(copy)
        copy.delete('page')
        return copy
      },
      { replace: true },
    )

  const apply = (event: FormEvent) => {
    event.preventDefault()
    update((p) => {
      for (const key of TEXT_FILTERS) {
        const value = draft[key]?.trim()
        if (value) p.set(key, value)
        else p.delete(key)
      }
    })
  }

  const clear = () => {
    setDraft(Object.fromEntries(TEXT_FILTERS.map((k) => [k, ''])))
    update((p) => {
      for (const key of [...TEXT_FILTERS, 'scope', 'direction']) p.delete(key)
    })
  }

  return (
    <>
      <PageHeader
        title="Historial de conexiones"
        subtitle="Flujos registrados (metadatos: IP, puertos, tamaños, tiempos y dominio; nunca contenido)"
        actions={<RangeSelect value={range} onChange={setRange} />}
      />
      <Panel
        title={
          <form onSubmit={apply} className="flex flex-wrap items-end gap-2 font-normal">
            {TEXT_FILTERS.map((key) => (
              <label key={key} className="text-xs text-soc-muted">
                <span className="mb-0.5 block">{FILTER_LABELS[key]}</span>
                <input
                  className={`${inputClass} w-36`}
                  inputMode={key === 'port' ? 'numeric' : undefined}
                  value={draft[key] ?? ''}
                  onChange={(e) => setDraft((d) => ({ ...d, [key]: e.target.value }))}
                />
              </label>
            ))}
            <label className="text-xs text-soc-muted">
              <span className="mb-0.5 block">Alcance</span>
              <select
                className={inputClass}
                value={query.scope ?? ''}
                onChange={(e) => update((p) => (e.target.value ? p.set('scope', e.target.value) : p.delete('scope')))}
              >
                <option value="">Todos</option>
                <option value="local">Local</option>
                <option value="internet">Internet</option>
              </select>
            </label>
            <label className="text-xs text-soc-muted">
              <span className="mb-0.5 block">Dirección</span>
              <select
                className={inputClass}
                value={query.direction ?? ''}
                onChange={(e) =>
                  update((p) => (e.target.value ? p.set('direction', e.target.value) : p.delete('direction')))
                }
              >
                <option value="">Todas</option>
                <option value="outbound">Saliente</option>
                <option value="inbound">Entrante</option>
                <option value="other">Otra</option>
              </select>
            </label>
            <button type="submit" className={buttonClass}>
              Filtrar
            </button>
            <button type="button" onClick={clear} className="px-2 py-1.5 text-sm text-soc-muted hover:text-soc-text">
              Limpiar
            </button>
          </form>
        }
      >
        <AsyncView
          state={state}
          onRetry={reload}
          isEmpty={(data) => data.total === 0}
          empty={<EmptyState title="No hay conexiones con estos filtros" hint="Prueba a ampliar el periodo." />}
        >
          {(data) => (
            <>
              <div className="overflow-x-auto">
                <table className={tableClass}>
                  <thead>
                    <tr>
                      <th className={thClass}>Inicio</th>
                      <th className={thClass}>Origen</th>
                      <th className={thClass}>Destino</th>
                      <th className={thClass}>Servicio</th>
                      <th className={thClass}>Dirección</th>
                      <th className={`${thClass} text-right`}>Enviado</th>
                      <th className={`${thClass} text-right`}>Recibido</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.items.map((f) => (
                      <tr key={f.id} className="border-t border-soc-border">
                        <td className={`${tdClass} whitespace-nowrap text-xs`}>{formatDateTime(f.first_seen)}</td>
                        <td className={`${tdClass} font-mono text-xs`}>
                          {f.src_ip}:{f.src_port}
                        </td>
                        <td className={`${tdClass} font-mono text-xs`}>
                          {f.domain ? <span className="block font-sans text-soc-text">{f.domain}</span> : null}
                          {f.dst_ip}:{f.dst_port}
                        </td>
                        <td className={tdClass}>
                          {f.service} <span className="text-xs text-soc-muted">({f.protocol})</span>
                        </td>
                        <td className={tdClass}>
                          {DIRECTION_LABELS[f.direction] ?? f.direction}
                          <span className="block text-xs text-soc-muted">{SCOPE_LABELS[f.traffic_scope] ?? f.traffic_scope}</span>
                        </td>
                        <td className={`${tdClass} text-right font-mono`}>{formatBytes(f.bytes_out)}</td>
                        <td className={`${tdClass} text-right font-mono`}>{formatBytes(f.bytes_in)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <Pagination
                page={data.page}
                pageSize={data.page_size}
                total={data.total}
                onPage={(page) =>
                  setParams(
                    (prev) => {
                      const copy = new URLSearchParams(prev)
                      copy.set('page', String(page))
                      return copy
                    },
                    { replace: true },
                  )
                }
              />
            </>
          )}
        </AsyncView>
      </Panel>
    </>
  )
}
