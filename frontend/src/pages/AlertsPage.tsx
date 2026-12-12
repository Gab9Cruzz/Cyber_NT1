import { useState } from 'react'
import { useSearchParams } from 'react-router'
import { AsyncView, EmptyState } from '../components/StateViews.tsx'
import {
  AlertStatusBadge,
  buttonClass,
  ClassificationBadge,
  inputClass,
  PageHeader,
  Pagination,
  Panel,
  RangeSelect,
  SeverityBadge,
} from '../components/ui.tsx'
import { useApi } from '../hooks/useApi.ts'
import { useRange } from '../hooks/useRange.ts'
import {
  fetchAlerts,
  updateAlert,
  type Alert,
  type AlertQuery,
  type AlertStatus,
  type Classification,
  type Severity,
} from '../services/api.ts'
import {
  CLASSIFICATION_LABELS,
  formatAgo,
  formatDateTime,
  SEVERITY_LABELS,
  SEVERITY_ORDER,
  STATUS_LABELS,
} from '../services/format.ts'

const PAGE_SIZE = 25
const STATUSES: AlertStatus[] = ['open', 'acknowledged', 'resolved', 'false_positive']
const CLASSIFICATIONS: Classification[] = ['malicious', 'suspicious', 'normal']

function listParam<T extends string>(params: URLSearchParams, key: string, allowed: readonly T[]): T[] {
  return params.getAll(key).filter((v): v is T => (allowed as readonly string[]).includes(v))
}

const ACTIONS: { status: AlertStatus; label: string; from: AlertStatus[] }[] = [
  { status: 'acknowledged', label: 'Reconocer', from: ['open'] },
  { status: 'resolved', label: 'Resolver', from: ['open', 'acknowledged'] },
  { status: 'false_positive', label: 'Falso positivo', from: ['open', 'acknowledged'] },
  { status: 'open', label: 'Reabrir', from: ['acknowledged', 'resolved', 'false_positive'] },
]

function AlertDetail({ alert, onChanged }: { alert: Alert; onChanged: (alert: Alert) => void }) {
  const [notes, setNotes] = useState(alert.notes ?? '')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const apply = async (changes: { status?: AlertStatus; notes?: string }) => {
    setBusy(true)
    setError(null)
    try {
      onChanged(await updateAlert(alert.id, changes))
    } catch (err) {
      setError(err instanceof Error ? err.message : 'No se pudo actualizar la alerta')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="space-y-3 border-t border-soc-border bg-soc-bg/40 px-4 py-4 text-sm">
      <p>{alert.description}</p>
      <p className="text-soc-muted">
        <span className="font-medium text-soc-text">Por qué: </span>
        {alert.reason}
      </p>
      <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-xs">
        <dt className="text-soc-muted">Comportamiento</dt>
        <dd>{alert.behavior}</dd>
        <dt className="text-soc-muted">Origen → destino</dt>
        <dd className="font-mono">
          {alert.src_ip ?? '—'} → {alert.domain ?? alert.dst_ip ?? '—'}
          {alert.dst_port !== null ? `:${alert.dst_port}` : ''}
        </dd>
        <dt className="text-soc-muted">Confianza</dt>
        <dd>{Math.round(alert.confidence * 100)} %</dd>
        <dt className="text-soc-muted">Primera / última vez</dt>
        <dd>
          {formatDateTime(alert.first_seen)} · {formatDateTime(alert.last_seen)} ({alert.count} evento(s))
        </dd>
      </dl>
      <details>
        <summary className="cursor-pointer text-xs text-soc-muted hover:text-soc-text">Evidencia técnica</summary>
        <pre className="mt-2 max-h-64 overflow-auto rounded bg-soc-bg p-3 font-mono text-xs">
          {JSON.stringify(alert.evidence, null, 2)}
        </pre>
      </details>
      <label className="block">
        <span className="mb-1 block text-xs text-soc-muted">Notas</span>
        <textarea
          className={`${inputClass} w-full`}
          rows={2}
          maxLength={4000}
          value={notes}
          onChange={(e) => setNotes(e.target.value)}
        />
      </label>
      <div className="flex flex-wrap gap-2">
        {ACTIONS.filter((a) => a.from.includes(alert.status)).map((action) => (
          <button
            key={action.status}
            type="button"
            className={buttonClass}
            disabled={busy}
            onClick={() => apply({ status: action.status, notes })}
          >
            {action.label}
          </button>
        ))}
        <button
          type="button"
          className="rounded-md border border-soc-border px-3 py-1.5 text-sm hover:border-soc-accent disabled:opacity-50"
          disabled={busy || notes === (alert.notes ?? '')}
          onClick={() => apply({ notes })}
        >
          Guardar notas
        </button>
      </div>
      {error ? (
        <p role="alert" className="text-soc-alert">
          {error}
        </p>
      ) : null}
    </div>
  )
}

function FilterChips<T extends string>({
  label,
  options,
  selected,
  render,
  onToggle,
}: {
  label: string
  options: readonly T[]
  selected: T[]
  render: (value: T) => string
  onToggle: (value: T) => void
}) {
  return (
    <div role="group" aria-label={label} className="flex flex-wrap items-center gap-1">
      <span className="mr-1 text-xs text-soc-muted">{label}:</span>
      {options.map((o) => (
        <button
          key={o}
          type="button"
          aria-pressed={selected.includes(o)}
          onClick={() => onToggle(o)}
          className={`rounded border px-2 py-0.5 text-xs ${
            selected.includes(o)
              ? 'border-soc-accent/60 bg-soc-accent/15 text-soc-accent'
              : 'border-soc-border text-soc-muted hover:text-soc-text'
          }`}
        >
          {render(o)}
        </button>
      ))}
    </div>
  )
}

export default function AlertsPage() {
  const [range, setRange] = useRange('7d')
  const [params, setParams] = useSearchParams()
  const [expanded, setExpanded] = useState<number | null>(null)
  const [overrides, setOverrides] = useState<Record<number, Alert>>({})

  const query: AlertQuery = {
    range,
    status: listParam(params, 'status', STATUSES),
    severity: listParam(params, 'severity', SEVERITY_ORDER),
    classification: listParam(params, 'classification', CLASSIFICATIONS),
    rule: params.get('rule') ?? undefined,
    device: params.get('device') ?? undefined,
    ip: params.get('ip') ?? undefined,
    page: Number(params.get('page') ?? 1) || 1,
    page_size: PAGE_SIZE,
  }
  const key = `alerts:${JSON.stringify(query)}`
  const { state, reload } = useApi(key, (signal) => fetchAlerts(query, signal), { refreshMs: 30_000 })

  const update = (mutate: (p: URLSearchParams) => void) =>
    setParams(
      (prev) => {
        const copy = new URLSearchParams(prev)
        mutate(copy)
        return copy
      },
      { replace: true },
    )
  const toggle = (name: string, value: string) =>
    update((p) => {
      const values = p.getAll(name)
      p.delete(name)
      for (const v of values.includes(value) ? values.filter((x) => x !== value) : [...values, value]) p.append(name, v)
      p.delete('page')
    })
  const removeParam = (name: string) =>
    update((p) => {
      p.delete(name)
      p.delete('page')
    })

  const onChanged = (alert: Alert) => setOverrides((o) => ({ ...o, [alert.id]: alert }))

  return (
    <>
      <PageHeader
        title="Alertas de seguridad"
        subtitle="Cada alerta explica qué se vio, por qué es relevante y qué hacer"
        actions={<RangeSelect value={range} onChange={setRange} />}
      />
      <Panel
        title={
          <div className="flex flex-col gap-2">
            <FilterChips
              label="Estado"
              options={STATUSES}
              selected={query.status ?? []}
              render={(s) => STATUS_LABELS[s]}
              onToggle={(s) => toggle('status', s)}
            />
            <FilterChips
              label="Severidad"
              options={SEVERITY_ORDER}
              selected={query.severity ?? []}
              render={(s: Severity) => SEVERITY_LABELS[s]}
              onToggle={(s) => toggle('severity', s)}
            />
            <FilterChips
              label="Clasificación"
              options={CLASSIFICATIONS}
              selected={query.classification ?? []}
              render={(c) => CLASSIFICATION_LABELS[c]}
              onToggle={(c) => toggle('classification', c)}
            />
            {(['rule', 'device', 'ip'] as const)
              .filter((name) => params.get(name))
              .map((name) => (
                <span key={name} className="text-xs font-normal text-soc-muted">
                  Filtro {name === 'rule' ? 'regla' : name === 'device' ? 'dispositivo' : 'IP'}:{' '}
                  <span className="font-mono text-soc-text">{params.get(name)}</span>{' '}
                  <button type="button" className="text-soc-accent" onClick={() => removeParam(name)}>
                    quitar ✕
                  </button>
                </span>
              ))}
          </div>
        }
      >
        <AsyncView
          state={state}
          onRetry={reload}
          isEmpty={(data) => data.total === 0}
          empty={<EmptyState title="No hay alertas con estos filtros" hint="Prueba a ampliar el periodo o quitar filtros." />}
        >
          {(data) => (
            <>
              <ul className="divide-y divide-soc-border">
                {data.items.map((raw) => {
                  const alert = overrides[raw.id] ?? raw
                  const open = expanded === alert.id
                  return (
                    <li key={alert.id}>
                      <button
                        type="button"
                        aria-expanded={open}
                        onClick={() => setExpanded(open ? null : alert.id)}
                        className="flex w-full flex-wrap items-center gap-x-3 gap-y-1 px-4 py-3 text-left hover:bg-soc-border/30"
                      >
                        <SeverityBadge severity={alert.severity} />
                        <ClassificationBadge classification={alert.classification} />
                        <span className="min-w-0 flex-1 font-medium text-soc-text">{alert.title}</span>
                        <AlertStatusBadge status={alert.status} />
                        <span className="text-xs text-soc-muted" title={formatDateTime(alert.last_seen)}>
                          {formatAgo(alert.last_seen)}
                        </span>
                      </button>
                      {open ? <AlertDetail alert={alert} onChanged={onChanged} /> : null}
                    </li>
                  )
                })}
              </ul>
              <Pagination
                page={data.page}
                pageSize={data.page_size}
                total={data.total}
                onPage={(page) => update((p) => p.set('page', String(page)))}
              />
            </>
          )}
        </AsyncView>
      </Panel>
    </>
  )
}
