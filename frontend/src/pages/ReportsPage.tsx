import { useState } from 'react'
import { AsyncView, EmptyState } from '../components/StateViews.tsx'
import { buttonClass, inputClass, PageHeader, Pagination, Panel, RangeSelect, SeverityBadge } from '../components/ui.tsx'
import { useApi } from '../hooks/useApi.ts'
import {
  downloadReport,
  exportDataset,
  fetchReport,
  fetchReports,
  generateReport,
  type ExportDataset,
  type ExportFormat,
  type RangeName,
} from '../services/api.ts'
import { formatBytes, formatDateTime, SEVERITY_ORDER } from '../services/format.ts'

const DATASETS: { id: ExportDataset; label: string; hint: string }[] = [
  { id: 'flows', label: 'Conexiones', hint: 'Historial de flujos del periodo' },
  { id: 'alerts', label: 'Alertas', hint: 'Alertas con actividad en el periodo' },
  { id: 'devices', label: 'Dispositivos', hint: 'Inventario completo (no depende del periodo)' },
  { id: 'stats', label: 'Estadísticas', hint: 'Contadores de tráfico agregados' },
]
const FORMATS: ExportFormat[] = ['csv', 'json', 'pdf']

function ExportPanel() {
  const [range, setRange] = useState<RangeName>('24h')
  const [busy, setBusy] = useState<string | null>(null)
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null)

  const run = async (dataset: ExportDataset, format: ExportFormat) => {
    const key = `${dataset}.${format}`
    setBusy(key)
    setMessage(null)
    try {
      const name = await exportDataset(dataset, format, range)
      setMessage({ ok: true, text: `✓ Descargado ${name}` })
    } catch (err) {
      setMessage({ ok: false, text: err instanceof Error ? err.message : 'No se pudo exportar' })
    } finally {
      setBusy(null)
    }
  }

  return (
    <Panel title="Exportar datos" actions={<RangeSelect value={range} onChange={setRange} />}>
      <ul className="divide-y divide-soc-border">
        {DATASETS.map((d) => (
          <li key={d.id} className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
            <div>
              <p className="font-medium">{d.label}</p>
              <p className="text-xs text-soc-muted">{d.hint}</p>
            </div>
            <div className="flex gap-2">
              {FORMATS.map((f) => (
                <button
                  key={f}
                  type="button"
                  className="rounded border border-soc-border px-2.5 py-1 text-xs uppercase hover:border-soc-accent disabled:opacity-50"
                  disabled={busy !== null}
                  onClick={() => run(d.id, f)}
                >
                  {busy === `${d.id}.${f}` ? '…' : f}
                </button>
              ))}
            </div>
          </li>
        ))}
      </ul>
      <p className="px-4 pb-3 text-xs text-soc-muted">
        Solo metadatos (nunca contenido). CSV y JSON: hasta 100 000 filas; PDF: las 1 000 primeras.
      </p>
      {message ? (
        <p role={message.ok ? 'status' : 'alert'} className={`px-4 pb-3 text-sm ${message.ok ? 'text-soc-ok' : 'text-soc-alert'}`}>
          {message.text}
        </p>
      ) : null}
    </Panel>
  )
}

function ReportDetail({ id }: { id: number }) {
  const { state, reload } = useApi(`report:${id}`, (signal) => fetchReport(id, signal))
  return (
    <AsyncView state={state} onRetry={reload}>
      {({ content }) => (
        <div className="space-y-3 border-t border-soc-border bg-soc-bg/40 px-4 py-4 text-sm">
          <p>{content.summary}</p>
          {content.ai_summary ? (
            <div className="rounded border border-soc-border p-3">
              <p className="mb-1 text-xs text-soc-muted">
                Resumen redactado por IA ({content.ai_model}) a partir de agregados anonimizados
              </p>
              <p>{content.ai_summary}</p>
            </div>
          ) : null}
          <dl className="grid grid-cols-2 gap-x-4 gap-y-1 text-xs sm:grid-cols-4">
            <dt className="text-soc-muted">Subida</dt>
            <dd className="font-mono">{formatBytes(content.aggregates.upload_bytes)}</dd>
            <dt className="text-soc-muted">Bajada</dt>
            <dd className="font-mono">{formatBytes(content.aggregates.download_bytes)}</dd>
            <dt className="text-soc-muted">Dispositivos</dt>
            <dd>{content.aggregates.device_count}</dd>
            <dt className="text-soc-muted">Hora pico</dt>
            <dd>{content.aggregates.peak_hour ?? '—'}</dd>
          </dl>
          <ul className="flex flex-wrap gap-3">
            {SEVERITY_ORDER.map((s) => (
              <li key={s} className="flex items-center gap-1.5">
                <SeverityBadge severity={s} />
                <span className="font-mono">{content.aggregates.alerts_by_severity[s] ?? 0}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </AsyncView>
  )
}

function ReportsList() {
  const [page, setPage] = useState(1)
  const [expanded, setExpanded] = useState<number | null>(null)
  const [day, setDay] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const { state, reload } = useApi(`reports:${page}`, (signal) => fetchReports(page, signal))

  const generate = async () => {
    setBusy(true)
    setError(null)
    try {
      const report = await generateReport(day || undefined)
      setExpanded(report.id)
      reload()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'No se pudo generar el informe')
    } finally {
      setBusy(false)
    }
  }

  const download = async (id: number, format: 'pdf' | 'json') => {
    setError(null)
    try {
      await downloadReport(id, format)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'No se pudo descargar')
    }
  }

  return (
    <Panel
      title="Informes diarios"
      actions={
        <div className="flex flex-wrap items-center gap-2">
          <input
            type="date"
            aria-label="Día del informe"
            className={inputClass}
            value={day}
            onChange={(e) => setDay(e.target.value)}
          />
          <button type="button" className={buttonClass} disabled={busy} onClick={generate}>
            {busy ? 'Generando…' : day ? 'Generar informe del día' : 'Generar informe de ayer'}
          </button>
        </div>
      }
    >
      {error ? (
        <p role="alert" className="px-4 pt-3 text-sm text-soc-alert">
          {error}
        </p>
      ) : null}
      <AsyncView
        state={state}
        onRetry={reload}
        isEmpty={(data) => data.total === 0}
        empty={
          <EmptyState
            title="Todavía no hay informes"
            hint="El worker genera uno cada día a la hora configurada; también puedes generarlo ahora."
          />
        }
      >
        {(data) => (
          <>
            <ul className="divide-y divide-soc-border">
              {data.items.map((r) => (
                <li key={r.id}>
                  <div className="flex flex-wrap items-center gap-3 px-4 py-3">
                    <button
                      type="button"
                      aria-expanded={expanded === r.id}
                      onClick={() => setExpanded(expanded === r.id ? null : r.id)}
                      className="min-w-0 flex-1 text-left hover:text-soc-accent"
                    >
                      <span className="font-medium">Informe del {r.summary.date}</span>
                      <span className="ml-3 text-xs text-soc-muted">
                        {formatBytes(r.summary.total_bytes)} · {r.summary.alerts} alerta(s)
                        {r.summary.malicious ? (
                          <span className="ml-2 text-soc-alert">⛔ {r.summary.malicious} confirmada(s)</span>
                        ) : null}
                        {r.summary.ai_text ? ' · con resumen IA' : ''}
                      </span>
                    </button>
                    <span className="text-xs text-soc-muted">Generado {formatDateTime(r.created_at)}</span>
                    <span className="flex gap-2">
                      <button
                        type="button"
                        disabled={!r.has_pdf}
                        onClick={() => download(r.id, 'pdf')}
                        className="rounded border border-soc-border px-2 py-0.5 text-xs hover:border-soc-accent disabled:opacity-40"
                      >
                        PDF
                      </button>
                      <button
                        type="button"
                        disabled={!r.has_json}
                        onClick={() => download(r.id, 'json')}
                        className="rounded border border-soc-border px-2 py-0.5 text-xs hover:border-soc-accent disabled:opacity-40"
                      >
                        JSON
                      </button>
                    </span>
                  </div>
                  {expanded === r.id ? <ReportDetail id={r.id} /> : null}
                </li>
              ))}
            </ul>
            <Pagination page={data.page} pageSize={data.page_size} total={data.total} onPage={setPage} />
          </>
        )}
      </AsyncView>
    </Panel>
  )
}

export default function ReportsPage() {
  return (
    <>
      <PageHeader title="Informes" subtitle="Informes diarios y exportación de datos" />
      <div className="grid gap-5 xl:grid-cols-2">
        <ReportsList />
        <ExportPanel />
      </div>
    </>
  )
}
