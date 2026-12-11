import { Link } from 'react-router'
import { AsyncView } from '../components/StateViews.tsx'
import { ClassificationBadge, PageHeader, Panel, RangeSelect, SeverityBadge, StatTile } from '../components/ui.tsx'
import { useApi } from '../hooks/useApi.ts'
import { useRange } from '../hooks/useRange.ts'
import { fetchDetectionSummary, type AlertStatus, type Classification } from '../services/api.ts'
import { formatNumber, SEVERITY_ORDER, STATUS_LABELS } from '../services/format.ts'

const CLASSIFICATIONS: Classification[] = ['malicious', 'suspicious', 'normal']
const STATUSES: AlertStatus[] = ['open', 'acknowledged', 'resolved', 'false_positive']

export default function DetectionPage() {
  const [range, setRange] = useRange('7d')
  const { state, reload } = useApi(`detection:${range}`, (signal) => fetchDetectionSummary(range, signal), {
    refreshMs: 30_000,
  })

  return (
    <>
      <PageHeader
        title="Detección de amenazas"
        subtitle="Reglas activas y lo que han detectado en el periodo"
        actions={<RangeSelect value={range} onChange={setRange} />}
      />
      <AsyncView state={state} onRetry={reload}>
        {(data) => (
          <div className="space-y-5">
            <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
              {STATUSES.map((s) => (
                <StatTile key={s} label={STATUS_LABELS[s]} value={formatNumber(data.by_status[s] ?? 0)} />
              ))}
            </div>

            <div className="grid grid-cols-1 gap-5 md:grid-cols-2">
              <Panel title="Por clasificación">
                <ul className="divide-y divide-soc-border">
                  {CLASSIFICATIONS.map((c) => (
                    <li key={c} className="flex items-center justify-between px-4 py-2.5">
                      <Link to={`/alerts?classification=${c}&range=${range}`} className="hover:opacity-80">
                        <ClassificationBadge classification={c} />
                      </Link>
                      <span className="font-mono">{data.by_classification[c] ?? 0}</span>
                    </li>
                  ))}
                </ul>
              </Panel>
              <Panel title="Por severidad">
                <ul className="divide-y divide-soc-border">
                  {SEVERITY_ORDER.map((s) => (
                    <li key={s} className="flex items-center justify-between px-4 py-2.5">
                      <Link to={`/alerts?severity=${s}&range=${range}`} className="hover:opacity-80">
                        <SeverityBadge severity={s} />
                      </Link>
                      <span className="font-mono">{data.by_severity[s] ?? 0}</span>
                    </li>
                  ))}
                </ul>
              </Panel>
            </div>

            <Panel title="Reglas de detección">
              <ul className="divide-y divide-soc-border">
                {data.rules.map((rule) => (
                  <li key={rule.id} className="flex flex-wrap items-start justify-between gap-3 px-4 py-3">
                    <div className="max-w-2xl">
                      <p className="font-medium text-soc-text">{rule.name}</p>
                      <p className="text-sm text-soc-muted">{rule.description}</p>
                    </div>
                    {rule.alerts > 0 ? (
                      <Link
                        to={`/alerts?rule=${rule.id}&range=${range}`}
                        className="shrink-0 rounded border border-soc-accent/50 px-2 py-0.5 text-sm text-soc-accent"
                      >
                        {rule.alerts} alerta(s)
                      </Link>
                    ) : (
                      <span className="shrink-0 text-sm text-soc-muted">Sin alertas</span>
                    )}
                  </li>
                ))}
              </ul>
            </Panel>
            <p className="text-xs text-soc-muted">
              La clasificación la deciden las reglas. «Malicioso confirmado» solo se asigna cuando un indicador de
              compromiso de alta confianza coincide con un comportamiento sospechoso hacia el mismo destino.
            </p>
          </div>
        )}
      </AsyncView>
    </>
  )
}
