import { useState, type FormEvent } from 'react'
import ChangePasswordForm from '../components/ChangePasswordForm.tsx'
import { AsyncView } from '../components/StateViews.tsx'
import { buttonClass, inputClass, PageHeader, Panel } from '../components/ui.tsx'
import { useApi } from '../hooks/useApi.ts'
import { fetchSettings, saveSettings, type AppSettings, type SettingsResponse } from '../services/api.ts'

const RETENTION_FIELDS: { key: keyof AppSettings; label: string; min: number; max: number }[] = [
  { key: 'retention_minute_days', label: 'Detalle por minuto', min: 1, max: 90 },
  { key: 'retention_hour_days', label: 'Resúmenes por hora', min: 1, max: 730 },
  { key: 'retention_day_days', label: 'Resúmenes por día', min: 1, max: 3650 },
  { key: 'retention_flows_days', label: 'Historial de conexiones', min: 1, max: 365 },
  { key: 'retention_alerts_days', label: 'Alertas cerradas', min: 7, max: 3650 },
  { key: 'retention_reports_days', label: 'Informes generados', min: 7, max: 3650 },
]

function SettingsForm({ initial }: { initial: SettingsResponse }) {
  const [values, setValues] = useState<AppSettings>(initial.settings)
  const [saved, setSaved] = useState<AppSettings>(initial.settings)
  const [error, setError] = useState<string | null>(null)
  const [message, setMessage] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const dirty = JSON.stringify(values) !== JSON.stringify(saved)

  const submit = async (event: FormEvent) => {
    event.preventDefault()
    setBusy(true)
    setError(null)
    setMessage(null)
    try {
      const result = await saveSettings(values)
      setSaved(result.settings)
      setValues(result.settings)
      setMessage('✓ Ajustes guardados')
    } catch (err) {
      setError(err instanceof Error ? err.message : 'No se pudieron guardar los ajustes')
    } finally {
      setBusy(false)
    }
  }

  const setNumber = (key: keyof AppSettings, raw: string) =>
    setValues((v) => ({ ...v, [key]: raw === '' ? 0 : Number(raw) }))

  return (
    <form onSubmit={submit} className="space-y-5 p-4">
      <fieldset>
        <legend className="mb-1 text-sm font-semibold">Retención de datos (días)</legend>
        <p className="mb-3 text-xs text-soc-muted">
          Los datos más antiguos se borran automáticamente. Debe cumplirse: minutos ≤ horas ≤ días.
        </p>
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {RETENTION_FIELDS.map((field) => (
            <label key={field.key} className="text-sm">
              <span className="mb-1 block text-soc-muted">{field.label}</span>
              <input
                type="number"
                className={`${inputClass} w-full`}
                min={field.min}
                max={field.max}
                value={String(values[field.key])}
                onChange={(e) => setNumber(field.key, e.target.value)}
                required
              />
            </label>
          ))}
        </div>
      </fieldset>
      <fieldset>
        <legend className="mb-2 text-sm font-semibold">Informe diario</legend>
        <div className="flex flex-wrap items-center gap-4 text-sm">
          <label className="flex items-center gap-2">
            <input
              type="checkbox"
              checked={values.daily_report_enabled}
              onChange={(e) => setValues((v) => ({ ...v, daily_report_enabled: e.target.checked }))}
            />
            Generar un informe cada día
          </label>
          <label className="flex items-center gap-2">
            Hora local
            <input
              type="number"
              min={0}
              max={23}
              className={`${inputClass} w-20`}
              value={String(values.daily_report_hour)}
              onChange={(e) => setNumber('daily_report_hour', e.target.value)}
            />
          </label>
        </div>
      </fieldset>
      {error ? (
        <p role="alert" className="text-sm text-soc-alert">
          {error}
        </p>
      ) : null}
      {message ? (
        <p role="status" className="text-sm text-soc-ok">
          {message}
        </p>
      ) : null}
      <button type="submit" className={buttonClass} disabled={busy || !dirty}>
        {busy ? 'Guardando…' : 'Guardar ajustes'}
      </button>
    </form>
  )
}

export default function SettingsPage() {
  const { state, reload } = useApi('settings', (signal) => fetchSettings(signal))
  return (
    <>
      <PageHeader title="Configuración" subtitle="Retención de datos, informes y cuenta" />
      <div className="grid gap-5 xl:grid-cols-3">
        <Panel title="Ajustes" className="xl:col-span-2">
          <AsyncView state={state} onRetry={reload}>
            {(data) => <SettingsForm initial={data} />}
          </AsyncView>
        </Panel>
        <div className="space-y-5">
          <Panel title="Sistema (solo lectura)">
            <AsyncView state={state} onRetry={reload}>
              {(data) => (
                <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 p-4 text-sm">
                  <dt className="text-soc-muted">API escuchando en</dt>
                  <dd className="font-mono">{data.readonly.api_host}</dd>
                  <dt className="text-soc-muted">Zona horaria</dt>
                  <dd>{data.readonly.timezone}</dd>
                  <dt className="text-soc-muted">Visibilidad</dt>
                  <dd>{data.readonly.visibility_scope === 'host_local' ? 'Tráfico de este equipo' : data.readonly.visibility_scope}</dd>
                  <dt className="text-soc-muted">Resumen con IA</dt>
                  <dd>{data.readonly.llm_enabled ? 'Activado (solo agregados anónimos)' : 'Desactivado'}</dd>
                </dl>
              )}
            </AsyncView>
          </Panel>
          <Panel title="Cambiar contraseña">
            <div className="p-4">
              <ChangePasswordForm />
            </div>
          </Panel>
        </div>
      </div>
    </>
  )
}
