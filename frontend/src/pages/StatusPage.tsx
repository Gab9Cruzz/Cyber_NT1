import StatusBadge from '../components/StatusBadge.tsx'
import { useHealth } from '../hooks/useHealth.ts'

/** Página provisional de la Fase 1: comprueba la conexión con la API. */
export default function StatusPage() {
  const health = useHealth()

  return (
    <main className="flex min-h-screen items-center justify-center p-6">
      <section className="w-full max-w-md rounded-lg border border-soc-border bg-soc-panel p-6 shadow-lg">
        <h1 className="mb-1 text-xl font-semibold tracking-wide text-soc-accent">NetSentinel</h1>
        <p className="mb-6 text-sm text-soc-muted">Monitoreo de tráfico y detección de amenazas</p>
        <StatusBadge state={health} />
      </section>
    </main>
  )
}
