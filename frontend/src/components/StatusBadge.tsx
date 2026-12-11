import type { HealthState } from '../hooks/useHealth.ts'

const styles: Record<HealthState['kind'], string> = {
  loading: 'border-soc-muted text-soc-muted',
  ok: 'border-soc-ok text-soc-ok',
  error: 'border-soc-alert text-soc-alert',
}

function label(state: HealthState): string {
  switch (state.kind) {
    case 'loading':
      return 'Comprobando API…'
    case 'ok':
      return `API operativa · v${state.data.version}`
    case 'error':
      return `API no disponible: ${state.message}`
  }
}

export default function StatusBadge({ state }: { state: HealthState }) {
  return (
    <span
      role="status"
      className={`inline-flex items-center rounded-md border px-3 py-1 font-mono text-sm ${styles[state.kind]}`}
    >
      {label(state)}
    </span>
  )
}
