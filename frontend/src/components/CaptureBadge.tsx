import type { AgentStatus } from '../services/api.ts'
import { formatAgo } from '../services/format.ts'

// Estados que publica app/capture/agent.py.
const STATE_LABELS: Record<string, string> = {
  starting: 'iniciando',
  capturing: 'capturando',
  finished: 'terminado (pcap)',
  interface_down: 'interfaz no disponible, reintentando',
  unavailable: 'captura no disponible (¿falta Npcap?)',
  stopped: 'detenido',
}

/** Estado del agente de captura (su estado caduca a los 30 s si se detiene). */
export default function CaptureBadge({ agent }: { agent: AgentStatus | null }) {
  if (!agent) {
    return (
      <span role="status" className="inline-flex items-center gap-2 rounded border border-soc-border px-2.5 py-1 text-sm text-soc-muted">
        <span aria-hidden="true">○</span> Agente de captura sin conexión
      </span>
    )
  }
  const healthy = agent.state === 'capturing' || agent.state === 'starting' || agent.state === 'finished'
  return (
    <span
      role="status"
      className={`inline-flex items-center gap-2 rounded border px-2.5 py-1 text-sm ${
        healthy ? 'border-soc-ok/50 text-soc-ok' : 'border-soc-warn/50 text-soc-warn'
      }`}
      title={agent.last_error ?? undefined}
    >
      <span aria-hidden="true">{healthy ? '●' : '▲'}</span>
      Agente {STATE_LABELS[agent.state] ?? agent.state}
      {agent.iface ? <span className="text-soc-muted">· {agent.iface}</span> : null}
      <span className="text-soc-muted">· {formatAgo(agent.updated_at)}</span>
    </span>
  )
}
