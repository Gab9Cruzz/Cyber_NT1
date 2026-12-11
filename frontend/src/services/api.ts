/** Cliente mínimo de la API de NetSentinel. */

export interface HealthResponse {
  status: 'ok'
  version: string
}

export async function fetchHealth(signal?: AbortSignal): Promise<HealthResponse> {
  const response = await fetch('/api/v1/health', { signal })
  if (!response.ok) {
    throw new Error(`La API respondió ${response.status}`)
  }
  return (await response.json()) as HealthResponse
}
