/** Cliente de la API de NetSentinel: token Bearer, errores tipados y tipos de respuesta. */

// ---------------------------------------------------------------- tipos

export interface HealthResponse {
  status: 'ok'
  version: string
}

export interface TokenResponse {
  access_token: string
  token_type: 'bearer'
  expires_in: number
  must_change_password: boolean
}

export interface User {
  username: string
  must_change_password: boolean
  last_login: string | null
}

export type RangeName = '1h' | '6h' | '24h' | '7d' | '30d' | '90d' | '365d'
export type SeriesStep = 'minute' | 'hour' | 'day' | 'week' | 'month'
export type Dimension = 'device' | 'ip' | 'protocol' | 'service' | 'traffic_scope' | 'direction'
export type Severity = 'low' | 'medium' | 'high' | 'critical'
export type Classification = 'normal' | 'suspicious' | 'malicious'
export type AlertStatus = 'open' | 'acknowledged' | 'resolved' | 'false_positive'

export interface Totals {
  total_bytes: number
  packets: number
  upload_bytes: number
  download_bytes: number
  other_bytes: number
  internet_bytes: number
  local_bytes: number
}

export interface BreakdownItem {
  key: string
  bytes: number
  packets: number
  upload_bytes: number
  download_bytes: number
  share: number
  hostname?: string | null
  vendor?: string | null
  ips?: string[] | null
  is_local_host?: boolean | null
}

export interface SeriesPoint {
  start: string
  bytes: number
  packets: number
  upload_bytes: number
  download_bytes: number
  zscore?: number | null
  mean_bytes?: number | null
}

export interface RangeInfo {
  start: string
  end: string
  granularity: string
}

export interface TotalsResponse {
  range: RangeInfo
  totals: Totals
  visibility_note: string
}

export interface BreakdownResponse {
  range: RangeInfo
  dimension: Dimension
  items: BreakdownItem[]
}

export interface SeriesResponse {
  range: RangeInfo
  step: SeriesStep
  points: SeriesPoint[]
  peaks: SeriesPoint[]
}

export interface LiveConnection {
  src_ip: string
  dst_ip: string
  dst_port: number
  protocol: string
  service: string
  domain: string | null
  bytes: number
  direction: string
  scope: string
}

export interface LiveMetrics {
  ts: number
  window: number
  packets: number
  bytes_in: number
  bytes_out: number
  bytes_other: number
  bps_in: number
  bps_out: number
  active_flows: number
  devices: number
  protocols: Record<string, number>
  top_connections: LiveConnection[]
}

export interface AgentStatus {
  packets: number
  bytes: number
  malformed: number
  batches: number
  interface_errors: number
  dropped: number
  state: string
  last_error: string | null
  iface: string | null
  scope: string | null
  version: string
  updated_at: number
}

export interface CaptureStatus {
  running: boolean
  agent: AgentStatus | null
}

export interface DashboardSummary {
  range: { start: string; end: string; granularity: string; step: SeriesStep }
  totals: Totals
  live: LiveMetrics | null
  active_connections: number | null
  devices: number
  alerts_open: Partial<Record<Severity, number>>
  alerts_malicious_open: number
  top_devices: BreakdownItem[]
  protocols: BreakdownItem[]
  services: BreakdownItem[]
  series: SeriesPoint[]
  capture: AgentStatus | null
}

export interface Device {
  id: number
  mac: string
  ips: string[]
  hostname: string | null
  vendor: string | null
  is_local_host: boolean
  first_seen: string
  last_seen: string
  packets_sent: number
  bytes_sent: number
  packets_received: number
  bytes_received: number
  visibility_scope: string
}

export interface Flow {
  id: number
  protocol: string
  src_ip: string
  src_port: number
  dst_ip: string
  dst_port: number
  src_mac: string | null
  dst_mac: string | null
  device_mac: string | null
  service: string
  domain: string | null
  traffic_scope: string
  direction: string
  first_seen: string
  last_seen: string
  packets_out: number
  bytes_out: number
  packets_in: number
  bytes_in: number
  tcp_flags: string | null
  iface: string | null
  capture_scope: string
}

export interface Alert {
  id: number
  rule_id: string
  title: string
  behavior: string
  description: string
  reason: string
  classification: Classification
  classification_label: string
  severity: Severity
  confidence: number
  status: AlertStatus
  first_seen: string
  last_seen: string
  created_at: string
  updated_at: string
  src_ip: string | null
  dst_ip: string | null
  dst_port: number | null
  device_mac: string | null
  domain: string | null
  evidence: Record<string, unknown>
  count: number
  notes: string | null
}

export interface Paginated<T> {
  items: T[]
  total: number
  page: number
  page_size: number
}

export interface DetectionRule {
  id: string
  name: string
  description: string
  alerts: number
}

export interface DetectionSummary {
  range: { start: string; end: string }
  by_classification: Partial<Record<Classification, number>>
  by_severity: Partial<Record<Severity, number>>
  by_status: Partial<Record<AlertStatus, number>>
  rules: DetectionRule[]
  classification_labels: Record<Classification, string>
}

export interface AppSettings {
  retention_minute_days: number
  retention_hour_days: number
  retention_day_days: number
  retention_flows_days: number
  retention_alerts_days: number
  retention_reports_days: number
  daily_report_enabled: boolean
  daily_report_hour: number
}

export interface SettingsResponse {
  settings: AppSettings
  readonly: {
    api_host: string
    timezone: string
    llm_enabled: boolean
    visibility_scope: string
  }
}

// ---------------------------------------------------------------- transporte

const TOKEN_KEY = 'netsentinel.token'

/** El token vive en sessionStorage: se descarta al cerrar la pestaña. */
export const tokenStore = {
  get(): string | null {
    return sessionStorage.getItem(TOKEN_KEY)
  },
  set(token: string): void {
    sessionStorage.setItem(TOKEN_KEY, token)
  },
  clear(): void {
    sessionStorage.removeItem(TOKEN_KEY)
  },
}

export class ApiError extends Error {
  readonly status: number

  constructor(status: number, message: string) {
    super(message)
    this.name = 'ApiError'
    this.status = status
  }
}

let onUnauthorized: (() => void) | null = null

/** Se llama cuando la API responde 401 a una petición autenticada (token caducado). */
export function setUnauthorizedHandler(handler: (() => void) | null): void {
  onUnauthorized = handler
}

type QueryValue = string | number | boolean | null | undefined | readonly (string | number)[]
export type Query = Record<string, QueryValue>

export function buildQuery(query: Query = {}): string {
  const params = new URLSearchParams()
  for (const [key, value] of Object.entries(query)) {
    if (value === undefined || value === null || value === '') continue
    if (Array.isArray(value)) {
      for (const item of value) params.append(key, String(item))
    } else {
      params.append(key, String(value))
    }
  }
  const text = params.toString()
  return text ? `?${text}` : ''
}

function detailMessage(detail: unknown, status: number): string {
  if (typeof detail === 'string') return detail
  if (Array.isArray(detail)) {
    const parts = detail.map((item: unknown) => {
      if (item && typeof item === 'object' && 'msg' in item) return String(item.msg)
      return String(item)
    })
    if (parts.length) return parts.join(' · ')
  }
  if (status === 0) return 'No se pudo contactar con la API'
  return `La API respondió ${status}`
}

interface RequestOptions {
  method?: 'GET' | 'POST' | 'PUT' | 'PATCH'
  query?: Query
  body?: unknown
  signal?: AbortSignal
  auth?: boolean
}

export async function apiFetch<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const { method = 'GET', query, body, signal, auth = true } = options
  const headers: Record<string, string> = { Accept: 'application/json' }
  const token = tokenStore.get()
  if (auth && token) headers.Authorization = `Bearer ${token}`
  if (body !== undefined) headers['Content-Type'] = 'application/json'

  let response: Response
  try {
    response = await fetch(`/api/v1${path}${buildQuery(query)}`, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      signal,
    })
  } catch (error) {
    if (signal?.aborted) throw error
    throw new ApiError(0, 'No se pudo contactar con la API')
  }

  if (response.status === 204) return undefined as T
  let payload: unknown = null
  try {
    payload = await response.json()
  } catch {
    payload = null
  }
  if (!response.ok) {
    if (response.status === 401 && auth && token) onUnauthorized?.()
    const detail = payload && typeof payload === 'object' && 'detail' in payload ? payload.detail : null
    throw new ApiError(response.status, detailMessage(detail, response.status))
  }
  return payload as T
}

// ---------------------------------------------------------------- endpoints

export const fetchHealth = (signal?: AbortSignal) =>
  apiFetch<HealthResponse>('/health', { signal, auth: false })

export const login = (username: string, password: string) =>
  apiFetch<TokenResponse>('/auth/login', {
    method: 'POST',
    body: { username, password },
    auth: false,
  })

export const fetchMe = (signal?: AbortSignal) => apiFetch<User>('/auth/me', { signal })

// Devuelve un token nuevo: el servidor invalida todas las sesiones anteriores, incluida esta.
export const changePassword = (current_password: string, new_password: string) =>
  apiFetch<TokenResponse>('/auth/change-password', {
    method: 'POST',
    body: { current_password, new_password },
  })

export const fetchDashboard = (range: RangeName, signal?: AbortSignal) =>
  apiFetch<DashboardSummary>('/dashboard/summary', { query: { range }, signal })

export const fetchCaptureStatus = (signal?: AbortSignal) =>
  apiFetch<CaptureStatus>('/capture/status', { signal })

export const fetchTotals = (range: RangeName, device?: string, signal?: AbortSignal) =>
  apiFetch<TotalsResponse>('/traffic/totals', { query: { range, device }, signal })

export const fetchBreakdown = (
  range: RangeName,
  dimension: Dimension,
  options: { limit?: number; device?: string } = {},
  signal?: AbortSignal,
) =>
  apiFetch<BreakdownResponse>('/traffic/breakdown', {
    query: { range, dimension, limit: options.limit, device: options.device },
    signal,
  })

export const fetchSeries = (
  range: RangeName,
  step: SeriesStep,
  device?: string,
  signal?: AbortSignal,
) => apiFetch<SeriesResponse>('/traffic/series', { query: { range, step, device }, signal })

export interface DeviceQuery {
  q?: string
  sort?: 'last_seen' | 'first_seen' | 'bytes' | 'mac' | 'hostname'
  page?: number
  page_size?: number
}

export const fetchDevices = (query: DeviceQuery, signal?: AbortSignal) =>
  apiFetch<Paginated<Device>>('/devices', { query: { ...query }, signal })

export interface FlowQuery {
  range?: RangeName
  ip?: string
  port?: number
  protocol?: string
  service?: string
  scope?: 'local' | 'internet'
  direction?: 'inbound' | 'outbound' | 'other'
  device?: string
  domain?: string
  page?: number
  page_size?: number
}

export const fetchFlows = (query: FlowQuery, signal?: AbortSignal) =>
  apiFetch<Paginated<Flow>>('/flows', { query: { ...query }, signal })

export interface AlertQuery {
  range?: RangeName
  status?: AlertStatus[]
  severity?: Severity[]
  classification?: Classification[]
  rule?: string
  ip?: string
  device?: string
  page?: number
  page_size?: number
}

export const fetchAlerts = (query: AlertQuery, signal?: AbortSignal) =>
  apiFetch<Paginated<Alert>>('/alerts', { query: { ...query }, signal })

export const updateAlert = (id: number, changes: { status?: AlertStatus; notes?: string }) =>
  apiFetch<Alert>(`/alerts/${id}`, { method: 'PATCH', body: changes })

export const fetchDetectionSummary = (range: RangeName, signal?: AbortSignal) =>
  apiFetch<DetectionSummary>('/detection/summary', { query: { range }, signal })

export const fetchSettings = (signal?: AbortSignal) =>
  apiFetch<SettingsResponse>('/settings', { signal })

export const saveSettings = (changes: Partial<AppSettings>) =>
  apiFetch<{ settings: AppSettings }>('/settings', { method: 'PUT', body: changes })

// ---------------------------------------------------------------- exportación e informes

export type ExportDataset = 'flows' | 'alerts' | 'devices' | 'stats'
export type ExportFormat = 'csv' | 'json' | 'pdf'

export interface ReportSummary {
  date: string
  text: string
  ai_text: string | null
  total_bytes: number
  alerts: number
  malicious: number
}

export interface Report {
  id: number
  kind: string
  period_start: string
  period_end: string
  created_at: string
  summary: ReportSummary
  has_pdf: boolean
  has_json: boolean
}

export interface ReportContent {
  report: Report
  content: {
    summary: string
    ai_summary: string | null
    ai_model: string | null
    generated_at: string
    aggregates: {
      date: string
      total_bytes: number
      upload_bytes: number
      download_bytes: number
      internet_bytes: number
      flows: number
      device_count: number
      new_devices: number
      peak_hour: string | null
      top_services: { key: string; bytes: number; share: number }[]
      alerts_by_severity: Partial<Record<Severity, number>>
    }
  }
}

function filenameFrom(disposition: string | null, fallback: string): string {
  const match = disposition?.match(/filename="?([^";]+)"?/i)
  return match?.[1] ?? fallback
}

/**
 * Descarga autenticada: el navegador no puede añadir la cabecera Bearer a un enlace,
 * así que se pide el fichero con fetch y se entrega como blob.
 */
export async function downloadFile(path: string, query: Query, fallbackName: string): Promise<string> {
  const token = tokenStore.get()
  let response: Response
  try {
    response = await fetch(`/api/v1${path}${buildQuery(query)}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    })
  } catch {
    throw new ApiError(0, 'No se pudo contactar con la API')
  }
  if (!response.ok) {
    if (response.status === 401 && token) onUnauthorized?.()
    let message = `La API respondió ${response.status}`
    try {
      const payload = (await response.json()) as { detail?: unknown }
      message = detailMessage(payload.detail, response.status)
    } catch {
      // cuerpo no JSON
    }
    throw new ApiError(response.status, message)
  }
  const blob = await response.blob()
  const name = filenameFrom(response.headers.get('Content-Disposition'), fallbackName)
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = name
  document.body.append(link)
  link.click()
  link.remove()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
  return name
}

export const exportDataset = (dataset: ExportDataset, format: ExportFormat, range: RangeName) =>
  downloadFile(`/export/${dataset}`, { format, range }, `netsentinel-${dataset}.${format}`)

export const fetchReports = (page: number, signal?: AbortSignal) =>
  apiFetch<Paginated<Report>>('/reports', { query: { page, page_size: 20 }, signal })

export const fetchReport = (id: number, signal?: AbortSignal) =>
  apiFetch<ReportContent>(`/reports/${id}`, { signal })

export const generateReport = (date?: string) =>
  apiFetch<Report>('/reports/generate', { method: 'POST', body: date ? { date } : {} })

export const downloadReport = (id: number, format: 'pdf' | 'json') =>
  downloadFile(`/reports/${id}/download`, { format }, `informe-${id}.${format}`)
