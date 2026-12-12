/** Formateo de cifras y fechas para la interfaz (es-ES, zona horaria del navegador). */

import type { AlertStatus, BreakdownItem, Classification, RangeName, SeriesStep, Severity } from './api.ts'

const BYTE_UNITS = ['B', 'KB', 'MB', 'GB', 'TB']

/** Igual que `human_bytes` del backend: base 1024, un decimal salvo en bytes. */
export function formatBytes(value: number | null | undefined): string {
  if (value === null || value === undefined || Number.isNaN(value)) return '—'
  let size = value
  for (const unit of BYTE_UNITS) {
    if (Math.abs(size) < 1024 || unit === 'TB') {
      return unit === 'B' ? `${Math.round(size)} B` : `${size.toFixed(1)} ${unit}`
    }
    size /= 1024
  }
  return `${size.toFixed(1)} TB`
}

const BIT_UNITS = ['bit/s', 'kbit/s', 'Mbit/s', 'Gbit/s']

/** Velocidad en bits por segundo, base 1000 como es habitual en redes. */
export function formatBps(value: number | null | undefined): string {
  if (value === null || value === undefined || Number.isNaN(value)) return '—'
  let rate = value
  for (const unit of BIT_UNITS) {
    if (Math.abs(rate) < 1000 || unit === 'Gbit/s') {
      return unit === 'bit/s' ? `${Math.round(rate)} ${unit}` : `${rate.toFixed(1)} ${unit}`
    }
    rate /= 1000
  }
  return `${rate.toFixed(1)} Gbit/s`
}

const numberFormat = new Intl.NumberFormat('es-ES')

export function formatNumber(value: number | null | undefined): string {
  if (value === null || value === undefined || Number.isNaN(value)) return '—'
  return numberFormat.format(value)
}

export function formatPercent(share: number): string {
  return `${(share * 100).toFixed(share < 0.1 ? 1 : 0)} %`
}

const dateTime = new Intl.DateTimeFormat('es-ES', {
  dateStyle: 'short',
  timeStyle: 'medium',
})
const shortTime = new Intl.DateTimeFormat('es-ES', { hour: '2-digit', minute: '2-digit' })
const shortDate = new Intl.DateTimeFormat('es-ES', { day: '2-digit', month: 'short' })

export function formatDateTime(iso: string | number | null | undefined): string {
  if (iso === null || iso === undefined) return '—'
  const date = typeof iso === 'number' ? new Date(iso * 1000) : new Date(iso)
  return Number.isNaN(date.getTime()) ? '—' : dateTime.format(date)
}

/** Etiqueta corta del eje temporal según el paso de la serie. */
export function formatTick(iso: string, step: string): string {
  const date = new Date(iso)
  if (Number.isNaN(date.getTime())) return ''
  return step === 'minute' || step === 'hour' ? shortTime.format(date) : shortDate.format(date)
}

/** Tiempo transcurrido legible ("hace 5 min"). */
export function formatAgo(iso: string | number, now: number = Date.now()): string {
  const then = typeof iso === 'number' ? iso * 1000 : new Date(iso).getTime()
  const seconds = Math.max(0, Math.round((now - then) / 1000))
  if (seconds < 60) return `hace ${seconds} s`
  const minutes = Math.round(seconds / 60)
  if (minutes < 60) return `hace ${minutes} min`
  const hours = Math.round(minutes / 60)
  if (hours < 48) return `hace ${hours} h`
  return `hace ${Math.round(hours / 24)} d`
}

export const SEVERITY_LABELS: Record<Severity, string> = {
  low: 'Baja',
  medium: 'Media',
  high: 'Alta',
  critical: 'Crítica',
}

export const SEVERITY_ORDER: Severity[] = ['critical', 'high', 'medium', 'low']

export const CLASSIFICATION_LABELS: Record<Classification, string> = {
  normal: 'Normal',
  suspicious: 'Sospechoso',
  malicious: 'Malicioso confirmado',
}

export const STATUS_LABELS: Record<AlertStatus, string> = {
  open: 'Abierta',
  acknowledged: 'Reconocida',
  resolved: 'Resuelta',
  false_positive: 'Falso positivo',
}

export const DIRECTION_LABELS: Record<string, string> = {
  inbound: 'Entrante',
  outbound: 'Saliente',
  other: 'Otra',
}

export const SCOPE_LABELS: Record<string, string> = {
  local: 'Local',
  internet: 'Internet',
}

export const DIMENSION_LABELS: Record<string, string> = {
  protocol: 'Protocolo',
  service: 'Servicio',
  device: 'Dispositivo',
  ip: 'IP remota',
  traffic_scope: 'Alcance',
  direction: 'Dirección',
}

/** Traduce claves técnicas conocidas (dirección, alcance) y deja el resto tal cual. */
export function labelFor(dimension: string, key: string): string {
  if (key === '') return dimension === 'ip' ? '(sin IP: difusión/ARP)' : '(sin valor)'
  if (dimension === 'direction') return DIRECTION_LABELS[key] ?? key
  if (dimension === 'traffic_scope') return SCOPE_LABELS[key] ?? key
  return key
}

/** Nombre legible de un dispositivo en un ranking: nombre o fabricante, y la MAC. */
export function deviceLabel(item: BreakdownItem): string {
  if (item.key === '') return '(sin dispositivo)'
  const name = item.hostname || item.vendor
  return name ? `${name} (${item.key})` : item.key
}

/** Pasos razonables para cada periodo (evita series de miles de puntos). */
export function stepsFor(range: RangeName): SeriesStep[] {
  switch (range) {
    case '1h':
    case '6h':
    case '24h':
      return ['minute', 'hour']
    case '7d':
      return ['hour', 'day']
    case '30d':
      return ['hour', 'day', 'week']
    default:
      return ['day', 'week', 'month']
  }
}
