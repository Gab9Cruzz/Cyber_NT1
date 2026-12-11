import { describe, expect, it } from 'vitest'
import { formatAgo, formatBps, formatBytes, formatPercent, labelFor, stepsFor } from './format.ts'

describe('formateo', () => {
  it('bytes en base 1024 como el backend', () => {
    expect(formatBytes(0)).toBe('0 B')
    expect(formatBytes(1023)).toBe('1023 B')
    expect(formatBytes(1536)).toBe('1.5 KB')
    expect(formatBytes(5 * 1024 ** 3)).toBe('5.0 GB')
    expect(formatBytes(null)).toBe('—')
  })

  it('velocidad en bits por segundo, base 1000', () => {
    expect(formatBps(999)).toBe('999 bit/s')
    expect(formatBps(12_500_000)).toBe('12.5 Mbit/s')
  })

  it('porcentajes y tiempo relativo', () => {
    expect(formatPercent(0.25)).toBe('25 %')
    expect(formatPercent(0.034)).toBe('3.4 %')
    const now = Date.UTC(2026, 0, 1, 12)
    expect(formatAgo(new Date(now - 30_000).toISOString(), now)).toBe('hace 30 s')
    expect(formatAgo(new Date(now - 3 * 3600_000).toISOString(), now)).toBe('hace 3 h')
  })

  it('traduce claves técnicas y adapta el paso al periodo', () => {
    expect(labelFor('direction', 'outbound')).toBe('Saliente')
    expect(labelFor('traffic_scope', 'internet')).toBe('Internet')
    expect(labelFor('protocol', 'TCP')).toBe('TCP')
    expect(labelFor('ip', '')).toBe('(sin IP: difusión/ARP)')
    expect(stepsFor('1h')).toContain('minute')
    expect(stepsFor('365d')).not.toContain('minute')
  })
})
