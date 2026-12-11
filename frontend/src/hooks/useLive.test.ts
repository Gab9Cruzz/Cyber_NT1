import { describe, expect, it } from 'vitest'
import type { LiveMetrics } from '../services/api.ts'
import { appendSample, liveSocketUrl, MAX_SAMPLES } from './useLive.ts'

function metrics(ts: number): LiveMetrics {
  return {
    ts,
    window: 2,
    packets: 1,
    bytes_in: 10,
    bytes_out: 20,
    bytes_other: 0,
    bps_in: 40,
    bps_out: 80,
    active_flows: 1,
    devices: 1,
    protocols: {},
    top_connections: [],
  }
}

describe('useLive helpers', () => {
  it('ignora muestras repetidas y limita la ventana', () => {
    let samples = appendSample([], metrics(1))
    expect(appendSample(samples, metrics(1))).toBe(samples)
    for (let ts = 2; ts <= MAX_SAMPLES + 10; ts += 1) samples = appendSample(samples, metrics(ts))
    expect(samples).toHaveLength(MAX_SAMPLES)
    expect(samples.at(-1)).toEqual({ ts: MAX_SAMPLES + 10, bps_in: 40, bps_out: 80 })
  })

  it('usa wss bajo https', () => {
    expect(liveSocketUrl({ protocol: 'http:', host: '127.0.0.1:5173' })).toBe('ws://127.0.0.1:5173/ws/live')
    expect(liveSocketUrl({ protocol: 'https:', host: 'ns.local' })).toBe('wss://ns.local/ws/live')
  })
})
