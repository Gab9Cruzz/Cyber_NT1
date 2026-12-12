/**
 * Colores de los gráficos (mismos valores que el tema en index.css).
 * Subida/bajada validados contra el panel #121826: CVD ΔE 27.5, contraste ≥ 3:1.
 */
export const CHART = {
  up: '#338ced',
  down: '#e76624',
  /** Magnitud de una sola serie (rankings): un único tono. */
  bar: '#338ced',
  peak: '#fbb315',
  grid: '#263041',
  axis: '#9c9c9c',
  surface: '#121826',
} as const
