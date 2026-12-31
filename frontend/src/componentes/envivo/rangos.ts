/** Ventana en vivo (minutos, cambia la del panel) o rango largo de solo consulta (días). */
export interface Rango {
  min?: number
  dias?: number
  etiqueta: string
}

export const RANGOS_VIVOS: Rango[] = [
  { min: 5, etiqueta: 'Últimos 5 minutos' },
  { min: 15, etiqueta: 'Últimos 15 minutos' },
  { min: 30, etiqueta: 'Últimos 30 minutos' },
  { min: 60, etiqueta: 'Última hora' },
  { min: 180, etiqueta: 'Últimas 3 horas' },
  { min: 360, etiqueta: 'Últimas 6 horas' },
  { min: 720, etiqueta: 'Últimas 12 horas' },
  { min: 1440, etiqueta: 'Últimas 24 horas' },
]

export const RANGOS_LARGOS: Rango[] = [
  { dias: 2, etiqueta: 'Últimos 2 días' },
  { dias: 7, etiqueta: 'Últimos 7 días' },
  { dias: 30, etiqueta: 'Últimos 30 días' },
]

export function etiquetaRango(min: number): string {
  const encontrada = RANGOS_VIVOS.find((r) => r.min === min)
  if (encontrada) return encontrada.etiqueta
  return min < 60 ? `Últimos ${min} minutos` : `Últimas ${Math.round(min / 60)} horas`
}
