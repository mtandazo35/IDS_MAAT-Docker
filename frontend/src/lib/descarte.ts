// Descarte real de la captura de Suricata (issue #12): el % sale de diferencias entre dos eventos
// «stats» del mismo Suricata, no del acumulado desde que arrancó. Sin dato fiable (reinicio, contador
// que baja, sin paquetes) es «N/D», nunca 0 %.

import type { VarianteChip } from '../componentes/ui/Chip'

export type NivelDescarte = 'nd' | 'ok' | 'aviso' | 'critico'

const PCT = { minimumFractionDigits: 2, maximumFractionDigits: 2 } as const

/** «1,25 %» o «N/D». */
export function textoPct(pct: number | null | undefined): string {
  return typeof pct === 'number' && Number.isFinite(pct) && pct >= 0
    ? `${pct.toLocaleString('es-EC', PCT)} %`
    : 'N/D'
}

/** Variante del chip según el nivel sostenido: crítico en rojo, aviso en ámbar. */
export function varianteDescarte(nivel: string | null | undefined): VarianteChip {
  if (nivel === 'critico') return 'bad'
  if (nivel === 'aviso') return 'warn'
  return 'muted'
}

/** «hace 25 s», «hace 7 min», «hace 3 h» o «sin datos». */
export function textoEdad(segundos: number | null | undefined): string {
  if (typeof segundos !== 'number' || !Number.isFinite(segundos) || segundos < 0) return 'sin datos'
  if (segundos < 120) return `hace ${Math.floor(segundos)} s`
  if (segundos < 7200) return `hace ${Math.floor(segundos / 60)} min`
  if (segundos < 172800) return `hace ${Math.floor(segundos / 3600)} h`
  return `hace ${Math.floor(segundos / 86400)} días`
}

/** El último «stats» llega cada 30 s: más de 5 min callado con el Suricata vivo es un aviso. */
export function statsCallado(segundos: number | null | undefined): boolean {
  return typeof segundos === 'number' && segundos > 300
}
