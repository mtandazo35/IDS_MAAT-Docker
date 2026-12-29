// Fechas y horas del panel: siempre en español de Ecuador y en hora de Ecuador (America/Guayaquil),
// sea cual sea el idioma o la zona del navegador. Todas las pantallas formatean con estas funciones.

export const LOCALE = 'es-EC'
export const ZONA = 'America/Guayaquil'

/** Entrada admitida: Date, texto ISO o número (por defecto, segundos desde 1970). */
export type EntradaFecha = Date | string | number | null | undefined

/** Unidad de un número de entrada: segundos (`s`), milisegundos (`ms`) o microsegundos (`us`). */
export type UnidadEpoch = 's' | 'ms' | 'us'

const FACTOR: Record<UnidadEpoch, number> = { s: 1000, ms: 1, us: 0.001 }

/** Convierte la entrada en Date; null si falta o no es una fecha válida. Un 0 numérico cuenta como «sin fecha». */
export function aFecha(v: EntradaFecha, unidad: UnidadEpoch = 's'): Date | null {
  if (v === null || v === undefined || v === '') return null
  let d: Date
  if (v instanceof Date) d = v
  else if (typeof v === 'number') {
    if (!v) return null
    d = new Date(v * FACTOR[unidad])
  } else d = new Date(v)
  return Number.isNaN(d.getTime()) ? null : d
}

const cache = new Map<string, Intl.DateTimeFormat>()

function formato(opciones: Intl.DateTimeFormatOptions): Intl.DateTimeFormat {
  const clave = JSON.stringify(opciones)
  let f = cache.get(clave)
  if (!f) {
    f = new Intl.DateTimeFormat(LOCALE, { ...opciones, timeZone: ZONA, hourCycle: 'h23' })
    cache.set(clave, f)
  }
  return f
}

function partes(d: Date, opciones: Intl.DateTimeFormatOptions): Record<string, string> {
  const r: Record<string, string> = {}
  for (const p of formato(opciones).formatToParts(d)) r[p.type] = p.value
  return r
}

/** Momento (epoch en segundos) como lo piden los filtros de Eventos: `AAAA-MM-DDTHH:MM`, en hora de Ecuador. */
export function paraFiltro(epochS: number): string {
  const p = partes(new Date(epochS * 1000), {
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  })
  return `${p.year}-${p.month}-${p.day}T${p.hour}:${p.minute}`
}

export interface OpcionesFecha {
  /** Unidad de los números (por defecto segundos). */
  unidad?: UnidadEpoch
  /** Texto cuando no hay fecha válida (por defecto «—»). */
  vacio?: string
}

function montar(
  v: EntradaFecha,
  o: OpcionesFecha,
  campos: { anio?: boolean; dia?: boolean; hora?: boolean; segundos?: boolean },
): string {
  const d = aFecha(v, o.unidad)
  if (!d) return o.vacio ?? '—'
  const p = partes(d, {
    ...(campos.dia ? { day: '2-digit', month: '2-digit' } : {}),
    ...(campos.anio ? { year: 'numeric' } : {}),
    ...(campos.hora ? { hour: '2-digit', minute: '2-digit' } : {}),
    ...(campos.segundos ? { second: '2-digit' } : {}),
  })
  const fecha = campos.dia ? `${p.day}/${p.month}${campos.anio ? `/${p.year}` : ''}` : ''
  const hora = campos.hora ? `${p.hour}:${p.minute}${campos.segundos ? `:${p.second}` : ''}` : ''
  return [fecha, hora].filter(Boolean).join(' ')
}

/** «14:05» (o «14:05:09» con segundos). */
export function formatearHora(v: EntradaFecha, o: OpcionesFecha & { segundos?: boolean } = {}): string {
  return montar(v, o, { hora: true, segundos: o.segundos })
}

/** «23/12/2026». */
export function formatearFecha(v: EntradaFecha, o: OpcionesFecha = {}): string {
  return montar(v, o, { dia: true, anio: true })
}

/** «23/12 14:05» — fecha sin año y hora, para tablas. */
export function formatearFechaHoraCorta(v: EntradaFecha, o: OpcionesFecha = {}): string {
  return montar(v, o, { dia: true, hora: true })
}

/** «23/12/2026 14:05» (o «23/12/2026 14:05:09» con segundos). */
export function formatearFechaHora(v: EntradaFecha, o: OpcionesFecha & { segundos?: boolean } = {}): string {
  return montar(v, o, { dia: true, anio: true, hora: true, segundos: o.segundos })
}

/** «23/12» a partir de un día «AAAA-MM-DD» (sin pasar por zonas horarias: ya es un día de Ecuador). */
export function formatearDiaMes(dia: string): string {
  return /^\d{4}-\d{2}-\d{2}/.test(dia) ? `${dia.slice(8, 10)}/${dia.slice(5, 7)}` : dia
}
