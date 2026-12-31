import { consultarApi, enviarApi } from './cliente'

export type EtiquetaBarra = string | [string, string, string, string?, string?]

export type ParBarra = [EtiquetaBarra, number]

export interface AtacantesDestino {
  /** Orígenes distintos; `top` trae como mucho 10, de más a menos alertas. */
  total: number
  top: [ip: string, punto: string, alertas: number][]
}

export interface DetallePaisMapa {
  ips: [string, number][]
  ports: [string, number][]
  srcs: [string, number][]
  nip: number
  npt: number
  nsr: number
}

/** Un DNS público anycast (issue #17): sin ubicación física; `geoip` es solo el país del registro. */
export interface ServicioAnycast {
  ip: string
  proveedor: string
  servicio: string
  geoip: string
  ubicacion: string
  alertas: number
  ports: [string, number][]
  srcs: [string, number][]
  npt: number
  nsr: number
}

export interface AnycastMapa {
  categoria: string
  total: number
  servicios: ServicioAnycast[]
}

export interface MapaResumen {
  paises: Record<string, number>
  /** Alertas con país + las de DNS anycast (ninguna se pierde). */
  total: number
  detalle: Record<string, DetallePaisMapa>
  origen: [number, number]
  /** Ausente en reportes anteriores al issue #17. */
  anycast?: AnycastMapa
}

export interface EstadoVentana {
  ok?: boolean
  elegida?: number
  generada?: number
  pendiente: boolean
  listos?: number
  total?: number
  v?: string
}

export interface ResumenDatos {
  alertas: number
  origenes: number
  destinos: number
  ips_vistas: number
  ips_vistas_limite: boolean
  puertos: number
  intervalos: [number, number][]
  intervalo_s: number
  atacantes_puerto: ParBarra[]
  origenes_top: ParBarra[]
  destinos_top: ParBarra[]
  /** Quién ataca a cada destino del ranking. Ausente en reportes anteriores. */
  atacantes_destino?: Record<string, AtacantesDestino>
  firmas_top: ParBarra[]
  mapa: MapaResumen
}

export type ResumenRespuesta =
  | { ok: true; pendiente: true }
  | {
      ok: true
      pendiente: false
      version: string
      generado: string
      ventana_min: number
      punto: string
      nombre: string
      cobertura: string
      estado: EstadoVentana
      ventana: number
      resumen: ResumenDatos
    }

export interface DuenoIp {
  org: string | null
  legit: boolean
  via: string
  pendiente: boolean
  fuente: string
  abuseipdb?: {
    score?: number
    reportes?: number
    denunciantes?: number
    cats_nom?: string[]
  } | null
}

export interface FilaTopOrigen {
  puerto_origen: string
  destino: string
  puerto_destino: string
  protocolo: string
  alertas: number
  /** Servicio habitual del puerto destino (53/UDP → DNS…); falta en informes anteriores. */
  servicio?: string
  dueno: DuenoIp
}

export interface TopOrigen {
  identidad: string
  ip: string
  punto: string
  alertas: number
  riesgo: number
  banda: string
  cuarentena: boolean
  destinos: number
  puertos: number
  filas: FilaTopOrigen[]
}

function sufijoNodo(nodo?: string | null) {
  return nodo ? `?nodo=${encodeURIComponent(nodo)}` : ''
}

export function obtenerResumen(nodo?: string | null) {
  return consultarApi<ResumenRespuesta>(`/api/v1/resumen${sufijoNodo(nodo)}`)
}

export function obtenerEstadoResumen(nodo?: string | null) {
  return consultarApi<EstadoVentana>(`/api/v1/resumen/estado${sufijoNodo(nodo)}`)
}

/** Rango largo de «En vivo» (solo consulta): sale del historial de cada punto. */
export interface RangoResumen {
  ok: boolean
  dias: number
  desde: string
  hasta: string
  datos_desde: string | null
  generado: number
  /** `alertas: null` = día sin datos, no un cero. */
  serie: { dia: string; alertas: number | null }[]
  total: number
  equipos: number
  firmas_distintas: number
  firmas: { firma: string; nombre: string; alertas: number }[]
  origenes: { ip: string; punto: string; alertas: number }[]
  dominios: { dominio: string; veces: number }[]
  entrantes: { ip: string; alertas: number }[]
  puertos_entrantes: { puerto: string; alertas: number }[]
  sin_historial: string[]
}

export function obtenerRango(dias: number, nodo?: string | null) {
  const q = new URLSearchParams({ dias: String(dias) })
  if (nodo) q.set('nodo', nodo)
  return consultarApi<RangoResumen>(`/api/v1/resumen/rango?${q.toString()}`)
}

/** `nodo`: lo que se está mirando; el servidor lo genera antes que los demás puntos. */
export function cambiarVentanaResumen(min: number, nodo?: string | null) {
  return enviarApi<{ ok: boolean }>('PUT', '/api/v1/resumen/ventana', nodo ? { min, nodo } : { min })
}
