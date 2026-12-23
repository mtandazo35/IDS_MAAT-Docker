import { consultarApi, enviarApi } from './cliente'

export type EtiquetaBarra = string | [string, string, string, string?, string?]

export type ParBarra = [EtiquetaBarra, number]

export interface DetallePaisMapa {
  ips: [string, number][]
  ports: [string, number][]
  srcs: [string, number][]
  nip: number
  npt: number
  nsr: number
}

export interface MapaResumen {
  paises: Record<string, number>
  total: number
  detalle: Record<string, DetallePaisMapa>
  origen: [number, number]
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

export type TopRespuesta =
  | { ok: true; pendiente: true }
  | {
      ok: true
      pendiente: false
      filas: TopOrigen[]
      destinos: unknown[]
      dominios: unknown[]
      entrantes: unknown[]
      resolutores: { ip: string; consultas: number; cpes: number }[]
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

export function obtenerTop(nodo?: string | null) {
  return consultarApi<TopRespuesta>(`/api/v1/top${sufijoNodo(nodo)}`)
}

export function cambiarVentanaResumen(min: number) {
  return enviarApi<{ ok: boolean }>('PUT', '/api/v1/resumen/ventana', { min })
}
