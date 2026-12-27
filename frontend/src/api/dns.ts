import { consultarApi } from './cliente'

export interface AtaqueDns {
  activo: boolean
  desde: number | null
  motivo: string
}

/** [epoch, qps, bloqueadas_ps, nxdomain_ps, cache_pct] */
export type MuestraSerieDns = [number, number, number, number, number]

export interface PruebaSondaDns {
  clave: string
  nombre: string
  /** ok | fallo | inconcluso */
  r: string
  detalle: string
  ms: number | null
}

/** Sondas activas al Unbound del punto (cada 30 s, desde el orquestador). */
export interface SondasDns {
  /** ok | caido | desconocido | sin-datos */
  estado: string
  desde: number | null
  ultimo_acierto: number | null
  p50_ms: number | null
  p95_ms: number | null
  /** '' | aviso | critico: p95 por encima del umbral durante 5 min */
  lenta: string
  fallidas: string[]
  ts: number | null
  pruebas: PruebaSondaDns[]
  p95_aviso_ms: number | null
  p95_critico_ms: number | null
}

export interface PuntoDnsEstado {
  pid: string
  nombre: string
  ip: string
  estado: 'encendido' | 'apagado' | 'sin-datos' | 'error' | string
  uptime_s: number | null
  qps: number
  qps_max_24h: number
  peticiones_24h: number
  peticiones_total: number
  bloqueadas_24h: number
  nxdomain_24h: number
  cache_pct: number
  tiempo_medio_ms: number | null
  descartadas_24h: number
  ataque: AtaqueDns
  tipos: [string, number][]
  serie: MuestraSerieDns[]
  /** null con el DNS apagado o sin ronda de sondas todavía; ausente en un panel anterior. */
  sondas?: SondasDns | null
}

export interface DnsEstadoRespuesta {
  ok: true
  /** null: no se sabe (el orquestador no respondió); no es lo mismo que apagado. */
  activo: boolean | null
  generado: number
  puntos: PuntoDnsEstado[]
}

/** Consulta el estado y estadísticas del DNS del IDS para uno o todos los puntos visibles. */
export function obtenerEstadoDns(nodo?: string | null) {
  const qs = nodo ? `?nodo=${encodeURIComponent(nodo)}` : ''
  return consultarApi<DnsEstadoRespuesta>(`/api/v1/dns/estado${qs}`)
}
