import { consultarApi } from './cliente'

export interface AtaqueDns {
  activo: boolean
  desde: number | null
  motivo: string
}

/** [epoch, qps, bloqueadas_ps, nxdomain_ps, cache_pct] */
export type MuestraSerieDns = [number, number, number, number, number]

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
