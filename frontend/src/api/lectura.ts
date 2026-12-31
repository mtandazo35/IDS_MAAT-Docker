import { type VeredictoIa } from './ajustes'
import { consultarApi, enviarApi } from './cliente'
import { type DuenoIp, type TopOrigen } from './resumen'

export type { DuenoIp, TopOrigen, VeredictoIa }

function sufijoNodo(nodo?: string | null) {
  return nodo ? `?nodo=${encodeURIComponent(nodo)}` : ''
}

function unirQuery(params: Record<string, string | number | undefined | null>) {
  const qs = new URLSearchParams()
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && String(v) !== '') {
      qs.set(k, String(v))
    }
  }
  const str = qs.toString()
  return str ? `?${str}` : ''
}

// --- Top orígenes (complemento de src/api/resumen.ts) ---

export interface TopDestinoFila {
  origen: string
  punto: string
  /** Nombre del abonado según el MikroTik del punto; vacío si no se conoce. */
  cliente?: string
  puerto_origen: string
  puerto_destino: string
  protocolo: string
  alertas: number
}

export interface TopDestino {
  ip: string
  alertas: number
  origenes: number
  dueno: DuenoIp
  filas: TopDestinoFila[]
}

export interface DominioMalo {
  dominio: string
  por: string
  consultas: number
  cpes: number
  origenes: [string, number][]
  resolutores: string[]
}

export interface AtacanteEntranteFila {
  destino: string
  puerto_destino: string
  protocolo: string
  firma: string
  alertas: number
}

export interface AtacanteEntrante {
  ip: string
  punto: string
  pais: string
  dueno: DuenoIp
  alertas: number
  destinos: number
  filas: AtacanteEntranteFila[]
}

export interface ResolutorDns {
  ip: string
  consultas: number
  cpes: number
}

export type TopCompletoRespuesta =
  | { ok: true; pendiente: true; victimas_phishing?: VictimaPhishing[] }
  | {
      ok: true
      pendiente: false
      filas: TopOrigen[]
      destinos: TopDestino[]
      dominios: DominioMalo[]
      entrantes: AtacanteEntrante[]
      resolutores: ResolutorDns[]
    }

export function obtenerTopCompleto(nodo?: string | null) {
  return consultarApi<TopCompletoRespuesta>(`/api/v1/top${sufijoNodo(nodo)}`)
}

export interface DuenosRespuesta {
  ok: true
  duenos: Record<string, { org: string; legit: boolean; via: string }>
}

export function obtenerDuenos(ips: string[]) {
  const qs = new URLSearchParams()
  for (const ip of ips.slice(0, 40)) {
    qs.append('ip', ip)
  }
  return consultarApi<DuenosRespuesta>(`/api/v1/duenos?${qs.toString()}`)
}

export function enviarCuarentenaDesdeTop(ip: string, score: number, nodo?: string | null) {
  return enviarApi<{ ok: boolean; mensaje?: string }>(
    'POST',
    `/api/v1/cuarentena/ips${sufijoNodo(nodo)}`,
    { ip, score, lista: 'normal' },
  )
}

export function denunciarAtacanteDesdeTop(datos: {
  ip: string
  firma: string
  dport: string
  proto: string
  n: number
}) {
  return enviarApi<{ ok: boolean; mensaje: string }>('POST', '/api/v1/reputacion/denuncias', datos)
}

// --- Detalle ---

export interface DetalleFila {
  origen: string
  punto: string
  nombre_punto: string
  puerto_origen: string
  destino: string
  puerto_destino: string
  protocolo: string
  firma: string
  firma_es: string
  alertas: number
  primera: string | null
  ultima: string | null
  duracion_s: number
}

export type DetalleRespuesta =
  | { ok: true; pendiente: true }
  // total y cobertura solo vienen al filtrar por IP
  | { ok: true; pendiente: false; filas: DetalleFila[]; total?: number; cobertura?: string }

export interface FiltroDetalle {
  destino?: string
  origen?: string
  /** Nombre del punto del origen (en «Todos» la misma IP privada se repite). */
  punto?: string
}

export function obtenerDetalle(nodo?: string | null, filtro: FiltroDetalle = {}) {
  return consultarApi<DetalleRespuesta>(`/api/v1/detalle${unirQuery({ nodo, ...filtro })}`)
}

// --- Eventos ---

export interface FiltrosEventos {
  desde?: string
  hasta?: string
  tipo?: string
  firma?: string
  sev?: string
  ip?: string
  ipdir?: string
  puerto?: string
  pdir?: string
  proto?: string
  por?: string
  cursor?: string
}

export interface EventoFila {
  pid: string
  fecha: string
  fecha_us: number
  evento: Record<string, unknown>
  ref: string
}

export interface EventosRespuesta {
  ok: true
  filas: EventoFila[]
  siguiente: string | null
  parcial: boolean
  motivo: string | null
  hasta_us: number | null
  fichero_corte: [string, string] | null
  bytes: number
  incompletas: number
  sin_fecha: number
  rechazados: [string, string][]
  omitidos: [string, string, number, string][]
  ficheros: number
  desde_us: number
  techo_us: number
  sin_garantia: boolean
  /** Retención efectiva: desde cuándo hay eventos de cada punto (null si no queda ninguno). */
  disponible_desde?: { pid: string; desde: string | null }[]
}

export interface EventoDetalleRespuesta {
  ok: true
  pid: string
  fichero: string
  offset: number
  evento: Record<string, unknown>
}

export function obtenerEventos(filtros: FiltrosEventos, nodo?: string | null) {
  const qs = unirQuery({
    nodo: nodo || undefined,
    desde: filtros.desde,
    hasta: filtros.hasta,
    tipo: filtros.tipo,
    firma: filtros.firma,
    sev: filtros.sev,
    ip: filtros.ip,
    ipdir: filtros.ipdir,
    puerto: filtros.puerto,
    pdir: filtros.pdir,
    proto: filtros.proto,
    por: filtros.por,
    cursor: filtros.cursor,
  })
  return consultarApi<EventosRespuesta>(`/api/v1/eventos${qs}`)
}

export function obtenerDetalleEvento(ref: string, nodo?: string | null) {
  const qs = unirQuery({ nodo: nodo || undefined, ref })
  return consultarApi<EventoDetalleRespuesta>(`/api/v1/eventos/detalle${qs}`)
}

// --- Histórico ---

export interface MetricaDia {
  sal?: number
  ruido?: number
  cpes_n?: number
  hueco?: boolean
  cats?: Record<string, number>
  puertos?: Record<string, number>
}

export interface AtacanteBorde {
  ip: string
  pais: string
  fuente: string
  fuentes?: string[]
  firma?: string
  puertos?: string[]
  alertas: number
  destinos: number
  ultima?: number
  /** A qué puntos atacó, el que más alertas tiene primero. */
  puntos?: { pid: string; alertas: number }[]
  /** «En el router»: null si ningún punto de los que se miran tiene «Cortar atacantes» activado. */
  en_router?: EnRouterAtacante | null
}

export type EnRouterAtacante =
  | { estado: 'no_va' }
  | { estado: 'pendiente' }
  | { estado: 'en_router'; ts: number; hasta: number; en: number; va: number }

/** Qué es un feed de IPs (la explicación debajo de la tabla de atacantes). */
export interface FeedIp {
  id: string
  nombre: string
  que: string
  url: string
  ips: number
  bajada: number | null
  contexto: boolean
}

export interface CortarAtacantes {
  activos: number
  auto: number
  lista: string
  min_alertas: number
  min_destinos: number
  feeds: FeedIp[]
}

export interface HistoricoRespuesta {
  ok: true
  dias: number
  serie: [string, MetricaDia | null][]
  acciones: Record<string, Record<string, number>>
  hay: boolean
  hoy: string
  tendencia_detalle: string
  con_datos: [string, MetricaDia | null][]
  media_actual: number
  media_anterior: number
  dias_completos_actual: number
  dias_completos_anterior: number
  incompletos: number
  total: number
  ruido: number
  cpes_pico: number
  enviados: number
  liberados: number
  atacantes: AtacanteBorde[]
  cortar?: CortarAtacantes
}

export function obtenerHistorico(dias: 7 | 30 | 90 | 365, nodo?: string | null) {
  const qs = unirQuery({ d: dias, nodo: nodo || undefined })
  return consultarApi<HistoricoRespuesta>(`/api/v1/historico${qs}`)
}

export function enviarAtacantesMikrotik(nodo?: string | null) {
  return enviarApi<{ ok: boolean; mensaje?: string; enviados?: number }>(
    'POST',
    `/api/v1/atacantes/enviar${sufijoNodo(nodo)}`,
    {},
  )
}

// --- Conducta / Reporte ---

export interface ConductaFila {
  ip: string
  nodo?: string
  alertas: number
  dias: number
  ultima: number
  destinos_n: number
  firmas?: [string, number][]
  puertos?: [string | number, number][]
  malos?: [string, number][]
  dominios?: [string, number][]
  destinos?: [string, number][]
  _cat?: string
}

export interface FirmaRuidosa {
  firma: string
  cpes: number
  total: number
  pct: number
  nivel: 'alto' | 'medio'
}

export interface VictimaPhishing {
  pid: string
  ip: string
  cliente: string
  dominios: [string, number][]
  visitas: number
  primera: number
  ultima: number
  origen: ('firma' | 'dns' | string)[]
  ia?: Record<string, VeredictoIa>
}

/** Consultas DNS de los abonados a dominios que bloquea el DNS del IDS (salen de lo que ve Suricata). */
export interface ConductaDnsFuente {
  fuente: string
  nombre: string
  consultas: number
}

export interface ConductaDnsDominio {
  dominio: string
  fuente: string
  nombre: string
  consultas: number
  abonados: number
  /** Día (AAAA-MM-DD) de la primera y la última consulta en el periodo. */
  primera: string
  ultima: string
}

export interface ConductaDnsAbonado {
  ip: string
  nodo?: string
  consultas: number
  fuentes: string[]
  dominio: string
  primera: string | null
  ultima: string | null
}

export type ConductaDns =
  | { hay_datos: false }
  | {
      hay_datos: true
      total: number
      abonados_n: number
      por_fuente: ConductaDnsFuente[]
      top: ConductaDnsDominio[]
      abonados: ConductaDnsAbonado[]
    }

export type ConductaRespuesta =
  | { ok: true; pendiente: true }
  | {
      ok: true
      pendiente: false
      reporte: { dias?: number; generado?: number; lineas?: number; dns?: ConductaDns }
      q: string
      filas: ConductaFila[]
      categorias: string[]
      por_categoria: Record<string, number>
      alertas: number
      graves: number
      firmas_ruidosas: FirmaRuidosa[]
      actividad: ConductaFila[]
      victimas_phishing?: VictimaPhishing[]
      total: number
      pagina: number
      paginas: number
      por_pagina: number
    }

export function obtenerConducta(
  params: { q?: string; p?: number; n?: number },
  nodo?: string | null,
) {
  const qs = unirQuery({
    q: params.q,
    p: params.p,
    n: params.n,
    nodo: nodo || undefined,
  })
  return consultarApi<ConductaRespuesta>(`/api/v1/conducta${qs}`)
}

export function regenerarConducta(nodo?: string | null) {
  return enviarApi<{ ok: boolean }>('POST', `/api/v1/conducta/regenerar${sufijoNodo(nodo)}`, {})
}

export function urlConductaCsv(nodo?: string | null) {
  return `/api/v1/conducta.csv${sufijoNodo(nodo)}`
}

export type TipoInforme = 'ejecutivo' | 'detallado'

export function urlInformePdf(
  dias: number,
  nodo?: string | null,
  tipo: TipoInforme = 'ejecutivo',
): `/api/v1/${string}` {
  return `/api/v1/informe.pdf${unirQuery({ dias, tipo, nodo: nodo || undefined })}`
}
