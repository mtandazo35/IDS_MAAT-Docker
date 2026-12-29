import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { consultarApi, enviarApi } from './cliente'

function conNodo(ruta: `/api/v1/${string}`, nodo?: string): `/api/v1/${string}` {
  if (!nodo) return ruta
  const sep = ruta.includes('?') ? '&' : '?'
  return `${ruta}${sep}nodo=${encodeURIComponent(nodo)}` as `/api/v1/${string}`
}

// ============================================================================
// Cuarentena
// ============================================================================

export type ListaCuarentena = 'normal' | 'graduada' | 'dns'

export interface PruebaCuarentena {
  sid?: string | number
  rev?: string | number
  sig?: string
  ts?: number
  dst?: string
  dport?: number | string
  tipo?: string
  rrname?: string
  flow_id?: string | number
}

export interface ReputacionDestino {
  ip?: string
  cidr?: string
  fuente?: string
  categoria?: string
  puerto_c2?: boolean
  contexto?: boolean
  vigente?: boolean
  fetched_valid?: number
  expira?: number
}

export interface CandidatoCuarentena {
  ip: string
  router?: string
  riesgo?: number
  banda?: string
  confianza?: string
  n_evidencias?: number
  evidencias?: string[]
  firma?: string
  destinos?: number
  puertos?: number
  total_alertas?: number
  alertas_cnc?: number
  firmas_cnc?: number
  alertas_dns?: number
  firmas_dns?: number
  ultima?: number
  pruebas?: PruebaCuarentena[]
  reputacion?: ReputacionDestino[]
  dominios_feeds?: [string, number][]
}

export interface MotivoEnviado {
  tipo?: string
  score?: number | string
  banda?: string
  conteo?: string
  firma?: string
  desglose?: string
}

export interface EnviadoCuarentena {
  cuando?: number
  last_eval?: number
  sigue?: boolean
  en_router?: boolean
  lista?: string
  por?: string
  motivo?: MotivoEnviado & Partial<CandidatoCuarentena>
}

export interface DestinoMalo {
  ip: string
  pais?: string
  categoria?: string
  fuente?: string
  firma?: string
  cpes: number
  alertas: number
  enviado?: boolean
}

export interface DatosInternosCuarentena {
  generado?: number
  ventana_min?: number
  umbral_dns?: number
  candidatos?: CandidatoCuarentena[]
  dns_candidatos?: CandidatoCuarentena[]
  reputacion_listas?: { ok?: boolean; info?: string }
}

/** Lo último que midió el sensor del punto que se mira (en «Todos», el peor). */
export interface SaludSensor {
  nivel?: 'ok' | 'warn' | 'down' | string
  titulo?: string
  suricata?: boolean
  tzsp_mode?: boolean
  tzsp?: boolean
  ifaces?: string[]
  pps?: number | null
  /** Fracción descartada en el último intervalo de stats; null = N/D (reinicio, sin datos). */
  drop_ratio?: number | null
  /** Descarte real (issue #12): último intervalo, agregado de la ventana y nivel sostenido. */
  descarte?: {
    pct?: number | null
    pct_ventana?: number | null
    nivel?: 'nd' | 'ok' | 'aviso' | 'critico' | string
    aviso?: number
    critico?: number
    ventana?: number
  } | null
  /** Lo que se pierde ANTES de la captura (receptor TZSP), mismo cálculo y forma que `descarte`. */
  descarte_tzsp?: {
    pct?: number | null
    pct_ventana?: number | null
    nivel?: 'nd' | 'ok' | 'aviso' | 'critico' | string
  } | null
  /** Segundos desde el último evento «stats» del Suricata. */
  stats_edad?: number | null
  /** Cuándo se publicaron las reglas en uso (epoch) y hace cuánto (s). */
  reglas_ts?: number | null
  reglas_edad?: number | null
  reporte_edad?: number | null
  ts?: number
}

/** El aviso de arriba de Cuarentena: verde, rojo «Falta configurar la conexión» o gris (dry-run). */
export type EstadoEnvioCuarentena = 'activo' | 'falta_conexion' | 'sugerencia'

export interface RespuestaCuarentena {
  ok: boolean
  datos: DatosInternosCuarentena
  listos: string[]
  enviados: Record<string, EnviadoCuarentena>
  enviados_dns: Record<string, EnviadoCuarentena>
  enviados_graduada: Record<string, EnviadoCuarentena>
  destinos: DestinoMalo[]
  destinos_confianza: string[]
  estado_envio?: EstadoEnvioCuarentena
  sensor?: SaludSensor | null
  refresco_s?: number
}

export interface RespuestaFichaCuarentena {
  ok: boolean
  ip: string
  pid?: string
  alternativas?: string[]
  candidato?: CandidatoCuarentena | null
  categoria?: string
  enviado?: EnviadoCuarentena | null
}

export interface ResultadoQuitar {
  ip: string
  ok: boolean
  error: string
}

export function useCuarentena(nodo?: string) {
  return useQuery({
    queryKey: ['cuarentena', nodo || ''],
    queryFn: () => consultarApi<RespuestaCuarentena>(conNodo('/api/v1/cuarentena', nodo)),
  })
}

export function useFichaCuarentena(ip: string | null, nodo?: string) {
  return useQuery({
    queryKey: ['cuarentena-ficha', ip || '', nodo || ''],
    queryFn: () =>
      consultarApi<RespuestaFichaCuarentena>(
        conNodo(`/api/v1/cuarentena/ficha?ip=${encodeURIComponent(ip || '')}`, nodo),
      ),
    enabled: Boolean(ip),
  })
}

export function useEnviarCuarentena() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (cuerpo: {
      ip: string
      score?: number
      lista: ListaCuarentena
      confirmar_vieja?: boolean
    }) => enviarApi<{ ok: boolean; mensaje: string }>('POST', '/api/v1/cuarentena/ips', cuerpo),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['cuarentena'] })
    },
  })
}

/** Saca IPs de su lista del MikroTik (sin refrescar la pantalla: lo hace quien llama). */
export function quitarDeCuarentena(cuerpo: { ips: string[]; lista: ListaCuarentena }) {
  return enviarApi<{ ok: boolean; resultados: ResultadoQuitar[] }>('DELETE', '/api/v1/cuarentena/ips', cuerpo)
}

export function useQuitarCuarentena() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: quitarDeCuarentena,
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['cuarentena'] })
    },
  })
}

export function useEnviarConfirmados(nodo?: string) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (lista: 'normal' | 'dns') =>
      enviarApi<{ ok: boolean; enviados: number; mensaje: string }>(
        'POST',
        conNodo('/api/v1/cuarentena/enviar-confirmados', nodo),
        { lista },
      ),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['cuarentena'] })
    },
  })
}

export function useGestionarDestinoBloqueado() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ ip, quitar }: { ip: string; quitar: boolean }) =>
      enviarApi<{ ok: boolean; mensaje: string }>(
        quitar ? 'DELETE' : 'POST',
        '/api/v1/cuarentena/destinos-bloqueados',
        { ip },
      ),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['cuarentena'] })
    },
  })
}

export function useGestionarDestinoConfianza() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ destino, quitar }: { destino: string; quitar: boolean }) =>
      enviarApi<{ ok: boolean; cantidad: number; mensaje: string }>(
        quitar ? 'DELETE' : 'POST',
        '/api/v1/cuarentena/destinos-confianza',
        { destino },
      ),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['cuarentena'] })
    },
  })
}

// ============================================================================
// Reputación y Redes públicas
// ============================================================================

export type DireccionDenunciadaRed = [string, number, number, string, string]

export interface DatosRedReputacion {
  tipo: 'red'
  red: string
  hosts: number
  desc?: string
  denunciadas: DireccionDenunciadaRed[]
  n_den: number
  ts: number
}

export interface DatosIpReputacion {
  tipo?: undefined
  ip: string
  score: number
  pais?: string
  isp?: string
  dominio?: string
  uso?: string
  tor?: boolean
  blanca?: boolean
  reportes: number
  denunciantes: number
  ultimo?: string
  cats?: [number, number][]
  cats_nom?: string[]
  ejemplos?: string[]
  ts: number
}

export type DatosReputacionEntrada = DatosRedReputacion | DatosIpReputacion

export interface ResultadoReputacion {
  ip: string
  datos: DatosReputacionEntrada | null
  origen: string
  error: string
}

export interface HistorialPublica {
  ultimo_score?: number
  ultimo_ts?: number
}

export interface DnsblInfo {
  ts?: number
  n_listadas?: number
  n_pbl?: number
  n_ips?: number
  truncado?: boolean
  rechazadas?: string[]
  /** Listas que la edición comercial no consulta por licencia; con todas, `sin_consultar`. */
  omitidas?: string[]
  sin_consultar?: boolean
  ips?: Record<string, { listas?: string[]; solo_pbl?: boolean }>
  /** Movimientos en listas negras (el más viejo primero): entró o salió, en qué lista, cuánto estuvo. */
  eventos?: MovimientoDnsbl[]
}

export interface MovimientoDnsbl {
  ts: number
  ip: string
  ev: 'entra' | 'sale' | string
  lista: string
  estuvo?: number
}

/** Un CPE del nodo que encaja con lo que se denuncia de la pública (candidato, no culpable). */
export interface CausantePublica {
  clave: string
  ip: string
  motivos: string[]
  riesgo: number
  en_cuarentena: boolean
}

export interface PlanBloqueo {
  dias: number
  filas: { n: number; puerto: string; que_es: string; alertas: number; peso: number; motivo: string }[]
  ia: { resumen: string; modelo: string; inventados: number } | null
  reglas: string
  limpio: number
}

/** «Qué toca hacer ahora» para salir de las listas negras. */
export interface SalidaListas {
  estado: 'espera' | 'caduca' | 'pedir' | string
  titulo: string
  detalle: string
  tendencia: { pico: number; hoy: number; desde_pico: number }
  listas: { nombre: string; politica: string; url: string; nota: string }[]
  expediente: string
  plan: PlanBloqueo | null
}

export interface AnalisisPublica {
  con_categorias: boolean
  causantes: CausantePublica[]
  listado: { solo_infra: boolean; por_que: string; culpables: CausantePublica[] } | null
  salida: SalidaListas | null
}

export interface RespuestaReputacionInicio {
  ok: boolean
  resultados: []
  aviso: string
  configurada: boolean
  restantes: number
  restantes_red: number
  publicas: Record<string, string[]>
  historial: Record<string, HistorialPublica>
  dnsbl: Record<string, DnsblInfo>
  cache: Record<string, DatosReputacionEntrada>
  dias_sin_abuso: Record<string, number> | number
  /** Por entrada: candidatos con su botón Cuarentena, a quién mirar por el listado y qué toca hacer. */
  analisis?: Record<string, AnalisisPublica>
}

export interface RespuestaReputacionBusqueda {
  ok: boolean
  resultados: ResultadoReputacion[]
  aviso: string
}

export interface RespuestaReputacionFicha {
  ok: boolean
  ip: string
  datos: DatosIpReputacion
  origen: string
}

export interface RespuestaRedesPublicas {
  ok: boolean
  redes: Record<string, string[]>
  origen: Record<string, Record<string, string>>
}

export function useReputacionInicio(nodo?: string) {
  return useQuery({
    queryKey: ['reputacion-inicio', nodo || ''],
    queryFn: () => consultarApi<RespuestaReputacionInicio>(conNodo('/api/v1/reputacion', nodo)),
  })
}

export function useReputacionBusqueda(ips: string, refrescar: boolean, nodo?: string) {
  return useQuery({
    queryKey: ['reputacion-busqueda', ips, refrescar, nodo || ''],
    queryFn: () => {
      const qs = new URLSearchParams({ ips })
      if (refrescar) qs.set('refrescar', '1')
      if (nodo) qs.set('nodo', nodo)
      return consultarApi<RespuestaReputacionBusqueda>(`/api/v1/reputacion?${qs.toString()}`)
    },
    enabled: Boolean(ips.trim()),
  })
}

export function useReputacionFicha(ip: string | null, nodo?: string) {
  return useQuery({
    queryKey: ['reputacion-ficha', ip || '', nodo || ''],
    queryFn: () =>
      consultarApi<RespuestaReputacionFicha>(
        conNodo(`/api/v1/reputacion/${encodeURIComponent(ip || '')}`, nodo),
      ),
    enabled: Boolean(ip),
  })
}

export function useDenunciarIp() {
  return useMutation({
    mutationFn: (cuerpo: { ip: string; firma: string; dport: string; proto: string; n: string }) =>
      enviarApi<{ ok: boolean; mensaje: string }>('POST', '/api/v1/reputacion/denuncias', cuerpo),
  })
}

export function useRedesPublicas(habilitado: boolean) {
  return useQuery({
    queryKey: ['redes-publicas'],
    queryFn: () => consultarApi<RespuestaRedesPublicas>('/api/v1/redes-publicas'),
    enabled: habilitado,
  })
}

export function useEstadoRedesPublicas(habilitado: boolean, sondear: boolean) {
  return useQuery({
    queryKey: ['redes-publicas-estado'],
    queryFn: () => consultarApi<{ ok: boolean; revisando: string[] }>('/api/v1/redes-publicas/estado'),
    enabled: habilitado,
    refetchInterval: sondear ? 3000 : false,
  })
}

export function useAgregarEntradaPublica() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ rid, entrada }: { rid: string; entrada: string }) =>
      enviarApi<{ ok: boolean; nuevas: string[] }>(
        'POST',
        `/api/v1/redes-publicas/${encodeURIComponent(rid)}/entradas`,
        { entrada },
      ),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['reputacion-inicio'] })
      void qc.invalidateQueries({ queryKey: ['redes-publicas'] })
      void qc.invalidateQueries({ queryKey: ['redes-publicas-estado'] })
    },
  })
}

export function useQuitarEntradaPublica() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ rid, entrada }: { rid: string; entrada: string }) =>
      enviarApi<{ ok: boolean }>(
        'DELETE',
        `/api/v1/redes-publicas/${encodeURIComponent(rid)}/entradas`,
        { entrada },
      ),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['reputacion-inicio'] })
      void qc.invalidateQueries({ queryKey: ['redes-publicas'] })
    },
  })
}

export function useDetectarPublicas() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (rid: string) =>
      enviarApi<{
        ok: boolean
        mensaje: string
        marcar?: Record<string, string[]> | null
        halladas?: string[]
        nuevas?: string[]
      }>('POST', `/api/v1/redes-publicas/${encodeURIComponent(rid)}/detectar`, {}),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['reputacion-inicio'] })
      void qc.invalidateQueries({ queryKey: ['redes-publicas'] })
      void qc.invalidateQueries({ queryKey: ['redes-publicas-estado'] })
    },
  })
}

export function useRevisarPublicas() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: () => enviarApi<{ ok: boolean }>('POST', '/api/v1/redes-publicas/revisar', {}),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['redes-publicas-estado'] })
      void qc.invalidateQueries({ queryKey: ['reputacion-inicio'] })
    },
  })
}

// ============================================================================
// Exclusiones
// ============================================================================

export interface ExclusionRegla {
  id?: string
  tipo: 'src' | 'dst'
  ip: string
  motivo?: string
  puertos: number[]
  sid?: string
  hasta?: number
  vencida?: boolean
  nodo?: string
  autor?: string
  creado?: number
}

export interface PayloadExclusion {
  tipo: 'src' | 'dst'
  ip: string
  nodo: string
  puertos: number[]
  sid: string
  vigencia: string
  motivo: string
}

export function useExclusiones() {
  return useQuery({
    queryKey: ['exclusiones'],
    queryFn: () => consultarApi<{ ok: boolean; exclusiones: ExclusionRegla[] }>('/api/v1/exclusiones'),
  })
}

export function useCrearExclusion() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (cuerpo: PayloadExclusion) =>
      enviarApi<{ ok: boolean; mensaje: string }>('POST', '/api/v1/exclusiones', cuerpo),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['exclusiones'] })
    },
  })
}

export function useEditarExclusion() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ id, cuerpo }: { id: string; cuerpo: PayloadExclusion }) =>
      enviarApi<{ ok: boolean; mensaje: string }>('PUT', `/api/v1/exclusiones/${encodeURIComponent(id)}`, cuerpo),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['exclusiones'] })
    },
  })
}

export function useEliminarExclusion() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (id: string) =>
      enviarApi<{ ok: boolean; mensaje: string }>('DELETE', `/api/v1/exclusiones/${encodeURIComponent(id)}`, {}),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['exclusiones'] })
    },
  })
}

export function useImportarExclusiones() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (exclusiones: unknown[]) =>
      enviarApi<{ ok: boolean; mensaje: string; advertencia?: boolean }>(
        'POST',
        '/api/v1/exclusiones/importar',
        { exclusiones },
      ),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['exclusiones'] })
    },
  })
}

export function useNuncaBloquear() {
  return useQuery({
    queryKey: ['exclusiones-nunca'],
    queryFn: () => consultarApi<{ ok: boolean; texto: string }>('/api/v1/exclusiones/nunca'),
  })
}

export function useGuardarNuncaBloquear() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (texto: string) =>
      enviarApi<{ ok: boolean; mensaje: string; advertencia: boolean; texto: string }>(
        'PUT',
        '/api/v1/exclusiones/nunca',
        { texto },
      ),
    onSuccess: (datos) => {
      qc.setQueryData(['exclusiones-nunca'], { ok: true, texto: datos.texto })
    },
  })
}

// --- Hallazgos en mi red (Shadowserver, issue #22) ---

export interface HallazgoRed {
  ip: string
  pid: string
  punto: string
  informe: string
  nombre: string
  puerto: string
  protocolo: string
  detalle: string
  primera: string | null
  ultima: string | null
  veces: number
}

export interface RespuestaHallazgosRed {
  ok: boolean
  configurada: boolean
  estado: string
  reintento: string | null
  actualizado: string | null
  alta: string
  hallazgos: HallazgoRed[]
}

export function useHallazgosRed(nodo?: string) {
  return useQuery({
    queryKey: ['hallazgos-red', nodo || ''],
    queryFn: () => consultarApi<RespuestaHallazgosRed>(conNodo('/api/v1/hallazgos-red', nodo)),
  })
}
