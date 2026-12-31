import { consultarApi, enviarApi } from './cliente'
import { aFecha, formatearFecha, formatearFechaHoraCorta } from '../lib/fechas'

export interface EtapaSalud {
  id: string
  nombre: string
  estado: string
  detalle: string
}

export interface SaludPunto {
  estado: string
  etapas: EtapaSalud[]
  nota: string
  directo?: boolean
}

export interface SituacionVpn {
  clave: string
  texto: string
  motivo: string
}

export interface RetencionPunto {
  desde: number | string | null
  /** Máximo de días de eventos del punto (lo fija su ficha; 30 por defecto). */
  objetivo_dias?: number | null
  dias?: number | null
  anticipado: boolean | null
  ultimo_anticipado?: number | string | null
  fuente: string
  bytes?: number | null
  disco_total?: number | null
  disco_libre?: number | null
  pct_disco?: number | null
}

export interface DiscoIds {
  srv_ids_libre_pct?: number
  total: number
  usado: number
  libre: number
}

export interface PuntoListaItem {
  id: string
  nombre: string
  estado: string | null
  avisos: string[]
  salud: SaludPunto
  vpn: SituacionVpn
  espejo_pps: number | null
  espejo_ultimo: string | null
  retencion: RetencionPunto
  suricata: string
  alertas_24h: number
}

export interface OrdenEnCurso {
  orden: string | null
  pid: string | null
  paso: string | null
}

export interface ColaOrquestador {
  en_curso: OrdenEnCurso | null
  pendientes?: number
}

export interface TotalesPuntos {
  puntos: number
  operativos: number
  vpn_conectadas: number
  alertas_24h: number
}

export interface RespuestaListaPuntos {
  ok: boolean
  puntos: PuntoListaItem[]
  cola: ColaOrquestador | null
  estado_actualizado: string | null
  totales: TotalesPuntos
  capacidad?: Record<string, number>
  disco?: DiscoIds | null
}

export interface CoberturaPrefijos {
  muestra: number
  dentro: number
  pct_fuera: number
  fuera: [string, number][]
  sugeridas: string[]
}

export interface FichaPunto {
  id: string
  nombre: string
  resumen: {
    estado: string | null
    avisos: string[]
    salud: SaludPunto
    espejo_pps: number | null
    espejo_ultimo: string | null
    suricata: {
      estado: string
      paquetes: number | null
      descartados: number | null
      /** % descartado en el último intervalo de stats (null = N/D: reinicio, sin datos). */
      descarte_pct?: number | null
      /** % agregado de la ventana (de serie 5 min), si la cubre entera. */
      descarte_ventana_pct?: number | null
      descarte_nivel?: 'nd' | 'ok' | 'aviso' | 'critico' | string
      /** Lo que se pierde ANTES de la captura (receptor TZSP: socket UDP y envío a la veth). */
      descarte_tzsp_pct?: number | null
      descarte_tzsp_ventana_pct?: number | null
      descarte_tzsp_nivel?: 'nd' | 'ok' | 'aviso' | 'critico' | string
      /** Segundos desde el último evento «stats» del Suricata. */
      stats_edad_s?: number | null
      /** Cuándo se publicaron las reglas en uso (ISO, hora de Ecuador). */
      reglas_fecha?: string | null
    }
    alertas_24h: number
    retencion: RetencionPunto
    perfil: string | null
    ros_version: string | number | null
  }
  vpn: {
    situacion: SituacionVpn
    directo: boolean
    contenedor: string
    ip_real: string | null
    puerto: number | null
    red_tunel: string | null
    sensor: string | null
    tzsp_puerto: number | null
    mk_ip: string | null
    /** «Origen de la VPN»: la IP fija o, sin ella, la orden de consola para fijarla (solo al administrador). */
    origen?: { fijo: string | null; orden: string | null }
  }
  api: {
    usuario: string
    puerto: number
    tls?: boolean
    enviar?: boolean
    clave_guardada?: boolean
    huella_fijada?: boolean
    /** Con huella fijada: confirmada (por quién y cuándo) o fijada automáticamente. */
    huella?: {
      estado: 'confirmada' | 'automatica' | 'sin' | string
      fijada: string
      quien: string | null
      cuando: string | null
    }
  }
  prefijos: {
    redes: string[]
    cobertura: CoberturaPrefijos | null
  }
  logs: {
    disponible: boolean
  }
  baja: {
    disponible: boolean
  }
  telegram?: {
    chat: string
    bot_configurado: boolean
  }
  atacantes?: {
    modo: string
  }
}

export interface RespuestaFichaPunto {
  ok: boolean
  punto: FichaPunto
}

export interface RespuestaEncolada {
  ok: boolean
  op_id: string
}

export interface RespuestaBaja {
  ok: boolean
  op_id: string
  orden: string
  nota: string
}

export interface RespuestaHuella {
  ok: boolean
  texto: string
}

export interface RespuestaLogs {
  ok: boolean
  parte: 'vpn' | 'suricata'
  lineas: string[]
}

export interface RespuestaComandosPunto {
  ok: boolean
  directo: boolean
  comandos: string
  clave_puesta: boolean
  usuario: string | null
  clave: string | null
  ros_version: string | number | null
  /** «Recomendaciones antes de pegar»: la cabecera del script, una frase por punto. */
  recomendaciones?: string[]
  /** Las líneas «# AVISO:» del script, que van en rojo arriba. */
  avisos?: string[]
}

export interface CertificadoPruebaApi {
  huella: string
  fijada: boolean
  creado: string
  texto: string
}

export interface DatosPruebaApi {
  ok: boolean
  titulo: string
  router: string
  modelo: string
  version: string
  conexion: string
  ssl: boolean
  puerto: number
  via: string
  certificado: CertificadoPruebaApi | null
  usuario: string
  enviar: boolean
  que_hacer: string
  ordenes: string
  detalle: string
}

export interface RespuestaAccionMensaje {
  ok: boolean
  mensaje: string
  prueba?: DatosPruebaApi
}

export interface PasoOperacion {
  nombre: string
  estado: string
  detalle?: string
  dur_s?: number
}

export interface EstadoOperacion {
  orden: string
  titulo: string
  pid: string | null
  terminada: boolean
  etapa?: string
  avance?: string
  porcentaje?: number | null
  delante?: number
  pasos?: PasoOperacion[]
  aviso?: string
  ok?: boolean
  mensaje?: string
  titulo_fin?: string
  siguiente?: string
  /** Operación fallida: lo que dijeron los contenedores antes de deshacer («Ver los últimos logs»). */
  logs?: string[]
  /** La clave de la VPN se perdió (el orquestador se reinició antes de entregarla): hay que regenerarla. */
  clave_no_llego?: boolean
  /** Alta o Regenerar que entrega la clave de la VPN (se ve UNA vez). */
  credenciales?: CredencialesOperacion
}

export interface CredencialesOperacion {
  usuario: string | null
  clave: string
  /** false: falta la clave maestra, el panel no la guardó y no la vuelve a mostrar. */
  clave_guardada: boolean
  comandos: string
  recomendaciones: string[]
  avisos: string[]
  /** Solo Regenerar: la orden que cambia la clave en un router que ya tiene la VPN. */
  orden_set?: string
  certificado_renovado?: boolean
}

export const RETENCION_OBJETIVO_DIAS = 30
/** Lo más que se puede poner a un punto (el orquestador no acepta más). */
export const RETENCION_MAX_DIAS = 90
export const RE_NOMBRE_PUNTO = /^[a-z0-9][a-z0-9-]{1,30}$/
export const RE_HUELLA_SHA256 = /^[0-9a-f]{64}$/i

export const ESTADOS_PUNTO: Record<string, string> = {
  creando: 'Creando',
  activo: 'Activo',
  parado: 'Parado',
  error: 'Con error',
  borrando: 'Borrando',
  pausado: 'Pausado',
}

/** Estados del contenedor tal como llegan del servidor (los de Docker, en inglés). */
const ESTADOS_CONTENEDOR: Record<string, string> = {
  sano: 'Sano',
  enfermo: 'Enfermo',
  arrancando: 'Arrancando',
  'en marcha': 'En marcha',
  'no existe': 'No existe',
  created: 'Creado',
  running: 'En marcha',
  restarting: 'Reiniciando',
  removing: 'Eliminando',
  paused: 'Pausado',
  exited: 'Detenido',
  dead: 'Caído',
}

export function textoContenedor(estado: string | null | undefined): string {
  return estado ? (ESTADOS_CONTENEDOR[estado] ?? estado) : '—'
}

export const AVISOS_PUNTO: Record<string, string> = {
  'SIN-ESPEJO': 'No llega el espejo del MikroTik desde hace 10 min o más',
  'ESPEJO-NO-LLEGA': 'El espejo llega al receptor del punto pero Suricata no ve paquetes',
  'NETNS-DISTINTO': 'VPN y Suricata quedaron en redes distintas (el orquestador lo corrige)',
  REINICIOS: '3 o más reinicios en la última hora',
  DISCO: 'Queda poco disco libre en el servidor (< 15 %): pueden borrarse eventos antes de 30 días',
  'DNS-ATAQUE': 'Posible ataque al DNS del punto',
}

export const SALUD_TEXTO: Record<string, string> = {
  operativa: 'Operativa',
  degradada: 'Degradada',
  'sin datos': 'Sin datos',
  desconectada: 'VPN caída',
  deshabilitada: 'Deshabilitada',
  desconocido: 'Desconocido',
  creando: 'Creando…',
  arrancando: 'Arrancando',
  esperando: 'Esperando MikroTik',
  error: 'Con error',
}

export const ORDENES_TITULO: Record<string, string> = {
  'punto.crear': 'Crear punto',
  'punto.borrar': 'Borrar punto',
  'punto.vpn.regenerar': 'Regenerar la clave de la VPN',
  'punto.arrancar': 'Arrancar el punto',
  'punto.parar': 'Parar el punto',
  'punto.reiniciar': 'Reiniciar el punto',
  'punto.ajustar': 'Ajustar el punto',
  'panel.baja': 'Dar de baja el punto',
}

export function textoSalud(sal: SaludPunto | undefined): string {
  const est = sal?.estado || 'desconocido'
  if (est === 'desconectada' && sal?.directo) return 'Receptor caído'
  return SALUD_TEXTO[est] ?? est
}

export function varianteSalud(estado: string | undefined): 'ok' | 'warn' | 'bad' | 'muted' {
  if (estado === 'operativa') return 'ok'
  if (estado === 'degradada' || estado === 'esperando') return 'warn'
  if (estado === 'desconectada' || estado === 'error') return 'bad'
  return 'muted'
}

export function tonoEtapa(estado: string): 'ok' | 'warn' | 'bad' | 'muted' {
  if (estado === 'ok' || estado === 'sano') return 'ok'
  if (estado === 'aviso' || estado === 'degradada') return 'warn'
  if (estado === 'fallo' || estado === 'error' || estado === 'caido') return 'bad'
  return 'muted'
}

export function varianteVpn(clave: string | undefined): 'ok' | 'warn' | 'bad' | 'muted' {
  if (clave === 'conectada') return 'ok'
  if (clave === 'esperando') return 'warn'
  if (clave === 'caida') return 'bad'
  return 'muted'
}

export function textoRouterOs(rosVersion: string | number | null | undefined): string {
  const v = rosVersion == null ? '' : String(rosVersion)
  if (v === '6') return 'RouterOS 6.49+ o 7'
  if (v === '7') return 'RouterOS 7'
  return '—'
}

/** Los dos bloques del script del orquestador, cada uno tal cual se pega (sus líneas sin tocar, con el salto
 * final para que se ejecute la última). Sin las dos marcas, `null`: se enseña y se copia entero. */
export function partirVersiones(texto: string): { v7: string; v6: string; soloV7: boolean } | null {
  const lineas = texto.split('\n')
  const i7 = lineas.findIndex((l) => l.startsWith('# --- RouterOS v7'))
  const i6 = lineas.findIndex((l) => l.startsWith('# --- RouterOS v6'))
  if (i7 < 0 || i6 <= i7) return null
  const bloque = (desde: number, hasta?: number) => {
    const trozo = lineas.slice(desde, hasta)
    while (trozo.length && ['', '#'].includes(trozo[trozo.length - 1].trim())) trozo.pop()
    return `${trozo.join('\n')}\n`
  }
  return {
    v7: bloque(i7, i6),
    v6: bloque(i6),
    // lo dice la cabecera del script en un punto declarado RouterOS 7
    soloV7: lineas.slice(0, i7).some((l) => l.includes('El bloque v6 solo conecta')),
  }
}

export function formatearEdadIso(iso: string | null | undefined, ahoraMs = Date.now()): string | null {
  if (!iso) return null
  const t = Date.parse(iso)
  if (Number.isNaN(t)) return null
  const seg = Math.max(0, Math.floor((ahoraMs - t) / 1000))
  if (seg < 90) return `${seg} s`
  if (seg < 5400) return `${Math.floor(seg / 60)} min`
  if (seg < 172800) return `${Math.floor(seg / 3600)} h`
  return `${Math.floor(seg / 86400)} días`
}

const UNIDADES_BYTES = ['B', 'KB', 'MB', 'GB', 'TB'] as const

/** Formatea una cantidad de bytes en formato legible es-EC (p. ej. «4,2 GB», «200 GB»). */
export function formatearBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes) || bytes < 0) return '—'
  if (bytes < 1024) return `${Math.round(bytes).toLocaleString('es-EC')} B`
  let valor = bytes
  let idx = 0
  while (valor >= 1024 && idx < UNIDADES_BYTES.length - 1) {
    valor /= 1024
    idx += 1
  }
  const texto = valor.toLocaleString('es-EC', {
    maximumFractionDigits: idx <= 1 ? 0 : 1,
  })
  return `${texto} ${UNIDADES_BYTES[idx]}`
}

export function formatearRetencion(ret: RetencionPunto | undefined, ahoraMs = Date.now()): {
  texto: string
  dias: number | null
  avisoAnticipado: boolean
  bajoObjetivo: boolean
  objetivo: number
  /** Fecha del dato más viejo (dd/mm/aaaa), o null sin eventos. */
  desdeTexto: string | null
  tituloAnticipado: string
  bytes: number | null
  bytesTexto: string | null
  pctDisco: number | null
  librePct: number | null
} {
  const bytes =
    typeof ret?.bytes === 'number' && Number.isFinite(ret.bytes) && ret.bytes >= 0 ? ret.bytes : null
  const bytesTexto = bytes !== null ? formatearBytes(bytes) : null
  const pctDisco =
    typeof ret?.pct_disco === 'number' && Number.isFinite(ret.pct_disco) ? ret.pct_disco : null
  const librePct =
    typeof ret?.disco_total === 'number' &&
    ret.disco_total > 0 &&
    typeof ret?.disco_libre === 'number' &&
    Number.isFinite(ret.disco_libre)
      ? (ret.disco_libre / ret.disco_total) * 100
      : null
  const avisoAnticipado = Boolean(ret?.anticipado)
  const fechaAnticipado = ret?.ultimo_anticipado ? formatearFechaHoraCorta(ret.ultimo_anticipado) : '—'
  const tituloAnticipado = avisoAnticipado
    ? fechaAnticipado !== '—'
      ? `Hubo borrado anticipado por disco el ${fechaAnticipado}: el disco bajó del 15 % libre y se borraron antes de tiempo los eventos más viejos`
      : 'Hubo borrado anticipado por disco: el disco bajó del 15 % libre y se borraron antes de tiempo los eventos más viejos'
    : ''
  const objetivo =
    typeof ret?.objetivo_dias === 'number' &&
    Number.isInteger(ret.objetivo_dias) &&
    ret.objetivo_dias >= 1 &&
    ret.objetivo_dias <= RETENCION_MAX_DIAS
      ? ret.objetivo_dias
      : RETENCION_OBJETIVO_DIAS
  const comun = { avisoAnticipado, tituloAnticipado, bytes, bytesTexto, pctDisco, librePct, objetivo }

  const d = aFecha(ret?.desde)
  if (!d) return { ...comun, texto: 'Sin eventos todavía', dias: null, bajoObjetivo: false, desdeTexto: null }

  const dias =
    typeof ret?.dias === 'number' && Number.isFinite(ret.dias)
      ? Math.max(0, Math.floor(ret.dias))
      : Math.max(0, Math.floor((ahoraMs - d.getTime()) / 86_400_000))
  const fecha = formatearFecha(d)

  return {
    ...comun,
    texto: `Desde ${fecha} (${dias} día${dias === 1 ? '' : 's'})`,
    desdeTexto: fecha,
    dias,
    bajoObjetivo: !avisoAnticipado && dias < objetivo,
  }
}

export function generarTokenOp(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID()
  }
  const plantilla = 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'
  return plantilla.replace(/[xy]/g, (c) => {
    const r = Math.floor(Math.random() * 16)
    const v = c === 'x' ? r : (r & 0x3) | 0x8
    return v.toString(16)
  })
}

export function obtenerPuntos() {
  return consultarApi<RespuestaListaPuntos>('/api/v1/puntos')
}

export interface CrearPuntoPayload {
  nombre: string
  modo: 'vpn' | 'directo'
  mk_ip?: string
  op?: string
}

export function crearPunto(datos: CrearPuntoPayload) {
  return enviarApi<RespuestaEncolada>('POST', '/api/v1/puntos', datos)
}

export function obtenerFichaPunto(pid: string) {
  return consultarApi<RespuestaFichaPunto>(`/api/v1/puntos/${encodeURIComponent(pid)}`)
}

export function obtenerHuellaPunto(pid: string) {
  return consultarApi<RespuestaHuella>(`/api/v1/puntos/${encodeURIComponent(pid)}/huella`)
}

export function borrarPunto(pid: string, confirmar: string, limpiarRouter: boolean) {
  return enviarApi<RespuestaBaja>('DELETE', `/api/v1/puntos/${encodeURIComponent(pid)}`, {
    confirmar,
    limpiar_router: limpiarRouter,
  })
}

export interface AccionApiPayload {
  accion: 'guardar' | 'probar' | 'confirmar' | 'olvidar'
  user?: string
  pass?: string
  api_puerto?: number
  tls?: boolean
  enabled?: boolean
  huella?: string
  op?: string
}

export function accionApiPunto(pid: string, datos: AccionApiPayload) {
  return enviarApi<RespuestaAccionMensaje>(
    'POST',
    `/api/v1/puntos/${encodeURIComponent(pid)}/api`,
    datos,
  )
}

export function desbanearPunto(pid: string, ip: string, op?: string) {
  return enviarApi<RespuestaAccionMensaje>(
    'POST',
    `/api/v1/puntos/${encodeURIComponent(pid)}/desbanear`,
    { ip, op },
  )
}

export interface AccionTelegramPayload {
  accion: 'guardar' | 'probar' | 'quitar'
  chat?: string
  op?: string
}

export function accionTelegramPunto(pid: string, datos: AccionTelegramPayload) {
  return enviarApi<RespuestaAccionMensaje>(
    'PUT',
    `/api/v1/puntos/${encodeURIComponent(pid)}/telegram`,
    datos,
  )
}

export interface AccionAtacantesPayload {
  accion: 'guardar' | 'enviar'
  modo?: '' | 'auto' | 'manual'
  sin_limpiar?: boolean
  op?: string
}

export function accionAtacantesPunto(pid: string, datos: AccionAtacantesPayload) {
  return enviarApi<RespuestaAccionMensaje>(
    'PUT',
    `/api/v1/puntos/${encodeURIComponent(pid)}/atacantes`,
    datos,
  )
}

export function obtenerLogsPunto(pid: string, parte: 'vpn' | 'suricata') {
  return consultarApi<RespuestaLogs>(
    `/api/v1/puntos/${encodeURIComponent(pid)}/logs?parte=${encodeURIComponent(parte)}`,
  )
}

export function obtenerComandosPunto(pid: string) {
  return consultarApi<RespuestaComandosPunto>(
    `/api/v1/puntos/${encodeURIComponent(pid)}/comandos`,
  )
}

export function regenerarVpnPunto(pid: string, op?: string) {
  return enviarApi<RespuestaEncolada>(
    'POST',
    `/api/v1/puntos/${encodeURIComponent(pid)}/regenerar`,
    { op },
  )
}

export function accionServicioPunto(
  pid: string,
  accion: 'arrancar' | 'parar' | 'reiniciar',
  op?: string,
) {
  return enviarApi<RespuestaEncolada>(
    'POST',
    `/api/v1/puntos/${encodeURIComponent(pid)}/${accion}`,
    { op },
  )
}

export function actualizarPrefijosPunto(pid: string, redes: string, op?: string) {
  return enviarApi<RespuestaEncolada>(
    'PUT',
    `/api/v1/puntos/${encodeURIComponent(pid)}/prefijos`,
    { redes, op },
  )
}

export function cambiarRetencionPunto(pid: string, dias: number, op?: string) {
  return enviarApi<RespuestaEncolada>(
    'PUT',
    `/api/v1/puntos/${encodeURIComponent(pid)}/retencion`,
    { dias, op },
  )
}

export function obtenerOperacion(opId: string) {
  return consultarApi<EstadoOperacion>(`/api/v1/operaciones/${encodeURIComponent(opId)}`)
}
