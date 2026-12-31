import { useQuery } from '@tanstack/react-query'
import { consultarApi, enviarApi } from './cliente'

export type RolUsuario = 'admin' | 'operador' | 'lectura'

export interface DefinicionPermiso {
  id: string
  etiqueta: string
  global: boolean
}

export interface GrupoPermisosCatalogo {
  clave: string
  titulo: string
  permisos: readonly DefinicionPermiso[]
}

/** Catálogo oficial de permisos (`permisos.CATALOGO` del backend). */
export const CATALOGO_PERMISOS: readonly GrupoPermisosCatalogo[] = [
  {
    clave: 'resumen',
    titulo: 'Resumen',
    permisos: [
      { id: 'resumen.ver', etiqueta: 'En vivo, Top y Detalle', global: false },
      { id: 'resumen.historico', etiqueta: 'Histórico', global: false },
      { id: 'resumen.conducta', etiqueta: 'Reporte de conducta (y su CSV)', global: false },
      { id: 'resumen.conducta_generar', etiqueta: 'Generar el reporte ahora', global: false },
      { id: 'resumen.informe', etiqueta: 'Informe PDF', global: false },
      { id: 'resumen.eventos', etiqueta: 'Eventos', global: false },
      { id: 'resumen.todos', etiqueta: 'Vista «Todos» (acumulado de los puntos que ve)', global: false },
    ],
  },
  {
    clave: 'dns',
    titulo: 'DNS',
    permisos: [{ id: 'dns.ver', etiqueta: 'Estadísticas DNS', global: false }],
  },
  {
    clave: 'cuarentena',
    titulo: 'Cuarentena',
    permisos: [
      { id: 'cuarentena.ver', etiqueta: 'Ver candidatos, enviados y destinos', global: false },
      { id: 'cuarentena.enviar', etiqueta: 'Enviar y quitar de cuarentena', global: false },
      { id: 'cuarentena.graduada', etiqueta: 'Cuarentena graduada', global: false },
      { id: 'cuarentena.dns', etiqueta: 'Lista DNS', global: false },
      { id: 'cuarentena.masivo', etiqueta: 'Envío masivo de confirmados', global: false },
      { id: 'cuarentena.destinos', etiqueta: 'Bloquear destinos', global: false },
      { id: 'cuarentena.confianza', etiqueta: 'Destinos de confianza (lista global)', global: true },
    ],
  },
  {
    clave: 'reputacion',
    titulo: 'Consultar IP',
    permisos: [
      { id: 'reputacion.ver', etiqueta: 'Ver las IPs públicas y su estado', global: false },
      { id: 'reputacion.consultar', etiqueta: 'Consultar AbuseIPDB', global: false },
      { id: 'reputacion.denunciar', etiqueta: 'Denunciar a AbuseIPDB', global: true },
    ],
  },
  {
    clave: 'puntos',
    titulo: 'Puntos',
    permisos: [
      { id: 'puntos.ver', etiqueta: 'Ver la lista y la ficha', global: false },
      { id: 'puntos.api', etiqueta: 'API del MikroTik (guardar, probar, huella)', global: false },
      { id: 'puntos.prefijos', etiqueta: 'Prefijos', global: false },
      { id: 'puntos.vpn_ver', etiqueta: 'Ver los comandos y la clave de la VPN', global: false },
      { id: 'puntos.vpn_regenerar', etiqueta: 'Regenerar la clave de la VPN', global: false },
      { id: 'puntos.arrancar', etiqueta: 'Arrancar, parar y reiniciar', global: false },
      { id: 'puntos.logs', etiqueta: 'Logs', global: false },
      { id: 'puntos.telegram', etiqueta: 'Avisos por Telegram del punto (su chat)', global: false },
      { id: 'puntos.atacantes', etiqueta: 'Cortar atacantes (mandarlos al MikroTik del punto)', global: false },
      { id: 'puntos.crear', etiqueta: 'Crear puntos', global: true },
      { id: 'puntos.borrar', etiqueta: 'Borrar puntos (libera su puerto y su firewall)', global: true },
      { id: 'puntos.desbanear', etiqueta: 'Desbanear una IP (fail2ban, global)', global: true },
    ],
  },
  {
    clave: 'usuarios',
    titulo: 'Usuarios',
    permisos: [
      { id: 'usuarios.ver', etiqueta: 'Ver los usuarios', global: false },
      { id: 'usuarios.editar', etiqueta: 'Crear y editar usuarios', global: false },
      { id: 'usuarios.borrar', etiqueta: 'Borrar y desactivar usuarios', global: false },
    ],
  },
  {
    clave: 'ajustes',
    titulo: 'Ajustes',
    permisos: [
      { id: 'ajustes.empresa', etiqueta: 'Empresa (nombre y logo)', global: true },
      { id: 'ajustes.mikrotik', etiqueta: 'MikroTik: políticas, listas y reglas globales', global: true },
      { id: 'ajustes.publicas', etiqueta: 'IPs públicas de los puntos', global: true },
      { id: 'ajustes.feeds', etiqueta: 'Feeds e IA', global: true },
      { id: 'ajustes.telegram', etiqueta: 'Telegram', global: true },
      { id: 'ajustes.dns', etiqueta: 'Resolutores DNS', global: true },
      { id: 'ajustes.dnsids', etiqueta: 'DNS del IDS (listas RPZ y DNS por cliente)', global: true },
      { id: 'ajustes.exclusiones', etiqueta: 'Exclusiones', global: true },
      { id: 'ajustes.confianza', etiqueta: 'IPs de confianza del panel', global: true },
      { id: 'ajustes.ventana', etiqueta: 'Ventana del resumen', global: true },
      { id: 'ajustes.reglas', etiqueta: 'Actualizar las reglas', global: true },
      { id: 'ajustes.actualizar', etiqueta: 'Actualizar el panel', global: true },
      { id: 'ajustes.bitacora', etiqueta: 'Bitácora y registro', global: true },
    ],
  },
] as const

export const GRUPOS_EDITABLES = CATALOGO_PERMISOS.map((g) => g.clave).join(',')

export const TODOS_PERMISOS: string[] = CATALOGO_PERMISOS.flatMap((g) =>
  g.permisos.map((p) => p.id),
)

const PLANTILLA_LECTURA: string[] = [
  'resumen.ver',
  'resumen.historico',
  'resumen.conducta',
  'resumen.informe',
  'resumen.eventos',
  'resumen.todos',
  'dns.ver',
  'cuarentena.ver',
  'reputacion.ver',
]

const PLANTILLA_OPERADOR: string[] = [
  ...PLANTILLA_LECTURA,
  'resumen.conducta_generar',
  'cuarentena.enviar',
  'cuarentena.graduada',
  'cuarentena.dns',
  'cuarentena.masivo',
  'cuarentena.destinos',
  'cuarentena.confianza',
  'reputacion.consultar',
  'reputacion.denunciar',
  'puntos.ver',
  'puntos.api',
  'puntos.prefijos',
  'puntos.vpn_ver',
  'puntos.vpn_regenerar',
  'puntos.arrancar',
  'puntos.logs',
  'puntos.telegram',
  'puntos.atacantes',
]

export const PLANTILLAS_ROL: Record<RolUsuario, string[]> = {
  lectura: PLANTILLA_LECTURA,
  operador: PLANTILLA_OPERADOR,
  admin: TODOS_PERMISOS,
}

export const ROLES_EDITABLES: readonly RolUsuario[] = ['operador', 'lectura']

export const ROL_ETIQUETA: Record<RolUsuario, string> = {
  admin: 'Administrador',
  operador: 'Operador',
  lectura: 'Solo lectura',
}

export const ROL_DESCRIPCION: Record<RolUsuario, string> = {
  admin:
    'Todo: usuarios, MikroTik, puntos, exclusiones, listas y actualizaciones. Con «Solo estos puntos», solo esos y como operador: sin ajustes, usuarios ni actualizaciones.',
  operador:
    'La cuarentena y la ficha de sus puntos: envía y quita CPEs de las listas del MikroTik; si ve todos los puntos, además excluye destinos y denuncia IPs. No toca usuarios ni ajustes.',
  lectura: 'Ve paneles, eventos y reportes de sus puntos. No cambia nada.',
}

export const CLAVE_MINIMA = 10

export const FEEDS_ENLACES = {
  abusech: 'https://auth.abuse.ch/',
  abusech_perfil: 'https://auth.abuse.ch/user/me',
  aidb_registro: 'https://www.abuseipdb.com/register',
  aidb_cuenta: 'https://www.abuseipdb.com/account/api/keys',
  groq: 'https://console.groq.com/',
  groq_claves: 'https://console.groq.com/keys',
  botfather: 'https://t.me/BotFather',
  telegram_guia: 'https://core.telegram.org/bots/tutorial',
} as const

export const ACCIONES_MIKROTIK: Record<string, string> = {
  nada: 'Nada (solo la lista)',
  cortar: 'Cortar todo',
  'solo-web': 'Solo navegación (DNS, web 80/443 y hora)',
  'sin-correo': 'Sin correo, envío y recepción (25/110/465/587/993/995/2525)',
  'dns-protegido': 'DNS protegido (Quad9, sin DoT/DoQ, tope 50/s)',
  'redirigir-dns': 'Redirigir DNS a tu resolutor (sin DoT/DoQ)',
  'frenar-escaneo': 'Frenar escaneo (tope 30 SYN/s y escaneo de puertos)',
  limitar: 'Limitar ancho de banda',
  'cortar-mineria': 'Cortar puertos de minería (stratum)',
  propias: 'Mis reglas (pegadas en RouterOS)',
  'cortar-entrada': 'Cortar sus conexiones nuevas (forward e input)',
}

export const ACCIONES_POR_CATEGORIA: Record<string, readonly string[]> = {
  botnet: ['solo-web', 'cortar', 'propias', 'nada'],
  escaneo: ['frenar-escaneo', 'cortar', 'solo-web', 'propias', 'nada'],
  fuerza: ['cortar', 'solo-web', 'propias', 'nada'],
  spam: ['sin-correo', 'cortar', 'propias', 'nada'],
  dns: ['dns-protegido', 'redirigir-dns', 'cortar', 'propias', 'nada'],
  minado: ['limitar', 'cortar-mineria', 'cortar', 'propias', 'nada'],
  p2p: ['limitar', 'cortar', 'propias', 'nada'],
  atacantes: ['cortar-entrada', 'nada'],
}

export const ACCION_DEFECTO_CATEGORIA: Record<string, string> = {
  botnet: 'solo-web',
  escaneo: 'frenar-escaneo',
  fuerza: 'cortar',
  spam: 'sin-correo',
  dns: 'dns-protegido',
  minado: 'nada',
  p2p: 'nada',
  atacantes: 'cortar-entrada',
}

export const LISTA_DEFECTO_CATEGORIA: Record<string, string> = {
  botnet: 'clientes-botnet',
  escaneo: 'clientes-escaneo',
  fuerza: 'clientes-fuerza-bruta',
  spam: 'clientes-spam',
  dns: 'clientes-dns-malware',
  minado: 'clientes-minado',
  p2p: 'clientes-p2p',
}

export const POLITICAS_CLASE: readonly { valor: string; etiqueta: string }[] = [
  { valor: 'nada', etiqueta: 'Nada (solo mostrar)' },
  { valor: 'notificar', etiqueta: 'Solo notificar (bitácora)' },
  { valor: 'alto', etiqueta: 'Cuarentena si el riesgo es ALTO' },
  { valor: 'medio', etiqueta: 'Cuarentena si el riesgo es MEDIO o ALTO' },
  { valor: 'siempre', etiqueta: 'Cuarentena en cuanto aparezca en el Top' },
]

export interface RespuestaMensaje {
  ok: boolean
  mensaje?: string
}

// --- Perfil (Mi cuenta) ---
export function actualizarMiClave(actual: string, nueva: string, nueva2: string) {
  return enviarApi<RespuestaMensaje>('PUT', '/api/v1/yo/clave', { actual, nueva, nueva2 })
}

export function actualizarMiFoto(avatar: string) {
  return enviarApi<RespuestaMensaje>('PUT', '/api/v1/yo/foto', { avatar })
}

// --- Empresa ---
export interface EmpresaAjustesRespuesta {
  ok: true
  nombre: string
  logo: string
  tiene_logo: boolean
}

export function obtenerEmpresaAjustes() {
  return consultarApi<EmpresaAjustesRespuesta>('/api/v1/ajustes/empresa')
}

export function guardarEmpresaAjustes(nombre: string, logo: string) {
  return enviarApi<RespuestaMensaje>('PUT', '/api/v1/ajustes/empresa', { nombre, logo })
}

export function useEmpresaAjustes(habilitado = true) {
  return useQuery({
    queryKey: ['ajustes-empresa'],
    queryFn: obtenerEmpresaAjustes,
    enabled: habilitado,
  })
}

// --- Usuarios ---
export interface UsuarioAjustes {
  user: string
  nombre?: string
  correo?: string
  role: RolUsuario
  activo?: boolean
  avatar?: string
  puntos?: string[]
  permisos?: string[]
  /** Último día en que vale la cuenta (AAAA-MM-DD, hora de Ecuador). Sin él no caduca. */
  vence?: string
  vencido?: boolean
}

export interface UsuariosRespuesta {
  ok: true
  usuarios: UsuarioAjustes[]
}

export interface DatosAltaUsuario {
  usuario: string
  clave: string
  rol: RolUsuario
  nombre: string
  correo: string
  avatar?: string
  puntos_modo: 'todos' | 'solo'
  puntos?: string[]
  perm_grupos?: string
  perm?: string[]
  /** Días de vigencia contando hoy; sin él no caduca. */
  vigencia_dias?: string
}

export interface DatosEdicionUsuario {
  nombre: string
  correo: string
  rol: RolUsuario
  clave?: string
  avatar?: string
  puntos_modo: 'todos' | 'solo'
  puntos?: string[]
  usar_rol?: string
  perm_grupos?: string
  perm?: string[]
  /** Días nuevos contando hoy; sin él ni `vigencia_quitar`, la fecha no cambia. */
  vigencia_dias?: string
  vigencia_quitar?: '1'
}

export function obtenerUsuarios() {
  return consultarApi<UsuariosRespuesta>('/api/v1/usuarios')
}

export function crearUsuario(datos: DatosAltaUsuario) {
  return enviarApi<RespuestaMensaje>('POST', '/api/v1/usuarios', datos)
}

export function editarUsuario(usuario: string, datos: DatosEdicionUsuario) {
  return enviarApi<RespuestaMensaje>('PUT', `/api/v1/usuarios/${encodeURIComponent(usuario)}`, datos)
}

export function cambiarRolUsuario(usuario: string, rol: RolUsuario) {
  return enviarApi<RespuestaMensaje>('PUT', `/api/v1/usuarios/${encodeURIComponent(usuario)}/rol`, { rol })
}

export function cambiarActivoUsuario(usuario: string, activo: boolean) {
  return enviarApi<{ ok: boolean; activo: boolean; mensaje?: string }>(
    'PUT',
    `/api/v1/usuarios/${encodeURIComponent(usuario)}/activo`,
    { activo },
  )
}

export function eliminarUsuario(usuario: string) {
  return enviarApi<RespuestaMensaje>('DELETE', `/api/v1/usuarios/${encodeURIComponent(usuario)}`, {})
}

export function useUsuarios(habilitado = true) {
  return useQuery({
    queryKey: ['ajustes-usuarios'],
    queryFn: obtenerUsuarios,
    enabled: habilitado,
  })
}

// --- Roles ---
export interface RolRespuesta {
  ok: true
  rol: RolUsuario
  permisos: string[]
}

export function obtenerRol(rol: RolUsuario) {
  return consultarApi<RolRespuesta>(`/api/v1/roles/${encodeURIComponent(rol)}`)
}

export function guardarPermisosRol(rol: RolUsuario, permisos: string[]) {
  return enviarApi<RespuestaMensaje>('PUT', `/api/v1/roles/${encodeURIComponent(rol)}`, { permisos })
}

export function useRol(rol: RolUsuario, habilitado = true) {
  return useQuery({
    queryKey: ['ajustes-rol', rol],
    queryFn: () => obtenerRol(rol),
    enabled: habilitado,
  })
}

// --- IPs de confianza y bloqueos ---
export interface RedConfianza {
  red: string
  nota: string
}

export interface BloqueoIp {
  ip: string
  segundos: number
  intentos: number
}

export interface ConfianzaRespuesta {
  ok: true
  redes: RedConfianza[]
  bloqueos: BloqueoIp[]
}

export function obtenerConfianza() {
  return consultarApi<ConfianzaRespuesta>('/api/v1/ajustes/confianza')
}

export function agregarConfianza(ip: string, nota: string) {
  return enviarApi<RespuestaMensaje>('POST', '/api/v1/ajustes/confianza', { ip, nota })
}

export function quitarConfianza(ip: string) {
  return enviarApi<RespuestaMensaje>('DELETE', '/api/v1/ajustes/confianza', { ip })
}

export function desbloquearIp(ip: string) {
  return enviarApi<RespuestaMensaje>('POST', '/api/v1/ajustes/confianza/desbloquear', { ip })
}

export function useConfianza(habilitado = true) {
  return useQuery({
    queryKey: ['ajustes-confianza'],
    queryFn: obtenerConfianza,
    enabled: habilitado,
  })
}

// --- Feeds y reputación ---
export interface EstadoClaveFeed {
  tiene_clave: boolean
  estado: 'valida' | 'invalida' | 'sin_comprobar' | string | null
  comprobada: string | null
}

export interface ModeloEstadoGroq {
  ok: boolean | null
  msg: string
  comprobado: string | null
}

/** Ficha de licencia de una fuente de inteligencia y lo que decide la edición del servidor (issue #23). */
export interface LicenciaFuente {
  id: string
  nombre: string
  usos: string[]
  licencia: string
  estado: 'aprobado' | 'condicionado' | 'pendiente' | 'prohibido' | string
  atribucion: string
  revisado: string
  motivo: string
  permitida: boolean
  bloqueo: string
  autorizada: boolean
}

export interface FeedsRespuesta {
  /** Ausente en paneles viejos. */
  licencias?: { edicion: 'laboratorio' | 'comercial' | string; fuentes: LicenciaFuente[] }
  ok: true
  tabla: string
  generado: string | null
  generado_texto: string
  corriendo: boolean
  abusech: EstadoClaveFeed
  aidb: EstadoClaveFeed & { reportar: boolean }
  groq: EstadoClaveFeed & { modelo: string; modelo_estado?: ModeloEstadoGroq | null }
  /** Shadowserver: «Hallazgos en mi red» (issue #22). Ausente en paneles viejos. */
  shadowserver?: EstadoClaveFeed
  /** Reparto entre todas las IAs. Ausente (o sin «ias») en paneles viejos: tarjeta Groq. */
  ia?: IaAjustes
}

// --- IA: reparto entre todas las IAs (el user, 2026-12-26) ---
/** Id de la ficha: groq, opencode, openrouter, ollama u otro. */
export type IdIa = string

export interface IaProveedor {
  id: IdIa
  /** Proveedor que hay debajo: Ollama es un «otro» con su propia ficha. */
  proveedor: string
  nombre: string
  consola: string
  claves: string
  aviso: string
  /** Ollama y Otro: el admin escribe la URL base. */
  url_libre: boolean
  /** Todas las IAs se pueden marcar como preferidas. */
  preferible: boolean
  cuota_defecto: number
}

export interface IaFicha extends EstadoClaveFeed {
  id: IdIa
  proveedor: string
  nombre: string
  url: string
  modelo: string
  modelo_estado: ModeloEstadoGroq | null
  cuota: number
  /** Consultas de hoy (recortadas al tope: nunca «N > M»). */
  gastadas: number
  /** Consultas que contestó hoy. */
  atendidas: number
  /** Interruptor «En el reparto». */
  activa: boolean
  preferida: boolean
  /** Tiene clave y modelo. */
  util: boolean
  /** Útil y con el interruptor encendido. */
  en_reparto: boolean
  /** Modelo de decisión (OpenCode Go): solo revisa dominios, no escribe fichas ni planes. */
  decision?: boolean
  /** ISO de hasta cuándo el proveedor pidió esperar (HTTP 429), o null. */
  pausa_hasta: string | null
  /**
   * Fuera del reparto por un fallo de cuenta o configuración (401/402/403/404, 400 de configuración o
   * redirección): hasta que se arregle (guardar clave/modelo/URL o «Comprobar») o hasta `hasta`, cuando
   * se reintenta sola. null si no hay avería. Opcional: un servidor anterior no lo manda.
   */
  averia?: { motivo: string; codigo: number | null; hasta: string | null } | null
  /** Condiciones del proveedor y qué hace con él la edición del servidor (issue #32). Un servidor anterior no lo manda. */
  licencia?: {
    edicion: string
    estado: string
    uso_comercial: string
    entrenamiento: string
    conservacion: string
    ubicacion: string
    condiciones: string
    motivo: string
    revisado: string
    permitida: boolean
    bloqueo: string
    /** Con qué se autoriza en el servidor; vacía si no está bloqueada. */
    clave: string
  }
}

export interface IaAjustes {
  proveedores: IaProveedor[]
  ias: IaFicha[]
  /** Ids del reparto en el orden en que se les pregunta ahora. */
  orden: IdIa[]
}

export interface GuardarIaDatos {
  url?: string
  /** "" o ausente = no tocarla; "BORRAR" = borrarla. */
  clave?: string
  modelo?: string
  cuota?: number
  activa?: boolean
  preferida?: boolean
}

export function guardarIa(id: IdIa, datos: GuardarIaDatos) {
  return enviarApi<RespuestaMensaje>('PUT', `/api/v1/ajustes/ia/${id}`, datos)
}

/** Enciende o apaga una IA en el reparto (pueden estar todas a la vez). */
export function repartoIa(id: IdIa, activa: boolean) {
  return enviarApi<RespuestaMensaje>('PUT', `/api/v1/ajustes/ia/${id}/reparto`, { activa })
}

/** Una IA preferida recibe las consultas antes que las demás mientras tenga cupo. */
export function preferidaIa(id: IdIa, preferida: boolean) {
  return enviarApi<RespuestaMensaje>('PUT', `/api/v1/ajustes/ia/${id}/preferida`, { preferida })
}

/** Modelos de esa IA que la cuenta puede usar con el panel (con lo guardado, o con la URL/clave que se está escribiendo). */
export function listarModelosIa(id: IdIa, datos: { url?: string; clave?: string; probar?: boolean; forzar?: boolean } = {}) {
  return enviarApi<ModelosGroqRespuesta>('POST', `/api/v1/ajustes/ia/${id}/modelos`, datos)
}

/** Prueba el modelo de esa IA con una llamada mínima de chat. */
export function comprobarModeloIa(id: IdIa, modelo?: string) {
  return enviarApi<ComprobarModeloGroqRespuesta>(
    'POST',
    `/api/v1/ajustes/ia/${id}/comprobar`,
    modelo ? { modelo } : {},
  )
}

export interface ProbarClaveRespuesta {
  ok: boolean
  estado: 'valida' | 'invalida' | 'sin_comprobar' | 'sin_clave' | string
  msg: string
  guardada?: boolean
}

export function obtenerFeeds() {
  return consultarApi<FeedsRespuesta>('/api/v1/ajustes/feeds')
}

export function guardarClaveAbuseCh(clave: string) {
  return enviarApi<RespuestaMensaje>('PUT', '/api/v1/ajustes/feeds/authkey', { clave })
}

export function guardarClaveAidb(clave: string) {
  return enviarApi<RespuestaMensaje>('PUT', '/api/v1/ajustes/feeds/aidb', { clave })
}

export function guardarReportarAidb(reportar: boolean) {
  return enviarApi<RespuestaMensaje>('PUT', '/api/v1/ajustes/feeds/reportar', { reportar })
}

export function guardarClaveGroq(clave: string, modelo: string) {
  return enviarApi<RespuestaMensaje>('PUT', '/api/v1/ajustes/feeds/groq', { clave, modelo })
}

export interface ModeloGroq {
  id: string
  dueno: string
  contexto: number | null
  /** No se pudo probar ahora (límite, sin respuesta o sin tiempo). */
  sin_comprobar?: boolean
}

export interface ModelosGroqRespuesta {
  ok: boolean
  msg: string
  modelos: ModeloGroq[]
  actual: string
  /** Modelos que la IA listó pero esta cuenta o el panel no pueden usar (no se enseñan). */
  ocultos?: number
  /** Resumen de la prueba de los modelos (cuántos responden y por qué se ocultan los demás). */
  prueba?: string
}

/** Modelos de chat de la cuenta de Groq (GET /openai/v1/models, filtrado en el panel). */
export function listarModelosGroq(clave = '') {
  return enviarApi<ModelosGroqRespuesta>('POST', '/api/v1/ajustes/feeds/groq/modelos', { clave })
}

export interface ComprobarModeloGroqRespuesta {
  ok: boolean
  msg: string
  ms: number
}

/** Prueba el modelo de chat de Groq con una llamada mínima. */
export function comprobarModeloGroq(modelo?: string) {
  const cuerpo = modelo ? { modelo } : {}
  return enviarApi<ComprobarModeloGroqRespuesta>(
    'POST',
    '/api/v1/ajustes/feeds/groq/comprobar-modelo',
    cuerpo,
  )
}

export function probarClaveFeed(
  servicio: 'abusech' | 'aidb' | 'groq' | 'telegram',
  clave = '',
  chat?: string,
) {
  const cuerpo: Record<string, string> = { servicio, clave }
  if (chat !== undefined) cuerpo.chat = chat
  return enviarApi<ProbarClaveRespuesta>('POST', '/api/v1/ajustes/feeds/probar', cuerpo)
}

/** Shadowserver (issue #22): clave + secreto, solo escritura. */
export function guardarClaveShadowserver(clave: string, secreto: string) {
  return enviarApi<RespuestaMensaje>('PUT', '/api/v1/ajustes/feeds/shadowserver', { clave, secreto })
}

export function quitarClaveShadowserver() {
  return enviarApi<RespuestaMensaje>('PUT', '/api/v1/ajustes/feeds/shadowserver', { eliminar: true })
}

/** Sin datos comprueba la guardada; con clave y secreto, los pegados (sin guardarlos). */
export function comprobarShadowserver(clave = '', secreto = '') {
  const cuerpo = clave || secreto ? { clave, secreto } : {}
  return enviarApi<ProbarClaveRespuesta>('POST', '/api/v1/ajustes/feeds/shadowserver/comprobar', cuerpo)
}

export function actualizarFeedsAhora() {
  return enviarApi<{ ok: boolean; corriendo?: boolean; mensaje?: string }>(
    'POST',
    '/api/v1/ajustes/feeds/actualizar',
    {},
  )
}

export function useFeeds(habilitado = true, sondear = false) {
  return useQuery({
    queryKey: ['ajustes-feeds'],
    queryFn: obtenerFeeds,
    enabled: habilitado,
    refetchInterval: (query) => {
      if (sondear || query.state.data?.corriendo) return 2_000
      return false
    },
    refetchIntervalInBackground: false,
  })
}

// --- DNS resolutores ---
export interface DetalleResolutor {
  red: string
  proveedor: string
  tipo: 'IP' | 'Rango' | string
  origen: 'serie' | 'manual' | string
  agregado: number | null
  por: string
  nota: string
  consultas_24h: number
}

export interface ResolutoresRespuesta {
  ok: true
  resolutores: string
  detalle?: DetalleResolutor[]
}

export function obtenerResolutores() {
  return consultarApi<ResolutoresRespuesta>('/api/v1/ajustes/dns')
}

export function guardarResolutores(resolutores: string, notas?: Record<string, string>) {
  const cuerpo: { resolutores: string; notas?: Record<string, string> } = { resolutores }
  if (notas !== undefined) cuerpo.notas = notas
  return enviarApi<{ ok: boolean; cantidad: number }>('PUT', '/api/v1/ajustes/dns', cuerpo)
}

export function useResolutores(habilitado = true) {
  return useQuery({
    queryKey: ['ajustes-dns'],
    queryFn: obtenerResolutores,
    enabled: habilitado,
  })
}

// --- Telegram ---
export interface TelegramRespuesta {
  ok: true
  tiene_clave: boolean
  chat: string
  avisar_phishing?: boolean
}

export interface ChatTelegramDetectado {
  id: string
  nombre?: string
  tipo?: string
}

export interface TelegramDetectarRespuesta {
  ok: boolean
  chats?: ChatTelegramDetectado[]
  msg?: string
  bot?: string
}

export interface TelegramPruebaRespuesta {
  ok: boolean
  msg?: string
}

export function obtenerTelegram() {
  return consultarApi<TelegramRespuesta>('/api/v1/ajustes/telegram')
}

export function guardarTelegram(token: string, chat: string) {
  return enviarApi<RespuestaMensaje>('PUT', '/api/v1/ajustes/telegram', { token, chat })
}

export function cambiarAvisoPhishingTelegram(avisar_phishing: boolean) {
  return enviarApi<RespuestaMensaje>('PUT', '/api/v1/ajustes/telegram', { avisar_phishing })
}

export function detectarChatsTelegram(token: string, chat: string) {
  return enviarApi<TelegramDetectarRespuesta>('POST', '/api/v1/ajustes/telegram/detectar', {
    token,
    chat,
  })
}

export function probarMensajeTelegram(token: string, chat: string) {
  return enviarApi<TelegramPruebaRespuesta>('POST', '/api/v1/ajustes/telegram/prueba', {
    token,
    chat,
  })
}

export function useTelegram(habilitado = true) {
  return useQuery({
    queryKey: ['ajustes-telegram'],
    queryFn: obtenerTelegram,
    enabled: habilitado,
  })
}

// --- DNS del IDS y listas RPZ ---
export interface ZonaDnsIds {
  dominios: number
  generada: number | null
  recortada: boolean
}

export interface FuenteDnsIds {
  id: string
  tipo: 'feeds' | 'lista' | 'ia' | string
  nombre: string
  detalle?: string
  url?: string
  activa: boolean
  dominios: number
  invalidos?: number
  actualizada: number | null
  estado: 'ok' | 'vacia' | 'error' | 'sin-clave' | 'pendiente' | string
  error: string
  /** Aviso no grave (p. ej. lista recortada al tope de dominios). */
  aviso?: string
  de_serie?: boolean
  agregada_por?: string
  agregada?: number | null
}

export interface PuntoDnsIds {
  pid: string
  nombre: string
  sensor: string
  /** DNS del IDS encendido en ese punto; null si el orquestador no responde. */
  dns: boolean | null
  /** Cambio pedido que aún no termina. */
  cambio: '' | 'encender' | 'apagar'
  /** Por qué no salió el último cambio. */
  fallo: string
}

export interface DominioNuncaDnsIds {
  dominio: string
  de_serie: boolean
  agregado: number | null
  por: string
  nota: string
}

/** Dominio que la IA dio por malicioso y entró en la RPZ (fuente «ia»). */
export interface BloqueadoIa {
  dominio: string
  motivo: string
  /** Firma de Suricata que marcó el dominio. */
  firma: string
  /** Id del punto donde se vio. */
  punto: string
  /** Epoch en segundos. */
  agregado: number
  modelo: string
}

export interface DnsIdsRespuesta {
  ok: true
  activo: boolean
  /** Puntos de túnel con la IP del IDS dentro del túnel (el DNS de su MikroTik). */
  puntos: PuntoDnsIds[]
  estado?: Record<string, unknown>
  zona: ZonaDnsIds
  fuentes: FuenteDnsIds[]
  nunca?: DominioNuncaDnsIds[]
  /** Bloqueados por la IA, más nuevos primero; puede no venir (se trata como []). */
  bloqueados_ia?: BloqueadoIa[]
}

export async function obtenerDnsIds() {
  const datos = await consultarApi<DnsIdsRespuesta>('/api/v1/ajustes/dns-ids')
  return { ...datos, bloqueados_ia: datos.bloqueados_ia ?? [] }
}

/** Enciende o apaga el DNS del IDS de un solo punto. */
export function cambiarDnsPunto(pid: string, activo: boolean) {
  return enviarApi<RespuestaMensaje>('PUT', '/api/v1/ajustes/dns-ids/propio', { pid, activo })
}

export function agregarListaDnsIds(nombre: string, url: string) {
  return enviarApi<{ ok: boolean; fuente: FuenteDnsIds }>('POST', '/api/v1/ajustes/dns-ids/listas', {
    nombre,
    url,
  })
}

export function cambiarListaDnsIds(id: string, activa: boolean) {
  return enviarApi<RespuestaMensaje>(
    'PUT',
    `/api/v1/ajustes/dns-ids/listas/${encodeURIComponent(id)}`,
    { activa },
  )
}

export function eliminarListaDnsIds(id: string) {
  return enviarApi<RespuestaMensaje>(
    'DELETE',
    `/api/v1/ajustes/dns-ids/listas/${encodeURIComponent(id)}`,
  )
}

export function actualizarListasDnsIds() {
  return enviarApi<{ ok: boolean; mensaje: string }>('POST', '/api/v1/ajustes/dns-ids/listas/actualizar', {})
}

export function agregarNuncaDnsIds(dominio: string, nota: string) {
  return enviarApi<{ ok: boolean }>('POST', '/api/v1/ajustes/dns-ids/nunca', { dominio, nota })
}

export function eliminarNuncaDnsIds(dominio: string) {
  return enviarApi<{ ok: boolean }>(
    'DELETE',
    `/api/v1/ajustes/dns-ids/nunca/${encodeURIComponent(dominio)}`,
  )
}

/** Saca un dominio de «Bloqueados por la IA» y lo pasa a «Dominios que nunca se bloquean». */
export function quitarBloqueadoIaDnsIds(dominio: string) {
  return enviarApi<{ ok: boolean }>(
    'DELETE',
    `/api/v1/ajustes/dns-ids/ia/${encodeURIComponent(dominio)}`,
  )
}

export interface VeredictoIa {
  veredicto: 'malicioso' | 'legitimo' | 'dudoso' | string
  motivo: string
  revisado: number
  modelo: string
}

export interface RevisarIaRespuesta {
  ok: boolean
  dominio: string
  veredicto: VeredictoIa | null
  en_listas: string[]
  nunca: boolean
  msg: string
}

export function revisarDominioIa(dominio: string) {
  return enviarApi<RevisarIaRespuesta>('POST', '/api/v1/ajustes/dns-ids/revisar-ia', { dominio })
}

export function useDnsIds(habilitado = true) {
  return useQuery({
    queryKey: ['ajustes-dns-ids'],
    queryFn: obtenerDnsIds,
    enabled: habilitado,
    // con un cambio en marcha o una lista descargando se mira a menudo, hasta que termina
    refetchInterval: (q) =>
      q.state.data?.puntos.some((p) => p.cambio) ||
      q.state.data?.fuentes.some((f) => f.estado === 'pendiente')
        ? 4_000
        : false,
  })
}

// --- MikroTik ---
export interface CategoriaMikrotik {
  id: string
  nombre: string
  lista: string
  politica: string
  reglas: string
}

/** Una fila de «Atacantes de internet por punto». */
export interface AtacantesPunto {
  id: string
  nombre: string
  modo: '' | 'auto' | 'manual'
  /** Si la API del punto puede mandar: lista, falta usuario o clave, o «Enviar: no». */
  api: 'lista' | 'falta_clave' | 'no_enviar'
  /** IPs que el panel tiene puestas en su router. */
  en_router: number
}

export interface MikrotikAjustesRespuesta {
  ok: true
  configuracion: Record<string, string>
  categorias: CategoriaMikrotik[]
  doble: boolean
  /** Solo con el permiso «Cortar atacantes». */
  atacantes_puntos?: AtacantesPunto[]
  atacantes_lista?: string
}

export interface EstadoReglaClase {
  estado?: 'aplicadas' | 'pendientes' | 'ninguna' | 'apagado' | 'error' | string
  cambios?: number
  msg?: string
}

export interface EstadoReglasMikrotikRespuesta {
  ok: boolean
  texto: string
  estado: Record<string, EstadoReglaClase | string | undefined> & { _error?: string }
}

export interface AccionTextoMikrotikRespuesta {
  ok: boolean
  texto: string
}

export function obtenerMikrotikAjustes() {
  return consultarApi<MikrotikAjustesRespuesta>('/api/v1/ajustes/mikrotik')
}

export function guardarMikrotikAjustes(cuerpo: Record<string, string | boolean>) {
  return enviarApi<RespuestaMensaje>('PUT', '/api/v1/ajustes/mikrotik', cuerpo)
}

export function obtenerEstadoReglasMikrotik(rid: string) {
  const qs = rid ? `?rid=${encodeURIComponent(rid)}` : ''
  return consultarApi<EstadoReglasMikrotikRespuesta>(
    `/api/v1/ajustes/mikrotik/reglas/estado${qs}`,
  )
}

export function verReglasMikrotik(rid: string, cat: string) {
  const qs = new URLSearchParams()
  if (rid) qs.set('rid', rid)
  qs.set('cat', cat)
  return consultarApi<AccionTextoMikrotikRespuesta>(
    `/api/v1/ajustes/mikrotik/reglas/ver?${qs.toString()}`,
  )
}

export function verificarReglasMikrotik(rid: string, cat: string, texto: string) {
  return enviarApi<AccionTextoMikrotikRespuesta>('POST', '/api/v1/ajustes/mikrotik/reglas/verificar', {
    rid,
    cat,
    texto,
  })
}

export function planReglasMikrotik(rid: string, cat: string) {
  return enviarApi<AccionTextoMikrotikRespuesta>('POST', '/api/v1/ajustes/mikrotik/reglas/plan', {
    rid,
    cat,
  })
}

export function aplicarReglasMikrotik(rid: string, cat: string) {
  return enviarApi<AccionTextoMikrotikRespuesta>('POST', '/api/v1/ajustes/mikrotik/reglas/aplicar', {
    rid,
    cat,
  })
}

export function quitarReglasMikrotik(rid: string, cat: string) {
  return enviarApi<AccionTextoMikrotikRespuesta>('POST', '/api/v1/ajustes/mikrotik/reglas/quitar', {
    rid,
    cat,
  })
}

export function recargarListasMikrotik(rid: string) {
  return enviarApi<AccionTextoMikrotikRespuesta>('POST', '/api/v1/ajustes/mikrotik/listas/recargar', {
    rid,
  })
}

export function useMikrotikAjustes(habilitado = true) {
  return useQuery({
    queryKey: ['ajustes-mikrotik'],
    queryFn: obtenerMikrotikAjustes,
    enabled: habilitado,
  })
}

export function useEstadoReglasMikrotik(rid: string, habilitado = true) {
  return useQuery({
    queryKey: ['ajustes-mikrotik-estado', rid],
    queryFn: () => obtenerEstadoReglasMikrotik(rid),
    enabled: habilitado && Boolean(rid),
  })
}

// --- Reglas de Suricata ---
export function actualizarReglasSuricata() {
  return enviarApi<{ ok: boolean }>('POST', '/api/v1/ajustes/reglas/actualizar', {})
}

export interface ProgramaReglas {
  activo: boolean
  /** HH:MM en la zona del panel */
  hora: string
  zona: string
  margenMin: number | null
  /** ISO de la próxima ejecución (null si está desactivada) */
  proxima: string | null
}

export interface EstadoReglasAjuste {
  ok: boolean
  programa: ProgramaReglas
  /** release en uso, p. ej. 20261226T081500Z */
  actual: string | null
  firmas: Record<string, number>
  releases: string[]
  ultima: { codigo: string; mensaje: string; fin: string | null } | null
}

export function obtenerEstadoReglas() {
  return consultarApi<EstadoReglasAjuste>('/api/v1/ajustes/reglas')
}

export function guardarProgramaReglas(activo: boolean, hora: string) {
  return enviarApi<EstadoReglasAjuste>('PUT', '/api/v1/ajustes/reglas/automatica', { activo, hora })
}

// --- Actualizar el panel ---
export interface HistorialCommit {
  sha: string
  asunto: string
  fecha: string
  nuevo: boolean
  /** Posterior a lo instalado, pero sin nada que instalar (documentación, pruebas). */
  sin_efecto?: boolean
}

export interface BusquedaActualizacion {
  v?: number
  checked?: number
  instalada?: string
  instalada_sha?: string
  /** estable y canario: versiones firmadas (vX.Y.Z); pruebas: commits de main. */
  canal?: 'estable' | 'canario' | 'pruebas'
  ref?: string
  disponible?: boolean
  objetivo?: string
  ultimo?: string
  fecha?: string
  n?: number
  mejoras?: string[]
  /** Lado de cada mejora («Backend», «Frontend», «Backend y frontend» o ""), en el mismo orden. */
  etiquetas?: string[]
  /** Lado del total; vacío si no se sabe. */
  area?: string
  historial?: HistorialCommit[]
  error?: string
}

export interface PasoActualizacion {
  nombre: string
  estado: 'ok' | 'fallo' | 'en_curso' | 'pendiente' | 'revertido' | string
}

export interface AvanceActualizacion {
  id?: string
  estado?: 'en_curso' | 'ok' | 'revertida' | 'colgada' | 'fallo' | string
  mensaje?: string
  pasos?: PasoActualizacion[]
  desde?: string
  a?: string
  quien?: string
  inicio?: number
  fin?: number
  ts?: number
}

export interface EstadoOpActualizacion {
  estado?: string
  codigo?: string
  delante?: number
  mensaje?: string
}

export interface ActualizacionRespuesta {
  ok: true
  avance: AvanceActualizacion
  busqueda: BusquedaActualizacion
  op?: EstadoOpActualizacion
  /** false: el servicio que instala las actualizaciones no está en marcha (o es una copia de prueba). */
  servicio?: boolean
}

export function obtenerActualizacion(opId?: string) {
  const qs = opId ? `?op=${encodeURIComponent(opId)}` : ''
  return consultarApi<ActualizacionRespuesta>(`/api/v1/actualizacion${qs}`)
}

export function buscarActualizacionAhora() {
  return enviarApi<{ ok: boolean; busqueda: BusquedaActualizacion }>(
    'POST',
    '/api/v1/actualizacion/buscar',
    {},
  )
}

export function pedirActualizacionPanel(commit: string) {
  return enviarApi<{ ok: boolean; op_id: string }>('POST', '/api/v1/actualizacion/pedir', { commit })
}

export function useActualizacion(opId: string, habilitado = true) {
  return useQuery({
    queryKey: ['ajustes-actualizacion', opId],
    queryFn: () => obtenerActualizacion(opId || undefined),
    enabled: habilitado,
    refetchInterval: (query) => {
      const av = query.state.data?.avance
      const op = query.state.data?.op
      if (av?.estado === 'en_curso') return 2_000
      if (opId && op?.estado && op.estado !== 'terminada') return 2_000
      if (opId && !av?.estado && !op?.estado) return 2_000
      return false
    },
    refetchIntervalInBackground: false,
  })
}

/** Suscripción de este servidor (issue #28). */
export interface SuscripcionRespuesta {
  ok: boolean
  aplica: boolean
  estado: 'no-aplica' | 'sin-licencia' | 'invalida' | 'activa' | 'por-vencer' | 'gracia' | 'vencida' | string
  instalacion?: string
  motivo?: string
  cliente?: string
  plan?: string
  puntos?: number
  puntos_usados: number
  vence?: string
  dias?: number
}

export function useSuscripcion(habilitado = true) {
  return useQuery({
    queryKey: ['ajustes-suscripcion'],
    queryFn: () => consultarApi<SuscripcionRespuesta>('/api/v1/ajustes/suscripcion'),
    enabled: habilitado,
  })
}

export function guardarSuscripcion(licencia: string) {
  return enviarApi<SuscripcionRespuesta>('PUT', '/api/v1/ajustes/suscripcion', { licencia })
}
