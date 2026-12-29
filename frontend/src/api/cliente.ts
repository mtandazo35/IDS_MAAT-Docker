/** Error devuelto por la API o por fallo de red. */
export class ErrorApi extends Error {
  constructor(
    public readonly mensaje: string,
    public readonly estado?: number,
    public readonly noDisponible = false,
    public readonly codigo?: string,
    public readonly campos?: Record<string, string>,
  ) {
    super(mensaje)
    this.name = 'ErrorApi'
  }
}

type ObservadorApi = (caida: boolean) => void
type ObservadorNoSesion = () => void

const observadoresApi = new Set<ObservadorApi>()
const observadoresNoSesion = new Set<ObservadorNoSesion>()
let caida = false

export function estadoApi() {
  return caida
}

export function observarApi(observador: ObservadorApi) {
  observadoresApi.add(observador)
  return () => {
    observadoresApi.delete(observador)
  }
}

export function observarNoSesion(observador: ObservadorNoSesion) {
  observadoresNoSesion.add(observador)
  return () => {
    observadoresNoSesion.delete(observador)
  }
}

function informarApi(valor: boolean) {
  caida = valor
  observadoresApi.forEach((observador) => observador(valor))
}

function informarNoSesion() {
  observadoresNoSesion.forEach((observador) => observador())
}

interface RespuestaErrorJson {
  ok?: boolean
  codigo?: string
  mensaje?: string
  msg?: string
  campos?: Record<string, string>
}

async function ejecutarPeticion<T>(
  ruta: `/api/v1/${string}`,
  opciones: RequestInit,
  esLogin = false,
): Promise<T> {
  let respuesta: Response
  try {
    respuesta = await fetch(ruta, {
      ...opciones,
      credentials: 'same-origin',
    })
  } catch {
    informarApi(true)
    throw new ErrorApi('API no disponible', undefined, true, 'SIN_SERVICIO')
  }

  let detalle: RespuestaErrorJson | null = null
  if (!respuesta.ok) {
    try {
      detalle = (await respuesta.json()) as RespuestaErrorJson
    } catch {
      detalle = null
    }
  }

  // Con `codigo` propio es un error funcional de la API; sin él (o con el que pone nginx) está caída.
  if (
    [502, 503, 504].includes(respuesta.status) &&
    (!detalle?.codigo || detalle.codigo === 'SIN_SERVICIO')
  ) {
    informarApi(true)
    throw new ErrorApi('API no disponible', respuesta.status, true, 'SIN_SERVICIO')
  }

  informarApi(false)

  if (!respuesta.ok) {
    if (respuesta.status === 401 && !esLogin) {
      informarNoSesion()
    }
    const mensaje = detalle?.mensaje || detalle?.msg || 'Error al consultar la API'
    throw new ErrorApi(mensaje, respuesta.status, false, detalle?.codigo, detalle?.campos)
  }

  return respuesta.json() as Promise<T>
}

/**
 * Descarga un archivo de la API v1 (GET). No marca la API como caída: un 502/503/504 aquí suele ser
 * un archivo que tardó demasiado en generarse, no el panel apagado.
 */
export async function descargarApi(
  ruta: `/api/v1/${string}`,
): Promise<{ archivo: Blob; nombre: string | null }> {
  let respuesta: Response
  try {
    respuesta = await fetch(ruta, { method: 'GET', credentials: 'same-origin' })
  } catch {
    throw new ErrorApi('Se cortó la conexión con el panel', undefined, true, 'SIN_SERVICIO')
  }

  if (!respuesta.ok) {
    let detalle: RespuestaErrorJson | null = null
    try {
      detalle = (await respuesta.json()) as RespuestaErrorJson
    } catch {
      detalle = null
    }
    if (respuesta.status === 401) {
      informarNoSesion()
    }
    const sinRespuesta = [502, 503, 504].includes(respuesta.status)
    const mensaje =
      detalle?.mensaje ||
      detalle?.msg ||
      (sinRespuesta ? 'El panel no respondió a tiempo' : 'Error al consultar la API')
    throw new ErrorApi(mensaje, respuesta.status, sinRespuesta, detalle?.codigo, detalle?.campos)
  }

  const nombre = /filename="?([^";]+)"?/.exec(respuesta.headers.get('Content-Disposition') ?? '')
  return { archivo: await respuesta.blob(), nombre: nombre?.[1] ?? null }
}

/** Realiza una petición GET JSON a la API v1. */
export async function consultarApi<T>(ruta: `/api/v1/${string}`): Promise<T> {
  return ejecutarPeticion<T>(ruta, { method: 'GET' })
}

export type MetodoMutacion = 'POST' | 'PUT' | 'PATCH' | 'DELETE'

/** Realiza una petición con cuerpo JSON (POST, PUT, PATCH o DELETE) a la API v1. */
export async function enviarApi<T>(
  metodo: MetodoMutacion,
  ruta: `/api/v1/${string}`,
  cuerpo?: unknown,
  opciones?: { esLogin?: boolean },
): Promise<T> {
  const tieneCuerpo = cuerpo !== undefined
  return ejecutarPeticion<T>(
    ruta,
    {
      method: metodo,
      headers: tieneCuerpo ? { 'Content-Type': 'application/json' } : undefined,
      body: tieneCuerpo ? JSON.stringify(cuerpo) : undefined,
    },
    opciones?.esLogin ?? false,
  )
}
