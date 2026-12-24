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

  if (respuesta.status === 502 || respuesta.status === 503 || respuesta.status === 504) {
    informarApi(true)
    throw new ErrorApi('API no disponible', respuesta.status, true, 'SIN_SERVICIO')
  }

  informarApi(false)

  if (!respuesta.ok) {
    let detalle: RespuestaErrorJson | null = null
    try {
      detalle = (await respuesta.json()) as RespuestaErrorJson
    } catch {
      detalle = null
    }
    if (respuesta.status === 401 && !esLogin) {
      informarNoSesion()
    }
    const mensaje = detalle?.mensaje || detalle?.msg || 'Error al consultar la API'
    throw new ErrorApi(mensaje, respuesta.status, false, detalle?.codigo, detalle?.campos)
  }

  return respuesta.json() as Promise<T>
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
