export class ErrorApi extends Error {
  constructor(message: string, public readonly estado?: number, public readonly noDisponible = false) {
    super(message)
    this.name = 'ErrorApi'
  }
}

type Observador = (caida: boolean) => void
const observadores = new Set<Observador>()
let caida = false
export function estadoApi() { return caida }
export function observarApi(observador: Observador) {
  observadores.add(observador)
  return () => { observadores.delete(observador) }
}
function informar(valor: boolean) {
  caida = valor
  observadores.forEach((observador) => observador(valor))
}

export async function consultarApi<T>(ruta: `/api/v1/${string}`): Promise<T> {
  let respuesta: Response
  try {
    respuesta = await fetch(ruta, { credentials: 'same-origin' })
  } catch {
    informar(true)
    throw new ErrorApi('API no disponible', undefined, true)
  }
  if ([502, 503, 504].includes(respuesta.status)) {
    informar(true)
    throw new ErrorApi('API no disponible', respuesta.status, true)
  }
  informar(false)
  if (!respuesta.ok) throw new ErrorApi('Error al consultar la API', respuesta.status)
  return respuesta.json() as Promise<T>
}
