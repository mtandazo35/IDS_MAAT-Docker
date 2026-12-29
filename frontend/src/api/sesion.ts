import { consultarApi, enviarApi } from './cliente'

export interface PuntoResumen {
  id: string
  nombre: string
  salud?: 'ok' | 'warn' | 'bad' | 'muted'
}

export interface EmpresaResumen {
  nombre: string
  tiene_logo: boolean
}

/** Solo llega si hay algo que avisar y la persona puede renovarla (edición comercial, issue #28). */
export interface AvisoSuscripcion {
  estado: 'sin-licencia' | 'invalida' | 'por-vencer' | 'gracia' | 'vencida' | string
  dias?: number
  vence?: string
}

export interface SesionDatos {
  usuario: string
  nombre: string
  rol: string
  permisos: string[]
  puntos: PuntoResumen[]
  puede_todos: boolean
  nodo_inicial: string
  sin_puntos: boolean
  inicio: string
  empresa: EmpresaResumen
  version: string
  suscripcion?: AvisoSuscripcion | null
  /** La IP desde la que entras, tal como la ve el panel («Usar mi IP» en IPs de confianza). */
  ip?: string
}

/** Inicia sesión con usuario y clave. */
export function iniciarSesion(usuario: string, clave: string) {
  return enviarApi<SesionDatos>('POST', '/api/v1/sesion', { usuario, clave }, { esLogin: true })
}

/** Obtiene los datos de la sesión actual. */
export function obtenerSesion(nodo?: string | null) {
  const qs = nodo ? `?nodo=${encodeURIComponent(nodo)}` : ''
  return consultarApi<SesionDatos>(`/api/v1/sesion${qs}`)
}

/** Cierra la sesión actual en el servidor. */
export function cerrarSesion() {
  return enviarApi<{ ok: boolean }>('DELETE', '/api/v1/sesion', {})
}
