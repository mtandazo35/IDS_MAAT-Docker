import * as React from 'react'

/** Cada pantalla se descarga la primera vez que se abre: el panel arranca con lo justo. */
const CARGAS = {
  '/': () => import('../pantallas/EnVivo').then((m) => ({ default: m.EnVivo })),
  '/top': () => import('../pantallas/TopOrigenes').then((m) => ({ default: m.TopOrigenes })),
  '/ataques': () => import('../pantallas/Ataques').then((m) => ({ default: m.Ataques })),
  '/detalle': () => import('../pantallas/Detalle').then((m) => ({ default: m.Detalle })),
  '/cuarentena': () => import('../pantallas/Cuarentena').then((m) => ({ default: m.Cuarentena })),
  '/reputacion': () => import('../pantallas/Reputacion').then((m) => ({ default: m.Reputacion })),
  '/historico': () => import('../pantallas/Historico').then((m) => ({ default: m.Historico })),
  '/conducta': () => import('../pantallas/Conducta').then((m) => ({ default: m.Conducta })),
  '/eventos': () => import('../pantallas/Eventos').then((m) => ({ default: m.Eventos })),
  '/exclusiones': () => import('../pantallas/Exclusiones').then((m) => ({ default: m.Exclusiones })),
  '/puntos': () => import('../pantallas/Puntos').then((m) => ({ default: m.Puntos })),
  '/dns': () => import('../pantallas/Dns').then((m) => ({ default: m.Dns })),
  '/registro': () => import('../pantallas/Registro').then((m) => ({ default: m.Registro })),
  '/ajustes': () => import('../pantallas/Ajustes').then((m) => ({ default: m.Ajustes })),
  '/documentacion': () => import('../pantallas/Documentacion').then((m) => ({ default: m.Documentacion })),
}

/** El armazón (menú y cabecera) no hace falta en la pantalla de acceso. */
const cargarMarco = () => import('../componentes/ui/Marco').then((m) => ({ default: m.Marco }))
export const Marco = React.lazy(cargarMarco)

/** Descarga ya lo que pide la dirección, sin esperar a que arranque el resto. */
export function precargarArranque(direccion: string): void {
  cargarMarco().catch(() => {})
  const [, primera] = direccion.split('/')
  precargar(`/${primera}`)
}

/** Al acercarse a una opción del menú se adelanta su descarga, para que abra al instante. */
export function precargar(ruta: string): void {
  // si falla (sin red), se volverá a pedir al abrirla
  if (ruta in CARGAS) CARGAS[ruta as keyof typeof CARGAS]().catch(() => {})
}

export const EnVivo = React.lazy(CARGAS['/'])
export const TopOrigenes = React.lazy(CARGAS['/top'])
export const Ataques = React.lazy(CARGAS['/ataques'])
export const Detalle = React.lazy(CARGAS['/detalle'])
export const Cuarentena = React.lazy(CARGAS['/cuarentena'])
export const Reputacion = React.lazy(CARGAS['/reputacion'])
export const Historico = React.lazy(CARGAS['/historico'])
export const Conducta = React.lazy(CARGAS['/conducta'])
export const Eventos = React.lazy(CARGAS['/eventos'])
export const Exclusiones = React.lazy(CARGAS['/exclusiones'])
export const Puntos = React.lazy(CARGAS['/puntos'])
export const Dns = React.lazy(CARGAS['/dns'])
export const Registro = React.lazy(CARGAS['/registro'])
export const Ajustes = React.lazy(CARGAS['/ajustes'])
export const Documentacion = React.lazy(CARGAS['/documentacion'])
export const PuntoFicha = React.lazy(() => import('../pantallas/PuntoFicha').then((m) => ({ default: m.PuntoFicha })))
export const OperacionPunto = React.lazy(() =>
  import('../pantallas/OperacionPunto').then((m) => ({ default: m.OperacionPunto })),
)
