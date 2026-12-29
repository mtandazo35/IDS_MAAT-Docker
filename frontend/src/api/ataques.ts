import { type Nivel } from '../lib/niveles'
import { consultarApi } from './cliente'
import { type DuenoIp } from './resumen'

export type { DuenoIp }

/** Si el router ya corta a esa IP; null = ningún punto de los que se miran tiene el corte activado. */
export type EnRouter = {
  estado: 'no_va' | 'pendiente' | 'en_router'
  en?: number
  va?: number
  ts?: number
  hasta?: number
} | null

export interface AtaqueFila {
  ip: string
  alertas: number
  objetivos: number
  firma: string
  tipo: string
  titulo: string
  puertos: string[]
  pais: string
  ciudad: string
  red: string
  ultima: number
  puntos_riesgo: number
  nivel: Nivel
  feeds: number
  en_router: EnRouter
}

export interface Novedad {
  clase?: 'firma' | 'puerto' | 'ip'
  clave: string
  primera: number
  ultima: number
  n: number
  puntos: string[]
  titulo?: string
  que?: string
  servicio?: string
  busca?: string
}

export interface Subida {
  clave: string
  hoy: number
  normal: number
  veces: number
  puntos: string[]
  titulo?: string
  que?: string
}

export interface Novedades {
  aprendiendo: { pid: string; dias: number }[]
  entrantes: Novedad[]
  salientes: Novedad[]
  suben: Subida[]
}

export interface ListaNegra {
  puntos: number
  activos: number
  auto: number
  en_router: number
  lista: string
}

export interface AtaquesRespuesta {
  ok: true
  filas: AtaqueFila[]
  total: number
  niveles: Record<Nivel, number>
  lista_negra: ListaNegra
  novedades: Novedades
  bases: { asn: boolean; city: boolean }
}

export interface FichaAtacanteDatos {
  ok: true
  ip: string
  horas: number
  /** Por qué no se pudo leer todo el periodo; vacío = está entero. */
  corte: string
  alertas: number
  primera_us: number | null
  ultima_us: number | null
  total_firmas: number
  firmas: {
    firma: string
    sid: number | null
    alertas: number
    categoria: string
    tipo: string
    tecnicas: string[]
    cve: string[]
    nueva: boolean
  }[]
  puertos: { puerto: string; alertas: number; servicio: string; busca: string }[]
  total_puertos: number
  objetivos: { ip: string; pid: string; alertas: number }[]
  total_objetivos: number
  salientes: { ip: string; pid: string; alertas: number; firma: string; ultima: number }[]
  huella: {
    id: string
    herramientas: string[]
    ssh: string[]
    hassh: string[]
    ja3: string[]
    ja4: string[]
    navegadores: string[]
    peticiones: string[]
  }
  conducta: { clave: string; titulo: string; detalle: string; ritmo: string }
  por_hora: number[]
  explicacion: { tipo: string; titulo: string; que: string }
  riesgo: { puntos: number; nivel: Nivel; motivos: { puntos: number; texto: string }[] }
  ubicacion: {
    pais?: string
    region?: string
    ciudad?: string
    lat?: number
    lon?: number
    asn?: number
    red?: string
    fecha?: number
  }
  dueno: { org: string; conocido: boolean }
  historia: { dias: number; primera: number | null }
  listas: { id: string; nombre: string; que: string; url: string; contexto: boolean }[]
  lista_negra: Omit<ListaNegra, 'en_router'> & { en_router: EnRouter; nunca: boolean }
  parecidos: { total: number; filas: { ip: string; pais: string; alertas: number; por: 'ambos' | 'red' | 'conducta' }[] }
  recomendaciones: string[]
}

export function obtenerAtaques(nodo?: string | null) {
  return consultarApi<AtaquesRespuesta>(`/api/v1/ataques${nodo ? `?nodo=${encodeURIComponent(nodo)}` : ''}`)
}

export function obtenerFichaAtacante(ip: string, horas: number, nodo?: string | null) {
  const qs = new URLSearchParams({ horas: String(horas), ...(nodo ? { nodo } : {}) })
  return consultarApi<FichaAtacanteDatos>(`/api/v1/ataques/${encodeURIComponent(ip)}?${qs.toString()}`)
}
