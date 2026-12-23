import { useQuery } from '@tanstack/react-query'
import { consultarApi } from './cliente'

/** Fuente de consulta admitida por GET /api/v1/registro (`tipo`). */
export type OrigenRegistro = 'log' | 'accesos' | 'auditoria'

/** Categoría funcional asignada a cada entrada de `registro_eventos`. */
export type CategoriaRegistro =
  | 'accesos'
  | 'cuarentena'
  | 'configuracion'
  | 'usuarios'
  | 'sistema'

/** Filtro local de categoría o fallos (como en la pantalla vieja `REGISTRO_TIPOS`). */
export type FiltroCategoriaRegistro = '' | CategoriaRegistro | 'fallos'

export interface FilaRegistro {
  ts: string
  fecha: string | null
  tipo: CategoriaRegistro | string
  origen?: 'accesos' | 'auditoria' | string
  usuario: string
  ip: string
  que: string
  detalle: string
  fallo: boolean
}

export interface RegistroRespuesta {
  ok: true
  filas: FilaRegistro[]
  siguiente: string | null
}

export interface ParametrosRegistro {
  tipo?: OrigenRegistro
  cursor?: string
  limite?: number
}

/** Obtiene una página del registro unificado (accesos, auditoría o ambos) paginada por cursor. */
export function obtenerRegistro(params: ParametrosRegistro = {}) {
  const qs = new URLSearchParams()
  qs.set('tipo', params.tipo ?? 'log')
  if (params.cursor) qs.set('cursor', params.cursor)
  if (params.limite !== undefined) qs.set('limite', String(params.limite))
  return consultarApi<RegistroRespuesta>(`/api/v1/registro?${qs.toString()}`)
}

/** Hook de TanStack Query para consultar el registro con cursor y límite. */
export function useRegistro(params: ParametrosRegistro, habilitado = true) {
  const tipo = params.tipo ?? 'log'
  const cursor = params.cursor ?? ''
  const limite = params.limite ?? 50
  return useQuery({
    queryKey: ['registro', tipo, cursor, limite],
    queryFn: () => obtenerRegistro({ tipo, cursor, limite }),
    enabled: habilitado,
  })
}
