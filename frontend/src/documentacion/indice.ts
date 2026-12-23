import { SECCIONES_DOCUMENTACION } from './contenido'
import { ALIAS_DOCUMENTACION, type SeccionDocumentacion } from './tipos'

export { SECCIONES_DOCUMENTACION }

/** Categorías en el orden en que aparecen en la guía. */
export const CATEGORIAS_DOCUMENTACION: string[] = SECCIONES_DOCUMENTACION.reduce<string[]>(
  (acc, s) => (acc.includes(s.categoria) ? acc : [...acc, s.categoria]),
  [],
)

export function resolverPedidoDoc(parametro: string | null): {
  esTodo: boolean
  indice: number
  seccion: SeccionDocumentacion
} {
  const limpio = (parametro || '').trim().toLowerCase()
  const canonico = ALIAS_DOCUMENTACION[limpio] ?? limpio
  if (canonico === 'todo') {
    return { esTodo: true, indice: 0, seccion: SECCIONES_DOCUMENTACION[0] }
  }
  if (canonico) {
    const encontrado = SECCIONES_DOCUMENTACION.findIndex((s) => s.slug === canonico)
    if (encontrado >= 0) {
      return { esTodo: false, indice: encontrado, seccion: SECCIONES_DOCUMENTACION[encontrado] }
    }
  }
  return { esTodo: false, indice: 0, seccion: SECCIONES_DOCUMENTACION[0] }
}
