export type CategoriaDocumentacion = string

/** Un tema de la guía: el mismo índice, slug y categoría que la vieja `documentacion_page`. */
export interface SeccionDocumentacion {
  slug: string
  titulo: string
  categoria: CategoriaDocumentacion
  /** Cuerpo del tema en HTML estático (sin el `<h2>` del título). */
  html: string
  /** Texto plano del cuerpo, para el buscador. */
  texto: string
}

/** Alias heredados para conservar enlaces y marcadores antiguos (?p=...). */
export const ALIAS_DOCUMENTACION: Record<string, string> = {
  'las-pesta-as-del-menu': 'las-pestanas-del-menu',
  'abuso-saliente-el-numero-que-hay-que-poder-ense-ar':
    'abuso-saliente-el-numero-que-hay-que-poder-ensenar',
  reglas: 'de-donde-saca-suricata-para-confirmar-reglas-y-como-se-actualiza',
}

/** Normaliza cadenas quitando tildes/diacríticos para búsqueda insensible a acentos. */
export function normalizarTextoDoc(texto: string): string {
  return texto
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .trim()
}
