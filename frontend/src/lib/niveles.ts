// Los tres niveles de ataque del panel (mapa, línea de tiempo y tablas de «En vivo»): mismos colores en todas partes.

export type Nivel = 'bajo' | 'medio' | 'alto'

export const COLOR_NIVEL: Record<Nivel, string> = {
  bajo: '#1baf7a',
  medio: '#eb6834',
  alto: '#e34948',
}

/** Nivel de un valor respecto al mayor de su grupo (0 a 1): barras de tiempo y de las tablas. */
export function nivelRelativo(f: number): Nivel {
  if (f >= 0.7) return 'alto'
  if (f >= 0.35) return 'medio'
  return 'bajo'
}

export interface CortesMapa {
  medio: number
  alto: number
}

/**
 * Desde cuántas alertas un país es naranja o rojo. La escala es logarítmica: con un país muy por encima del
 * resto (lo habitual), una escala lineal dejaría a todos los demás en verde. Los mínimos evitan pintar de
 * rojo un mapa con cuatro alertas sueltas.
 */
export function cortesMapa(maximo: number): CortesMapa {
  const corte = (parte: number) => Math.ceil(Math.pow(1 + Math.max(0, maximo), parte) - 1 - 1e-9)
  const medio = Math.max(3, corte(1 / 3))
  return { medio, alto: Math.max(10, medio + 1, corte(2 / 3)) }
}

export function nivelMapa(alertas: number, cortes: CortesMapa): Nivel {
  if (alertas >= cortes.alto) return 'alto'
  if (alertas >= cortes.medio) return 'medio'
  return 'bajo'
}

/** Valores de las líneas guía de un eje que empieza en 0: enteros redondos (1, 2 o 5 por potencia de 10). */
export function marcasEje(maximo: number, lineas = 4): number[] {
  const tope = Math.max(1, maximo)
  const bruto = tope / lineas
  const base = Math.pow(10, Math.floor(Math.log10(bruto)))
  const paso = Math.max(1, [1, 2, 5, 10].map((m) => m * base).find((p) => p >= bruto - 1e-9) ?? 10 * base)
  const marcas: number[] = []
  for (let v = 0; ; v += paso) {
    marcas.push(v)
    if (v >= tope) return marcas
  }
}
