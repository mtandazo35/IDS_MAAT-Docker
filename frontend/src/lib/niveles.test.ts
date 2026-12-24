import { describe, expect, it } from 'vitest'
import { cortesMapa, marcasEje, nivelMapa, nivelRelativo } from './niveles'

describe('niveles de ataque', () => {
  it('reparte el mapa en rojo, naranja y verde por escala logarítmica', () => {
    const c = cortesMapa(999)
    expect(c).toEqual({ medio: 9, alto: 99 })
    expect([999, 99, 98, 9, 8, 1].map((n) => nivelMapa(n, c))).toEqual([
      'alto', 'alto', 'medio', 'medio', 'bajo', 'bajo',
    ])
  })

  it('con pocas alertas no pinta nada de rojo', () => {
    const c = cortesMapa(4)
    expect(c).toEqual({ medio: 3, alto: 10 })
    expect(nivelMapa(4, c)).toBe('medio')
    expect(nivelMapa(1, c)).toBe('bajo')
  })

  it('clasifica las barras respecto a la mayor', () => {
    expect([1, 0.7, 0.69, 0.35, 0.34, 0].map(nivelRelativo)).toEqual([
      'alto', 'alto', 'medio', 'medio', 'bajo', 'bajo',
    ])
  })

  it('el eje usa enteros redondos y siempre llega al máximo', () => {
    expect(marcasEje(62)).toEqual([0, 20, 40, 60, 80])
    expect(marcasEje(3)).toEqual([0, 1, 2, 3])
    expect(marcasEje(0)).toEqual([0, 1])
    expect(marcasEje(1234)).toEqual([0, 500, 1000, 1500])
  })
})
