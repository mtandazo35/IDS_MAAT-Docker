import { describe, expect, it } from 'vitest'
import { statsCallado, textoEdad, textoPct, varianteDescarte } from './descarte'

describe('descarte real del sensor (issue #12)', () => {
  it('sin dato fiable dice N/D, nunca 0 % ni negativo', () => {
    expect(textoPct(null)).toBe('N/D')
    expect(textoPct(undefined)).toBe('N/D')
    expect(textoPct(-1)).toBe('N/D')
    expect(textoPct(Number.NaN)).toBe('N/D')
    expect(textoPct(0)).toBe('0,00 %')
    expect(textoPct(2.5)).toBe('2,50 %')
  })

  it('el color sigue al nivel sostenido, no al valor suelto', () => {
    expect(varianteDescarte('critico')).toBe('bad')
    expect(varianteDescarte('aviso')).toBe('warn')
    expect(varianteDescarte('ok')).toBe('muted')
    expect(varianteDescarte('nd')).toBe('muted')
  })

  it('edad legible y stats callado pasados 5 min', () => {
    expect(textoEdad(25)).toBe('hace 25 s')
    expect(textoEdad(420)).toBe('hace 7 min')
    expect(textoEdad(3 * 3600)).toBe('hace 3 h')
    expect(textoEdad(3 * 86400)).toBe('hace 3 días')
    expect(textoEdad(null)).toBe('sin datos')
    expect(statsCallado(301)).toBe(true)
    expect(statsCallado(30)).toBe(false)
    expect(statsCallado(null)).toBe(false)
  })
})
