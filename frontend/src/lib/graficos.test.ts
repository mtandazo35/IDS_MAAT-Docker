import { describe, expect, it } from 'vitest'
import { mediana, porSemanas, servicioPuerto, umbralAnormal } from './graficos'

describe('cálculos de los gráficos', () => {
  it('lo normal sale de la mediana: un pico no la mueve y con pocos datos no se opina', () => {
    expect(mediana([1, 100, 3])).toBe(3)
    expect(umbralAnormal([100, 110, 90, 100, 5000])).toBe(150)
    expect(umbralAnormal([10, 20, 0, 0])).toBeNull()
    expect(umbralAnormal([1, 1, 1, 2])).toBe(5)
  })
  it('las semanas acaban en el último día y no se pierde ninguno', () => {
    expect(porSemanas([1, 2, 3, 4, 5, 6, 7, 8, 9])).toEqual([[1, 2], [3, 4, 5, 6, 7, 8, 9]])
  })
  it('nombra el servicio de los puertos conocidos', () => {
    expect(servicioPuerto('22/TCP')).toBe('SSH')
    expect(servicioPuerto('3333/TCP')).toBe('')
  })
})
