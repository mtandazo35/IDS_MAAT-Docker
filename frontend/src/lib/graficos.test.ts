import { describe, expect, it } from 'vitest'
import { porSemanas, servicioPuerto } from './graficos'

describe('cálculos de los gráficos', () => {
  it('las semanas acaban en el último día y no se pierde ninguno', () => {
    expect(porSemanas([1, 2, 3, 4, 5, 6, 7, 8, 9])).toEqual([[1, 2], [3, 4, 5, 6, 7, 8, 9]])
  })
  it('nombra el servicio de los puertos conocidos', () => {
    expect(servicioPuerto('22/TCP')).toBe('SSH')
    expect(servicioPuerto('3333/TCP')).toBe('')
  })
})
