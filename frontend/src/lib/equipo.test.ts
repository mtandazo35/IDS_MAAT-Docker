import { afterEach, describe, expect, it, vi } from 'vitest'
import { equipoLento } from './equipo'
import { animacionesPuestas, ponerAnimaciones } from './movimiento'

const equipo = (datos: object) => vi.stubGlobal('navigator', datos)

describe('equipoLento', () => {
  afterEach(() => {
    vi.unstubAllGlobals()
    localStorage.clear()
    document.documentElement.removeAttribute('data-quieto')
  })

  it('reconoce poca memoria, pocos núcleos, ahorro de datos y red muy lenta', () => {
    equipo({ hardwareConcurrency: 8, deviceMemory: 8, connection: { effectiveType: '4g', saveData: false } })
    expect(equipoLento()).toBe(false)
    equipo({ hardwareConcurrency: 2 })
    expect(equipoLento()).toBe(true)
    equipo({ hardwareConcurrency: 8, deviceMemory: 2 })
    expect(equipoLento()).toBe(true)
    equipo({ hardwareConcurrency: 8, connection: { saveData: true } })
    expect(equipoLento()).toBe(true)
    equipo({ hardwareConcurrency: 8, connection: { effectiveType: '2g' } })
    expect(equipoLento()).toBe(true)
  })

  it('si el navegador no dice nada, se trata como un equipo normal', () => {
    equipo({})
    expect(equipoLento()).toBe(false)
  })

  it('en un equipo lento arranca sin animaciones, pero manda lo que elija el usuario', () => {
    equipo({ hardwareConcurrency: 1 })
    expect(animacionesPuestas()).toBe(false)
    ponerAnimaciones(true)
    expect(animacionesPuestas()).toBe(true)
  })
})
