import { describe, expect, it } from 'vitest'
import {
  aFecha,
  formatearDiaMes,
  formatearFecha,
  formatearFechaHora,
  formatearFechaHoraCorta,
  formatearHora, paraFiltro } from './fechas'

// 23/12/2026 19:30:05 UTC = 14:30:05 en Ecuador (UTC−5), sea cual sea la zona de la máquina de pruebas
const ISO = '2026-12-23T19:30:05Z'
const EPOCH_S = Date.parse(ISO) / 1000

describe('fechas (es-EC, America/Guayaquil)', () => {
  it('formatea en hora de Ecuador y con día/mes/año', () => {
    expect(formatearFechaHora(ISO)).toBe('23/12/2026 14:30')
    expect(formatearFechaHora(ISO, { segundos: true })).toBe('23/12/2026 14:30:05')
    expect(formatearFechaHoraCorta(ISO)).toBe('23/12 14:30')
    expect(formatearFecha(ISO)).toBe('23/12/2026')
    expect(formatearHora(ISO)).toBe('14:30')
  })

  it('acepta segundos (por defecto), milisegundos y microsegundos', () => {
    expect(formatearFechaHoraCorta(EPOCH_S)).toBe('23/12 14:30')
    expect(formatearFechaHoraCorta(EPOCH_S * 1000, { unidad: 'ms' })).toBe('23/12 14:30')
    expect(formatearFechaHoraCorta(EPOCH_S * 1_000_000, { unidad: 'us' })).toBe('23/12 14:30')
  })

  it('usa 24 horas: medianoche es 00, no 24 ni 12 a. m.', () => {
    expect(formatearHora('2026-12-24T05:00:00Z')).toBe('00:00')
  })

  it('sin fecha válida devuelve el texto de vacío', () => {
    expect(aFecha(null)).toBeNull()
    expect(aFecha(0)).toBeNull()
    expect(aFecha('no-es-fecha')).toBeNull()
    expect(formatearFechaHora(undefined)).toBe('—')
    expect(formatearFechaHoraCorta(0, { vacio: 'nunca' })).toBe('nunca')
  })

  it('día/mes de un día AAAA-MM-DD sin tocar la zona', () => {
    expect(formatearDiaMes('2026-12-01')).toBe('01/12')
    expect(formatearDiaMes('otra cosa')).toBe('otra cosa')
  })

  it('da el momento como lo piden los filtros de Eventos, en hora de Ecuador', () => {
    expect(paraFiltro(Date.UTC(2026, 11, 29, 3, 5) / 1000)).toBe('2026-12-28T22:05')
  })
})
