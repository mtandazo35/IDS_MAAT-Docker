import { describe, expect, it } from 'vitest'
import { armarDiagnostico } from './diagnostico'
import { esPublica } from './ip'

describe('armarDiagnostico', () => {
  it('no deja salir claves, nombres ni direcciones', () => {
    const texto = JSON.stringify(
      armarDiagnostico({
        version: '1.0',
        ahora: new Date('2026-01-02T03:04:05Z'),
        puntos: {
          puntos: [
            {
              id: 'p001', nombre: 'SECRETO-nombre', estado: 'activo', clave_api: 'SECRETO-clave', avisos: ['SECRETO-aviso 192.0.2.7'],
              vpn: { clave: 'conectada', texto: 'SECRETO', motivo: 'SECRETO 192.0.2.7' },
              salud: { estado: 'ok', nota: 'SECRETO', etapas: [{ id: 'vpn', nombre: 'VPN', estado: 'ok', detalle: 'SECRETO 192.0.2.7' }] },
            },
          ],
        },
        actualizacion: { instalada: 'abc', avance: { estado: 'ok', quien: 'SECRETO-usuario' } },
        suscripcion: { estado: 'activa', cliente: 'SECRETO-cliente', instalacion: 'SECRETO-id' },
        navegador: { agente: 'x', idioma: 'es', pantalla: '1x1', tactil: false },
      }),
    )
    expect(texto).not.toMatch(/SECRETO|192\.0\.2/)
    expect(JSON.parse(texto).puntos[0]).toMatchObject({ id: 'p001', vpn: 'conectada', salud: 'ok', etapas: { vpn: 'ok' }, avisos: 1 })
  })

  it('sale igual aunque el panel no conteste', () => {
    const d = armarDiagnostico({
      version: '1.0', ahora: new Date(0), puntos: null, actualizacion: null, suscripcion: null,
      navegador: { agente: 'x', idioma: 'es', pantalla: '1x1', tactil: false },
    })
    expect(d).toMatchObject({ version: '1.0', puntos: [] })
  })
})

describe('esPublica', () => {
  it('separa internet de las redes internas', () => {
    expect(['8.8.8.8', '172.32.0.1', '2606:4700::1'].every(esPublica)).toBe(true)
    expect(['10.0.0.1', '172.16.5.5', '192.168.1.1', '100.64.0.1', '127.0.0.1', '224.0.0.1', 'fe80::1', 'fd00::1', 'x'].some(esPublica)).toBe(false)
  })
})
