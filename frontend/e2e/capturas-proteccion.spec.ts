import { expect, test } from '@playwright/test'
import { cargarJson, capturar, mockApi, ponerTema, type RutaSimulada } from './ayudas'

const cuarentenaData = cargarJson('proteccion-cuarentena.json')
const cuarentenaFichaData = cargarJson('proteccion-cuarentena-ficha.json')
const reputacionData = cargarJson('proteccion-reputacion.json')
const reputacionBusquedaData = cargarJson('proteccion-reputacion-busqueda.json')
const reputacionFichaData = cargarJson('proteccion-reputacion-ficha.json')
const hallazgosRedData = cargarJson('proteccion-hallazgos-red.json')
const exclusionesData = cargarJson('proteccion-exclusiones.json')
const nuncaData = cargarJson('proteccion-nunca.json')

const rutasProteccion: RutaSimulada[] = [
  { patron: '/api/v1/cuarentena/ficha', cuerpo: cuarentenaFichaData },
  { patron: '/api/v1/cuarentena', cuerpo: cuarentenaData },
  { patron: '/api/v1/reputacion?ips=', cuerpo: reputacionBusquedaData },
  { patron: '/api/v1/reputacion/198.51.100.25', cuerpo: reputacionFichaData },
  { patron: '/api/v1/reputacion', cuerpo: reputacionData },
  { patron: '/api/v1/hallazgos-red', cuerpo: hallazgosRedData },
  { patron: '/api/v1/redes-publicas/estado', cuerpo: { ok: true, revisando: [] } },
  { patron: '/api/v1/redes-publicas', cuerpo: { ok: true, redes: {}, origen: {} } },
  {
    patron: '/api/v1/exclusiones/exc001',
    metodo: 'DELETE',
    cuerpo: { ok: true, mensaje: 'Exclusión eliminada: 203.0.113.53.' },
  },
  {
    patron: '/api/v1/exclusiones/nunca',
    metodo: 'PUT',
    cuerpo: {
      ok: true,
      mensaje: '«Nunca bloquear» guardado: 3 entrada(s).',
      advertencia: false,
      texto: '192.0.2.10 # DNS interno\n198.51.100.0/24\np001|192.0.2.5',
    },
  },
  { patron: '/api/v1/exclusiones/nunca', cuerpo: nuncaData },
  { patron: '/api/v1/exclusiones', cuerpo: exclusionesData },
]

test('capturas de Cuarentena en escritorio, móvil, oscuro y modal de ficha', async ({ page }) => {
  await mockApi(page, { autenticado: true, rutas: rutasProteccion })

  await ponerTema(page, 'light')
  await page.setViewportSize({ width: 1440, height: 900 })
  await page.goto('/cuarentena')
  await expect(page.getByText('192.0.2.15').first()).toBeVisible()
  await capturar(page, 'proteccion-cuarentena-escritorio-claro')

  await page.getByRole('button', { name: /Ver evidencia: 192\.0\.2\.15/i }).click()
  await expect(page.getByRole('dialog')).toBeVisible()
  await expect(page.getByText(/Investigar \/ poner en cuarentena/i)).toBeVisible()
  await capturar(page, 'proteccion-cuarentena-ficha-modal', false)
  await page.keyboard.press('Escape')

  await page.setViewportSize({ width: 390, height: 844 })
  await page.goto('/cuarentena')
  await expect(page.getByText('192.0.2.15').first()).toBeVisible()
  await capturar(page, 'proteccion-cuarentena-movil-claro')

  await ponerTema(page, 'dark')
  await page.setViewportSize({ width: 1440, height: 900 })
  await page.goto('/cuarentena')
  await expect(page.getByText('192.0.2.15').first()).toBeVisible()
  await capturar(page, 'proteccion-cuarentena-escritorio-oscuro')
})

test('capturas de Reputación en escritorio, móvil y búsqueda de IP', async ({ page }) => {
  await mockApi(page, { autenticado: true, rutas: rutasProteccion })
  await ponerTema(page, 'light')

  await page.setViewportSize({ width: 1440, height: 900 })
  await page.goto('/reputacion')
  await expect(page.getByText('Tus IPs públicas')).toBeVisible()
  await capturar(page, 'proteccion-reputacion-escritorio-claro')
  // «Hallazgos en mi red» (Shadowserver, issue #22)
  await page.getByText('Hallazgos en mi red').scrollIntoViewIfNeeded()
  await expect(page.getByRole('cell', { name: 'Servicio expuesto: SSH' })).toBeVisible()
  await capturar(page, 'proteccion-reputacion-hallazgos-red', false)

  await page.getByRole('button', { name: 'Ver qué hace' }).first().click()
  await expect(page.getByRole('dialog')).toBeVisible()
  await expect(page.getByText('Confianza de abuso 78%')).toBeVisible()
  await capturar(page, 'proteccion-reputacion-ficha-modal', false)
  await page.keyboard.press('Escape')

  await page.getByLabel('Buscar IP o red CIDR').fill('203.0.113.44')
  await page.getByRole('button', { name: 'Buscar' }).click()
  await expect(page.getByText('Confianza de abuso 85%')).toBeVisible()
  await capturar(page, 'proteccion-reputacion-busqueda-claro')

  await page.setViewportSize({ width: 390, height: 844 })
  await page.goto('/reputacion')
  await expect(page.getByText('Tus IPs públicas')).toBeVisible()
  await capturar(page, 'proteccion-reputacion-movil-claro')
})

test('capturas de Exclusiones y sus modales (formulario, confirmar y aviso)', async ({ page }) => {
  await mockApi(page, { autenticado: true, rutas: rutasProteccion })
  await ponerTema(page, 'light')

  await page.setViewportSize({ width: 1440, height: 900 })
  await page.goto('/exclusiones')
  await expect(page.getByText('203.0.113.53').first()).toBeVisible()
  await capturar(page, 'proteccion-exclusiones-escritorio-claro')

  await page.getByRole('button', { name: 'Agregar exclusión' }).click()
  await expect(page.getByRole('dialog')).toBeVisible()
  await capturar(page, 'proteccion-exclusiones-modal-formulario', false)
  await page.keyboard.press('Escape')

  await page.getByRole('button', { name: /Eliminar exclusión: 203\.0\.113\.53/i }).click()
  await expect(page.getByRole('dialog')).toBeVisible()
  await capturar(page, 'proteccion-exclusiones-modal-confirmar', false)

  await page.getByRole('button', { name: 'Eliminar' }).click()
  await expect(page.getByText('Exclusión eliminada: 203.0.113.53.')).toBeVisible()
  await capturar(page, 'proteccion-exclusiones-modal-aviso', false)
  await page.keyboard.press('Escape')

  await page.setViewportSize({ width: 390, height: 844 })
  await page.goto('/exclusiones')
  await expect(page.getByText('203.0.113.53').first()).toBeVisible()
  await capturar(page, 'proteccion-exclusiones-movil-claro')

  await page.setViewportSize({ width: 1440, height: 900 })
  await page.goto('/exclusiones')
  await expect(page.getByText('Nunca bloquear')).toBeVisible()
  await page.getByRole('button', { name: 'Guardar' }).click()
  await expect(page.getByText('Nunca bloquear guardado')).toBeVisible()
  await capturar(page, 'proteccion-exclusiones-nunca-aviso', false)
})
