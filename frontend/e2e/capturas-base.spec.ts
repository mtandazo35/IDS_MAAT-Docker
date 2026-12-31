import { expect, test } from '@playwright/test'
import { capturar, esperarAnimaciones, mockApi, plegarMenu, ponerTema } from './ayudas'

test('capturas de login (claro, oscuro y con error)', async ({ page }) => {
  await mockApi(page, { autenticado: false })
  await page.setViewportSize({ width: 1440, height: 900 })

  await ponerTema(page, 'light')
  await page.goto('/login')
  await expect(page.getByRole('button', { name: 'Entrar' })).toBeVisible()
  await page.screenshot({ path: 'capturas/login-claro.png', fullPage: true })

  await page.getByLabel('Usuario').fill('operador')
  await page.getByLabel('Clave').fill('clave-incorrecta')
  await page.getByRole('button', { name: 'Entrar' }).click()
  await expect(page.getByRole('alert')).toHaveText('Usuario o contraseña incorrectos')
  await page.screenshot({ path: 'capturas/login-error.png', fullPage: true })

  await ponerTema(page, 'dark')
  await page.goto('/login')
  await expect(page.getByRole('button', { name: 'Entrar' })).toBeVisible()
  await page.screenshot({ path: 'capturas/login-oscuro.png', fullPage: true })
})

test('capturas de En vivo en escritorio y teléfono (claro y oscuro)', async ({ page }) => {
  await mockApi(page, { autenticado: true })

  for (const tema of ['light', 'dark'] as const) {
    const sufijo = tema === 'light' ? 'claro' : 'oscuro'
    await ponerTema(page, tema)

    await page.setViewportSize({ width: 1440, height: 900 })
    await page.goto('/')
    await expect(page.getByText('342').first()).toBeVisible()
    // issue #17: los DNS anycast salen aparte, sin país (la captura lo muestra)
    await expect(page.locator('[data-prueba="mapa-anycast"]')).toContainText('Infraestructura global (anycast)')
    await capturar(page, `envivo-escritorio-${sufijo}`)

    await page.setViewportSize({ width: 390, height: 844 })
    await page.goto('/')
    await expect(page.getByText('342').first()).toBeVisible()
    await page.mouse.move(200, 400)
    await capturar(page, `envivo-movil-${sufijo}`)
  }
})

test('captura de En vivo pendiente (Generando)', async ({ page }) => {
  await mockApi(page, { autenticado: true, pendiente: true })
  await ponerTema(page, 'light')
  await page.setViewportSize({ width: 1440, height: 900 })
  await page.goto('/')
  await expect(page.getByText('Generando…').first()).toBeVisible()
  await plegarMenu(page)
  await page.screenshot({ path: 'capturas/envivo-pendiente.png', fullPage: true })
})

test('capturas de menú desplegado, modal de confirmación y tabla con columnas', async ({ page }) => {
  await mockApi(page, { autenticado: true })
  await ponerTema(page, 'light')
  await page.setViewportSize({ width: 1440, height: 900 })
  await page.goto('/')
  await expect(page.getByText('342').first()).toBeVisible()

  // menú «Atacado por» con muchos atacantes: al final, «Ver todo en Detalle»
  await page.getByRole('button', { name: /^Ver quién ataca a 198\.51\.100\.10/ }).click()
  await expect(page.getByRole('menuitem', { name: 'Ver todo en Detalle' })).toBeVisible()
  await page.screenshot({ path: 'capturas/menu-atacado-por.png' })
  await page.keyboard.press('Escape')

  await page.locator('aside').hover()
  await expect(page.locator('aside')).toHaveCSS('width', '240px')
  await page.screenshot({ path: 'capturas/menu-desplegado.png' })

  await plegarMenu(page)
  await page.getByRole('button', { name: 'Columnas' }).first().click()
  await expect(page.getByText('Columnas visibles')).toBeVisible()
  await page.screenshot({ path: 'capturas/tabla-columnas.png' })
  await page.keyboard.press('Escape')

  await page.getByRole('button', { name: 'Menú de usuario' }).click()
  await page.getByRole('menuitem', { name: 'Cerrar sesión' }).click()
  await expect(page.getByRole('dialog')).toBeVisible()
  await page.screenshot({ path: 'capturas/modal-confirmacion.png' })
})

const rangoEjemplo = {
  ok: true,
  dias: 30,
  desde: '2026-02-08',
  hasta: '2026-03-09',
  datos_desde: '2026-02-20',
  generado: 1,
  serie: Array.from({ length: 30 }, (_, i) => ({
    dia: new Date(Date.UTC(2026, 1, 8 + i)).toISOString().slice(0, 10),
    alertas: i < 12 ? null : 40 + ((i * 37) % 160),
  })),
  total: 2140,
  equipos: 14,
  firmas_distintas: 9,
  firmas: [{ firma: 'ET SCAN ejemplo', nombre: 'Escaneo de puertos', alertas: 900 }],
  origenes: [
    { ip: '192.0.2.10', punto: 'Punto Norte', alertas: 700 },
    { ip: '192.0.2.25', punto: 'Punto Sur', alertas: 310 },
  ],
  dominios: [{ dominio: 'malo.example.net', veces: 120 }],
  entrantes: [{ ip: '198.51.100.7', alertas: 88 }],
  puertos_entrantes: [{ puerto: '23/tcp', alertas: 60 }],
  sin_historial: [],
}

test('capturas del selector de periodo y de un rango en días', async ({ page }) => {
  await mockApi(page, { autenticado: true, rutas: [{ patron: '/api/v1/resumen/rango', cuerpo: rangoEjemplo }] })

  for (const tema of ['light', 'dark'] as const) {
    const sufijo = tema === 'light' ? 'claro' : 'oscuro'
    await ponerTema(page, tema)
    for (const [ancho, alto, equipo] of [
      [1440, 900, 'escritorio'],
      [390, 844, 'movil'],
    ] as const) {
      await page.setViewportSize({ width: ancho, height: alto })
      await page.goto('/')
      await page.getByRole('button', { name: /^Ventana de tiempo/ }).click()
      // el último rango y la opción activa se ven sin desplazar la lista
      await expect(page.getByRole('option', { name: 'Últimos 30 días' })).toBeInViewport({ ratio: 1 })
      await esperarAnimaciones(page)
      await page.screenshot({ path: `capturas/selector-periodo-${equipo}-${sufijo}.png` })
      await page.getByRole('option', { name: 'Últimos 30 días' }).click()
      await expect(page.getByText('Solo hay datos desde el 20/02')).toBeVisible()
      await capturar(page, `rango-30-dias-${equipo}-${sufijo}`)
    }
  }
})
