import { expect, test } from '@playwright/test'
import { capturar, mockApi, plegarMenu, ponerTema } from './ayudas'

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
