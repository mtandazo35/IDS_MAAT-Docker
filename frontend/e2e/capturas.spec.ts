import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { expect, test, type Page } from '@playwright/test'

function cargarJson(nombre: string) {
  return JSON.parse(readFileSync(resolve('e2e/datos', nombre), 'utf-8')) as unknown
}

const sesionData = cargarJson('sesion.json')
const resumenData = cargarJson('resumen.json')
const topData = cargarJson('top.json')

async function mockApi(
  page: Page,
  opciones: { autenticado?: boolean; pendiente?: boolean } = {},
) {
  const { autenticado = true, pendiente = false } = opciones
  await page.route('**/api/v1/**', async (route) => {
    const url = route.request().url()
    const method = route.request().method()

    if (url.includes('/api/v1/sesion')) {
      if (method === 'POST') {
        await route.fulfill({
          status: 401,
          contentType: 'application/json',
          body: JSON.stringify({
            ok: false,
            codigo: 'NO_SESION',
            mensaje: 'Usuario o contraseña incorrectos',
          }),
        })
        return
      }
      if (method === 'DELETE') {
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({ ok: true }),
        })
        return
      }
      if (!autenticado) {
        await route.fulfill({
          status: 401,
          contentType: 'application/json',
          body: JSON.stringify({
            ok: false,
            codigo: 'NO_SESION',
            mensaje: 'Inicia sesión para continuar.',
          }),
        })
        return
      }
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(sesionData),
      })
      return
    }

    if (url.includes('/api/v1/resumen/estado')) {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          ok: true,
          pendiente,
          v: 'v-e2e-1',
          elegida: 1440,
          generada: 1440,
          listos: pendiente ? 1 : 2,
          total: 2,
        }),
      })
      return
    }

    if (url.includes('/api/v1/resumen')) {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(pendiente ? { ok: true, pendiente: true } : resumenData),
      })
      return
    }

    if (url.includes('/api/v1/top')) {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(pendiente ? { ok: true, pendiente: true } : topData),
      })
      return
    }

    await route.fulfill({
      status: 404,
      contentType: 'application/json',
      body: JSON.stringify({ ok: false, codigo: 'NO_EXISTE' }),
    })
  })
}

async function ponerTema(page: Page, tema: 'light' | 'dark') {
  await page.addInitScript((t) => {
    localStorage.setItem('ids-theme', t)
  }, tema)
}

async function plegarMenu(page: Page) {
  // fuera del menú (también del desplegado, 240 px) y esperar a que se pliegue a la franja
  await page.mouse.move(1000, 500)
  await page.mouse.move(1010, 510)
  await expect
    .poll(async () => (await page.locator('aside').boundingBox())?.width ?? 999, { timeout: 10000 })
    .toBeLessThanOrEqual(64)
}

test('capturas de login (claro, oscuro y con error)', async ({ page }) => {
  await mockApi(page, { autenticado: false })
  await page.setViewportSize({ width: 1440, height: 900 })

  await ponerTema(page, 'light')
  await page.goto('/app/login')
  await expect(page.getByRole('button', { name: 'Entrar' })).toBeVisible()
  await page.screenshot({ path: 'capturas/login-claro.png', fullPage: true })

  await page.getByLabel('Usuario').fill('operador')
  await page.getByLabel('Clave').fill('clave-incorrecta')
  await page.getByRole('button', { name: 'Entrar' }).click()
  await expect(page.getByRole('alert')).toHaveText('Usuario o contraseña incorrectos')
  await page.screenshot({ path: 'capturas/login-error.png', fullPage: true })

  await ponerTema(page, 'dark')
  await page.goto('/app/login')
  await expect(page.getByRole('button', { name: 'Entrar' })).toBeVisible()
  await page.screenshot({ path: 'capturas/login-oscuro.png', fullPage: true })
})

test('capturas de En vivo en escritorio y teléfono (claro y oscuro)', async ({ page }) => {
  await mockApi(page, { autenticado: true })

  for (const tema of ['light', 'dark'] as const) {
    const sufijo = tema === 'light' ? 'claro' : 'oscuro'
    await ponerTema(page, tema)

    await page.setViewportSize({ width: 1440, height: 900 })
    await page.goto('/app/')
    await expect(page.getByText('342').first()).toBeVisible()
    await plegarMenu(page)
    await page.screenshot({ path: `capturas/envivo-escritorio-${sufijo}.png`, fullPage: true })

    await page.setViewportSize({ width: 390, height: 844 })
    await page.goto('/app/')
    await expect(page.getByText('342').first()).toBeVisible()
    await page.mouse.move(200, 400)
    await page.screenshot({ path: `capturas/envivo-movil-${sufijo}.png`, fullPage: true })
  }
})

test('captura de En vivo pendiente (Generando)', async ({ page }) => {
  await mockApi(page, { autenticado: true, pendiente: true })
  await ponerTema(page, 'light')
  await page.setViewportSize({ width: 1440, height: 900 })
  await page.goto('/app/')
  await expect(page.getByText('Generando…').first()).toBeVisible()
  await plegarMenu(page)
  await page.screenshot({ path: 'capturas/envivo-pendiente.png', fullPage: true })
})

test('capturas de menú desplegado, modal de confirmación y tabla con columnas', async ({ page }) => {
  await mockApi(page, { autenticado: true })
  await ponerTema(page, 'light')
  await page.setViewportSize({ width: 1440, height: 900 })
  await page.goto('/app/')
  await expect(page.getByText('342').first()).toBeVisible()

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
