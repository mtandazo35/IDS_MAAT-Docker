// Ayudas comunes de las capturas (fase 3): API simulada, tema, menú plegado y captura.
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { expect, type Page, type Route } from '@playwright/test'

export function cargarJson(nombre: string) {
  return JSON.parse(readFileSync(resolve('e2e/datos', nombre), 'utf-8')) as unknown
}

const sesionData = cargarJson('sesion.json')
const resumenData = cargarJson('resumen.json')
const topData = cargarJson('top.json')

/** Respuesta simulada extra de un bloque: la primera cuyo `patron` aparece en la URL (y cuyo método coincide). */
export interface RutaSimulada {
  patron: string
  metodo?: string
  estado?: number
  cuerpo: unknown
}

async function responder(route: Route, estado: number, cuerpo: unknown) {
  await route.fulfill({ status: estado, contentType: 'application/json', body: JSON.stringify(cuerpo) })
}

export async function mockApi(
  page: Page,
  opciones: { autenticado?: boolean; pendiente?: boolean; rutas?: RutaSimulada[] } = {},
) {
  const { autenticado = true, pendiente = false, rutas = [] } = opciones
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

    // las rutas de cada bloque van antes que las comunes (de la más concreta a la más general)
    const extra = rutas.find((r) => url.includes(r.patron) && (!r.metodo || r.metodo === method))
    if (extra) {
      await responder(route, extra.estado ?? 200, extra.cuerpo)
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

export async function ponerTema(page: Page, tema: 'light' | 'dark') {
  await page.addInitScript((t) => {
    localStorage.setItem('ids-theme', t)
  }, tema)
}

export async function plegarMenu(page: Page) {
  // fuera del menú (también del desplegado, 240 px) y esperar a que se pliegue a la franja
  await page.mouse.move(1000, 500)
  await page.mouse.move(1010, 510)
  await expect
    .poll(async () => (await page.locator('aside').boundingBox())?.width ?? 999, { timeout: 10000 })
    .toBeLessThanOrEqual(64)
}


/** Captura sin el menú abierto y con las animaciones terminadas. */
export async function capturar(page: Page, nombre: string, completa = true) {
  if ((page.viewportSize()?.width ?? 0) > 820) await plegarMenu(page)
  await page.evaluate(() => Promise.all(document.getAnimations().map((a) => a.finished.catch(() => undefined))))
  await page.screenshot({ path: `capturas/${nombre}.png`, fullPage: completa })
}
