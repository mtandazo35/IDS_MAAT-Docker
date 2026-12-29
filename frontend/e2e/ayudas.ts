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

/** IDS_TEMA=dark repite TODAS las capturas en oscuro (el CI las corre dos veces: claro y oscuro). */
const TEMA_FORZADO = process.env.IDS_TEMA === 'dark' ? 'dark' : null

export async function ponerTema(page: Page, tema: 'light' | 'dark') {
  await page.addInitScript((t) => {
    localStorage.setItem('ids-theme', t)
    // las capturas y plegarMenu trabajan con la franja plegada
    localStorage.setItem('ids-menu-fijo', '0')
  }, TEMA_FORZADO ?? tema)
}

/**
 * Opciones de <select> que no se leerían al abrir la lista: el sistema la pinta con el fondo de la
 * opción (si es transparente, blanco en Windows) y la letra heredada. Exige fondo opaco y contraste
 * de 4,5:1 entre letra y fondo de cada opción.
 */
export async function opcionesIlegibles(page: Page) {
  return page.evaluate(() => {
    const rgb = (c: string) => (c.match(/[\d.]+/g) ?? []).map(Number)
    const lum = ([r, g, b]: number[]) => {
      const f = (v: number) => {
        const s = v / 255
        return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4
      }
      return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b)
    }
    const fallos: string[] = []
    for (const sel of document.querySelectorAll('select')) {
      const nombre = sel.getAttribute('aria-label') || sel.name || sel.id || 'select'
      for (const op of sel.querySelectorAll('option')) {
        const cs = getComputedStyle(op)
        const fondo = rgb(cs.backgroundColor)
        if (fondo.length < 3 || (fondo.length === 4 && fondo[3] < 1)) {
          fallos.push(`${nombre}: opción «${op.textContent?.trim()}» sin fondo opaco`)
          break
        }
        const [a, b] = [lum(rgb(cs.color)), lum(fondo)].sort((x, y) => y - x)
        const contraste = (a + 0.05) / (b + 0.05)
        if (contraste < 4.5) {
          fallos.push(`${nombre}: opción «${op.textContent?.trim()}» contraste ${contraste.toFixed(1)}`)
          break
        }
      }
    }
    return fallos
  })
}

/** Espera a que terminen las transiciones y animaciones finitas (las infinitas, como un spinner, no cuentan). */
export async function esperarAnimaciones(page: Page) {
  await page.evaluate(async () => {
    const fotograma = () => new Promise((r) => requestAnimationFrame(() => r(undefined)))
    for (let vuelta = 0; vuelta < 20; vuelta++) {
      // dos fotogramas: que el navegador recalcule estilos (p. ej. el fin de un :hover) y cree las transiciones
      await fotograma()
      await fotograma()
      const vivas = document
        .getAnimations()
        .filter(
          (a) =>
            (a.playState === 'running' || a.playState === 'pending') &&
            a.effect?.getComputedTiming().endTime !== Infinity,
        )
      if (vivas.length === 0) return
      await Promise.all(vivas.map((a) => a.finished.catch(() => undefined)))
    }
  })
}

export async function plegarMenu(page: Page) {
  // fuera del menú (también del desplegado, 240 px), sin foco dentro de él, y esperar a que se pliegue
  await page.mouse.move(1000, 500)
  await page.mouse.move(1010, 510)
  await page.evaluate(() => {
    const activo = document.activeElement
    if (activo instanceof HTMLElement && activo.closest('aside')) activo.blur()
  })
  // si el ratón pasó por la franja al cargar, el despliegue pudo empezar (con retardo): esperar a que se deshaga
  await esperarAnimaciones(page)
  await expect
    .poll(
      async () =>
        page.evaluate(() => {
          const barra = document.querySelector('aside')
          if (!barra) return false
          const plegada = barra.getBoundingClientRect().width <= 64
          // los textos del menú plegado, ocultos de verdad (no a medio fundido ni recortados)
          const textos = [...barra.querySelectorAll('nav a span')]
          const ocultos = textos.every((t) => {
            const cs = getComputedStyle(t)
            return cs.visibility === 'hidden' || Number(cs.opacity) === 0
          })
          return plegada && ocultos
        }),
      { timeout: 10000 },
    )
    .toBe(true)
}

/**
 * Tablas que en escritorio se salen de su tarjeta (habría que desplazarlas de lado) o cortan un texto sin
 * decirlo entero en un `title`. Los botones flotantes de copiar y los tiradores de ancho no cuentan.
 */
export async function tablasMalAjustadas(page: Page) {
  return page.evaluate(() => {
    const estilo = document.createElement('style')
    estilo.textContent = 'td button.absolute, th [role=separator] { display: none !important }'
    document.head.append(estilo)
    const fallos: string[] = []
    for (const caja of document.querySelectorAll<HTMLElement>('[data-tabla]')) {
      if (caja.clientWidth === 0) continue
      const id = caja.dataset.tabla
      if (caja.scrollWidth > caja.clientWidth + 1) {
        fallos.push(`${id}: se sale ${caja.scrollWidth - caja.clientWidth} px`)
      }
      for (const celda of caja.querySelectorAll<HTMLElement>('th, td')) {
        if (celda.scrollWidth <= celda.clientWidth + 1 || celda.querySelector('.truncate')) continue
        const explicado = celda.tagName === 'TD' && (celda.title || celda.querySelector('[title]'))
        if (!explicado) fallos.push(`${id}: cortado «${celda.textContent?.trim()}»`)
      }
    }
    estilo.remove()
    return [...new Set(fallos)]
  })
}

/**
 * En la captura de página completa (más alta que la ventana) el menú lateral es `fixed` a la altura de la
 * ventana: Chromium lo pinta solo hasta 900 px y, al ampliar la zona de captura, puede repintarlo a medio
 * desplegar. En el navegador real no pasa (el menú siempre ocupa la ventana). Durante la captura se pinta
 * a toda la altura de la página y plegado.
 */
const ESTILO_CAPTURA_ESCRITORIO = `
body { position: relative !important; }
aside[aria-label="Navegación principal"] {
  position: absolute !important; top: 0 !important; bottom: 0 !important; height: auto !important;
  width: 4rem !important; box-shadow: none !important;
}
aside[aria-label="Navegación principal"] .md\\:invisible { visibility: hidden !important; opacity: 0 !important; }
`

/** Captura sin el menú abierto y con las animaciones terminadas. */
export async function capturar(page: Page, nombre: string, completa = true) {
  const escritorio = (page.viewportSize()?.width ?? 0) > 820
  if (escritorio) {
    await plegarMenu(page)
    // el ratón, fuera de tablas y gráficas (si no, sale el asa de una cabecera o el tooltip de una gráfica)
    const ancho = page.viewportSize()?.width ?? 1440
    await page.mouse.move(ancho - 2, 2)
  }
  await esperarAnimaciones(page)
  await page.screenshot({
    path: `capturas/${nombre}.png`,
    fullPage: completa,
    ...(escritorio ? { style: ESTILO_CAPTURA_ESCRITORIO } : {}),
  })
  if ((page.viewportSize()?.width ?? 0) >= 1280) {
    expect.soft(await tablasMalAjustadas(page), `tablas en ${nombre}`).toEqual([])
  }
  expect.soft(await opcionesIlegibles(page), `desplegables en ${nombre}`).toEqual([])
}

/** Ajustes → DNS del IDS: las tarjetas plegables vienen cerradas; las despliega si hace falta. */
export async function desplegarListasDnsIds(page: Page) {
  // «Bloqueados por la IA» ya no está aquí: vive en Ajustes → IA
  for (const titulo of ['Listas que bloquea el DNS', 'Dominios que nunca se bloquean']) {
    const boton = page.getByRole('button', { name: titulo })
    await expect(boton).toBeVisible()
    if ((await boton.getAttribute('aria-expanded')) === 'false') await boton.click()
    await expect(boton).toHaveAttribute('aria-expanded', 'true')
  }
}
