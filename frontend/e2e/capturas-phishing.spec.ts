import { expect, test, type Page } from '@playwright/test'
import { cargarJson, capturar, mockApi, ponerTema, type RutaSimulada } from './ayudas'

const sesionAdmin = cargarJson('ajustes-sesion.json')
const conductaData = cargarJson('lectura-conducta.json')
const dnsIdsData = cargarJson('ajustes-dns-ids.json')
const telegramData = cargarJson('ajustes-telegram.json')

async function preparar(page: Page) {
  const rutas: RutaSimulada[] = [
    { patron: '/api/v1/conducta', metodo: 'GET', cuerpo: conductaData },
    { patron: '/api/v1/ajustes/dns-ids/nunca', metodo: 'POST', cuerpo: { ok: true } },
    { patron: '/api/v1/ajustes/dns-ids', metodo: 'GET', cuerpo: dnsIdsData },
    { patron: '/api/v1/ajustes/telegram', metodo: 'GET', cuerpo: telegramData },
    { patron: '/api/v1/ajustes/telegram', metodo: 'PUT', cuerpo: { ok: true, mensaje: 'Preferencia guardada.' } },
  ]

  await mockApi(page, { autenticado: true, rutas })
  await page.route('**/api/v1/sesion**', async (route) => {
    if (route.request().method() !== 'GET') return route.fallback()
    await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(sesionAdmin) })
  })
  await ponerTema(page, 'light')
}

test('capturas phishing en escritorio (1440x900) y teléfono (390x844)', async ({ page }) => {
  test.setTimeout(120_000)
  await preparar(page)

  for (const ancho of [1440, 390]) {
    const sufijo = ancho > 820 ? 'escritorio-claro' : 'movil-claro'
    await page.setViewportSize(ancho > 820 ? { width: 1440, height: 900 } : { width: 390, height: 844 })

    // Conducta con víctimas de phishing (en Todos para ver columna Punto)
    await page.goto('/conducta?nodo=_todos')
    await expect(page.getByRole('heading', { name: 'Víctimas de phishing' })).toBeVisible()
    await expect(page.getByText('ejemplo-phish.test')).toBeVisible()
    await page.locator('#victimas-phishing').scrollIntoViewIfNeeded()
    await capturar(page, `phishing-conducta-${sufijo}`)

    // Ajustes -> DNS del IDS con Feeds de phishing y Dominios que nunca se bloquean
    await page.goto('/ajustes/dns-ids')
    // Las listas vienen cerradas: se despliegan con su título (el navegador lo recuerda)
    for (const titulo of ['Listas que bloquea el DNS', 'Dominios que nunca se bloquean']) {
      const boton = page.getByRole('button', { name: titulo })
      if ((await boton.getAttribute('aria-expanded')) === 'false') await boton.click()
    }
    await expect(page.getByText('Feeds de phishing')).toBeVisible()
    await expect(page.getByRole('heading', { name: 'Dominios que nunca se bloquean' })).toBeVisible()
    await page.getByRole('heading', { name: 'Dominios que nunca se bloquean' }).scrollIntoViewIfNeeded()
    await capturar(page, `phishing-dns-ids-${sufijo}`)

    if (ancho > 820) {
      await page.getByRole('button', { name: 'Agregar dominio' }).click()
      await expect(page.getByRole('dialog')).toBeVisible()
      await capturar(page, 'phishing-modal-agregar-dominio', false)
      await page.keyboard.press('Escape')
      await expect(page.getByRole('dialog')).toBeHidden()
    }

    // Ajustes -> Telegram con interruptor Avisar víctimas de phishing
    await page.goto('/ajustes/telegram')
    await expect(page.getByRole('switch', { name: 'Avisar víctimas de phishing' })).toBeVisible()
    await capturar(page, `phishing-telegram-${sufijo}`)
  }
})
