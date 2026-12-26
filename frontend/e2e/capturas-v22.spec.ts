import { expect, test, type Page } from '@playwright/test'
import { cargarJson, capturar, desplegarListasDnsIds, mockApi, ponerTema, type RutaSimulada } from './ayudas'

const sesionAdmin = cargarJson('ajustes-sesion.json')
const puntosData = cargarJson('puntos-lista.json') as Record<string, unknown>
const dnsIdsData = cargarJson('ajustes-dns-ids.json')
const resolutoresData = cargarJson('ajustes-dns.json')
const dnsEstadoData = cargarJson('v22-dns-estado.json')

async function preparar(page: Page, tema: 'light' | 'dark' = 'light') {
  const ahoraIso = new Date().toISOString()
  const puntosFrescos = { ...puntosData, estado_actualizado: ahoraIso }
  const rutas: RutaSimulada[] = [
    { patron: '/api/v1/puntos', metodo: 'GET', cuerpo: puntosFrescos },
    { patron: '/api/v1/ajustes/dns-ids/listas', metodo: 'POST', cuerpo: { ok: true, fuente: { id: 'nueva', tipo: 'lista', nombre: 'Lista Phishing', url: 'https://lists.example.com/phishing.txt', activa: true, dominios: 0, invalidos: 0, actualizada: null, estado: 'pendiente', error: '', de_serie: false, agregada_por: 'admin', agregada: 1798042200 } } },
    { patron: '/api/v1/ajustes/dns-ids', metodo: 'GET', cuerpo: dnsIdsData },
    { patron: '/api/v1/ajustes/dns', metodo: 'GET', cuerpo: resolutoresData },
    { patron: '/api/v1/ajustes/dns', metodo: 'PUT', cuerpo: { ok: true, cantidad: 14 } },
    { patron: '/api/v1/dns/estado', metodo: 'GET', cuerpo: dnsEstadoData },
  ]

  await mockApi(page, { autenticado: true, rutas })
  await page.route('**/api/v1/sesion**', async (route) => {
    if (route.request().method() !== 'GET') return route.fallback()
    await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(sesionAdmin) })
  })
  await ponerTema(page, tema)
}

test('capturas v22 en escritorio (1440x900) y teléfono (390x844)', async ({ page }) => {
  test.setTimeout(120_000)
  await preparar(page, 'light')

  for (const ancho of [1440, 390]) {
    const sufijo = ancho > 820 ? 'escritorio-claro' : 'movil-claro'
    await page.setViewportSize(ancho > 820 ? { width: 1440, height: 900 } : { width: 390, height: 844 })

    // Puntos con barra de retención y línea de disco total
    await page.goto('/puntos')
    await expect(page.getByText(/Disco del IDS:/)).toBeVisible()
    await capturar(page, `v22-puntos-${sufijo}`)

    // Ajustes DNS del IDS
    await page.goto('/ajustes/dns-ids')
    await expect(page.getByRole('heading', { level: 2, name: 'DNS del IDS', exact: true })).toBeVisible()
    await desplegarListasDnsIds(page)
    await expect(page.getByText('HaGeZi Threat Intelligence (medium)')).toBeVisible()
    await capturar(page, `v22-ajustes-dns-ids-${sufijo}`)

    if (ancho > 820) {
      await page.getByRole('button', { name: 'Agregar lista RPZ' }).click()
      await expect(page.getByRole('dialog')).toBeVisible()
      await capturar(page, 'v22-modal-agregar-lista', false)
      await page.keyboard.press('Escape')
      await expect(page.getByRole('dialog')).toBeHidden()
    }

    // Pantalla DNS con un punto en posible ataque
    await page.goto('/dns')
    await expect(page.getByText(/Posible ataque desde/)).toBeVisible()
    await capturar(page, `v22-dns-${sufijo}`)

    // Resolutores con detalle y modal de nota
    await page.goto('/ajustes/dns')
    await expect(page.getByRole('table', { name: 'Resolutores conocidos' })).toBeVisible()
    await capturar(page, `v22-resolutores-${sufijo}`)

    if (ancho > 820) {
      await page.getByRole('button', { name: 'Editar nota: 192.0.2.53' }).click()
      await expect(page.getByRole('dialog')).toBeVisible()
      await capturar(page, 'v22-modal-nota-resolutor', false)
      await page.keyboard.press('Escape')
      await expect(page.getByRole('dialog')).toBeHidden()
    }
  }
})

test('captura v22 pantalla DNS en tema oscuro', async ({ page }) => {
  await preparar(page, 'dark')
  await page.setViewportSize({ width: 1440, height: 900 })
  await page.goto('/dns')
  await expect(page.getByText(/Posible ataque desde/)).toBeVisible()
  await capturar(page, 'v22-dns-escritorio-oscuro')
})
