import { expect, test } from '@playwright/test'
import { capturar, cargarJson, mockApi, ponerTema, type RutaSimulada } from './ayudas'

const topData = cargarJson('lectura-top.json')
const duenosData = cargarJson('lectura-duenos.json')
const detalleData = cargarJson('lectura-detalle.json')
const eventosData = cargarJson('lectura-eventos.json')
const eventoDetalleData = cargarJson('lectura-evento-detalle.json')
const historicoData = cargarJson('lectura-historico.json')
const conductaData = cargarJson('lectura-conducta.json')

const rutasLectura: RutaSimulada[] = [
  { patron: '/api/v1/eventos/detalle', cuerpo: eventoDetalleData },
  { patron: '/api/v1/eventos', cuerpo: eventosData },
  { patron: '/api/v1/detalle', cuerpo: detalleData },
  { patron: '/api/v1/top', cuerpo: topData },
  { patron: '/api/v1/duenos', cuerpo: duenosData },
  { patron: '/api/v1/historico', cuerpo: historicoData },
  { patron: '/api/v1/conducta', cuerpo: conductaData },
]

test('capturas de Ataques y de la ficha del atacante', async ({ page }) => {
  await mockApi(page, {
    autenticado: true,
    rutas: [
      { patron: '/api/v1/ataques/', cuerpo: cargarJson('ataques-ficha.json') },
      { patron: '/api/v1/ataques', cuerpo: cargarJson('ataques.json') },
    ],
  })
  await ponerTema(page, 'light')
  for (const [nombre, width, height] of [['escritorio', 1440, 900], ['movil', 390, 844]] as const) {
    await page.setViewportSize({ width, height })
    await page.goto('/ataques')
    await expect(page.getByText('Quién te ataca')).toBeVisible()
    await capturar(page, `ataques-${nombre}`)
    await page.goto('/ataques?ip=192.0.2.10')
    await expect(page.getByText('Huella del atacante')).toBeVisible()
    // nada de la ficha puede ser más ancho que ella
    const desborde = await page.getByRole('dialog').evaluate((d) => d.scrollWidth - d.clientWidth)
    expect(desborde).toBeLessThanOrEqual(0)
    await capturar(page, `ataques-ficha-${nombre}`)
  }
})

test('capturas de Top orígenes, Detalle, Eventos, Histórico y Conducta', async ({ page }) => {
  await mockApi(page, { autenticado: true, rutas: rutasLectura })

  // 1. Top orígenes (escritorio y móvil, claro)
  await ponerTema(page, 'light')
  await page.setViewportSize({ width: 1440, height: 900 })
  await page.goto('/top')
  await expect(page.getByText('192.0.2.15').first()).toBeVisible()
  await capturar(page, 'lectura-top-escritorio')

  await page.setViewportSize({ width: 390, height: 844 })
  await page.goto('/top')
  await expect(page.getByText('192.0.2.15').first()).toBeVisible()
  await capturar(page, 'lectura-top-movil')

  // 2. Detalle (escritorio y móvil, claro)
  await page.setViewportSize({ width: 1440, height: 900 })
  await page.goto('/detalle')
  await expect(page.getByText('Escaneo Telnet')).toBeVisible()
  await capturar(page, 'lectura-detalle-escritorio')

  await page.setViewportSize({ width: 390, height: 844 })
  await page.goto('/detalle')
  await expect(page.getByText('Escaneo Telnet')).toBeVisible()
  await capturar(page, 'lectura-detalle-movil')

  // Detalle filtrado por IP, como llega desde «Ver todo en Detalle»
  await page.goto('/detalle?destino=198.51.100.10')
  await expect(page.getByText('Filtro puesto')).toBeVisible()
  await capturar(page, 'lectura-detalle-por-ip-movil')
  await page.setViewportSize({ width: 1440, height: 900 })
  await page.goto('/detalle?destino=198.51.100.10')
  await expect(page.getByText('Filtro puesto')).toBeVisible()
  await capturar(page, 'lectura-detalle-por-ip-escritorio')

  // 3. Eventos (escritorio, móvil y modal de detalle JSON)
  await page.setViewportSize({ width: 1440, height: 900 })
  await page.goto('/eventos')
  await expect(page.getByText('ET SCAN Telnet')).toBeVisible()
  await capturar(page, 'lectura-eventos-escritorio')

  await page.getByRole('button', { name: /Ver JSON/i }).first().click()
  await expect(page.getByRole('dialog')).toBeVisible()
  await expect(page.getByText(/Fichero: eve\.json/)).toBeVisible()
  // 2026-12-25: el JSON se salía por la derecha del modal; nada dentro del diálogo puede ser más ancho que él
  const desborde = await page.getByRole('dialog').evaluate((d) => {
    const borde = d.getBoundingClientRect().right
    return [...d.querySelectorAll('*')].filter((e) => e.getBoundingClientRect().right > borde + 1).length
  })
  expect(desborde).toBe(0)
  await capturar(page, 'lectura-eventos-modal')
  await page.keyboard.press('Escape')

  await page.setViewportSize({ width: 390, height: 844 })
  await page.goto('/eventos')
  await expect(page.getByText('ET SCAN Telnet')).toBeVisible()
  await capturar(page, 'lectura-eventos-movil')

  // 4. Histórico (escritorio claro, escritorio oscuro, móvil claro)
  await page.setViewportSize({ width: 1440, height: 900 })
  await page.goto('/historico')
  await expect(page.getByText('715').first()).toBeVisible()
  await capturar(page, 'lectura-historico-escritorio')

  await page.setViewportSize({ width: 390, height: 844 })
  await page.goto('/historico')
  await expect(page.getByText('715').first()).toBeVisible()
  await capturar(page, 'lectura-historico-movil')

  await ponerTema(page, 'dark')
  await page.setViewportSize({ width: 1440, height: 900 })
  await page.goto('/historico')
  await expect(page.getByText('715').first()).toBeVisible()
  await capturar(page, 'lectura-historico-oscuro')

  // 5. Conducta (escritorio claro, modal de detalle, móvil claro)
  await ponerTema(page, 'light')
  await page.setViewportSize({ width: 1440, height: 900 })
  await page.goto('/conducta')
  await expect(page.getByText('192.0.2.40').first()).toBeVisible()
  await capturar(page, 'lectura-conducta-escritorio')

  // sección DNS: consultas de los abonados a dominios bloqueados (claro y oscuro)
  const seccionDns = page.locator('#conducta-dns')
  await seccionDns.scrollIntoViewIfNeeded()
  await expect(seccionDns.getByText('login.banco-falso.example.net').first()).toBeVisible()
  await seccionDns.screenshot({ path: 'capturas/lectura-conducta-dns-claro.png' })
  await ponerTema(page, 'dark')
  await page.goto('/conducta')
  await expect(page.locator('#conducta-dns').getByText('c2-panel.example.com').first()).toBeVisible()
  await page.locator('#conducta-dns').screenshot({ path: 'capturas/lectura-conducta-dns-oscuro.png' })
  await ponerTema(page, 'light')
  await page.goto('/conducta')
  await expect(page.getByText('192.0.2.40').first()).toBeVisible()

  await page.getByRole('button', { name: /Ver detalle/i }).first().click()
  await expect(page.getByRole('dialog')).toBeVisible()
  await capturar(page, 'lectura-conducta-modal')
  await page.keyboard.press('Escape')

  await page.setViewportSize({ width: 390, height: 844 })
  await page.goto('/conducta')
  await expect(page.getByText('192.0.2.40').first()).toBeVisible()
  await capturar(page, 'lectura-conducta-movil')
  await page.locator('#conducta-dns').scrollIntoViewIfNeeded()
  await page.locator('#conducta-dns').screenshot({ path: 'capturas/lectura-conducta-dns-movil.png' })
})
