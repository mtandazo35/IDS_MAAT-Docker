import { expect, test, type Page } from '@playwright/test'
import { cargarJson, capturar, mockApi, ponerTema, type RutaSimulada } from './ayudas'

// Ana Administradora: el administrador tiene todos los permisos (como en el panel real)
const sesionBase = cargarJson('ajustes-sesion.json') as Record<string, unknown>
const listaBase = cargarJson('puntos-lista.json') as Record<string, unknown>
const fichaData = cargarJson('puntos-ficha.json')
const comandosData = cargarJson('puntos-comandos.json')
const huellaData = cargarJson('puntos-huella.json')
const logsVpnData = cargarJson('puntos-logs-vpn.json')
const logsSuricataData = cargarJson('puntos-logs-suricata.json')
const opCursoData = cargarJson('puntos-operacion-curso.json')
const apiPruebaData = cargarJson('puntos-api-prueba.json')

const sesionPuntos = {
  ...sesionBase,
  permisos: [
    ...(Array.isArray(sesionBase.permisos) ? sesionBase.permisos : []),
    'puntos.ver',
    'puntos.crear',
    'puntos.borrar',
    'puntos.arrancar',
    'puntos.vpn_ver',
    'puntos.vpn_regenerar',
    'puntos.desbanear',
    'puntos.api',
    'puntos.prefijos',
    'puntos.telegram',
    'puntos.atacantes',
    'puntos.logs',
  ],
}

async function prepararMockPuntos(page: Page) {
  const ahoraIso = new Date().toISOString()
  const listaFresca = { ...listaBase, estado_actualizado: ahoraIso }
  const rutas: RutaSimulada[] = [
    { patron: '/api/v1/operaciones/', metodo: 'GET', cuerpo: opCursoData },
    { patron: '/api/v1/puntos/p001/comandos', metodo: 'GET', cuerpo: comandosData },
    { patron: '/api/v1/puntos/p001/huella', metodo: 'GET', cuerpo: huellaData },
    { patron: '/api/v1/puntos/p001/logs?parte=suricata', metodo: 'GET', cuerpo: logsSuricataData },
    { patron: '/api/v1/puntos/p001/logs', metodo: 'GET', cuerpo: logsVpnData },
    { patron: '/api/v1/puntos/p001/api', metodo: 'POST', cuerpo: apiPruebaData },
    {
      patron: '/api/v1/puntos/p001',
      metodo: 'DELETE',
      estado: 202,
      cuerpo: { ok: true, op_id: '22222222-2222-4222-8222-222222222222', orden: 'panel.baja', nota: '' },
    },
    { patron: '/api/v1/puntos/p001', metodo: 'GET', cuerpo: fichaData },
    {
      patron: '/api/v1/puntos',
      metodo: 'POST',
      estado: 202,
      cuerpo: { ok: true, op_id: '11111111-1111-4111-8111-111111111111' },
    },
    { patron: '/api/v1/puntos', metodo: 'GET', cuerpo: listaFresca },
  ]

  await mockApi(page, { autenticado: true, rutas })
  // Sobrescribe /api/v1/sesion con los permisos completos del apartado Puntos
  await page.route('**/api/v1/sesion**', async (route) => {
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify(sesionPuntos),
    })
  })
}

test('capturas de Puntos (lista) en escritorio, teléfono, oscuro y modales', async ({ page }) => {
  await prepararMockPuntos(page)

  await ponerTema(page, 'light')
  await page.setViewportSize({ width: 1440, height: 900 })
  await page.goto('/puntos')
  await expect(page.getByText('norte')).toBeVisible()
  await capturar(page, 'puntos-lista-escritorio-claro')

  // Modal Agregar punto
  await page.getByRole('button', { name: 'Agregar punto' }).click()
  await expect(page.getByRole('dialog')).toBeVisible()
  await page.screenshot({ path: 'capturas/puntos-modal-alta.png' })

  // Crear punto -> Modal Operación en curso
  await page.getByLabel(/Nombre del punto/i).fill('oeste')
  await page.getByRole('button', { name: 'Crear punto' }).click()
  await expect(page.getByText('Preparar contenedores VPN y Suricata')).toBeVisible()
  await page.screenshot({ path: 'capturas/puntos-modal-operacion.png' })
  await page.keyboard.press('Escape')

  // Modal Eliminar punto
  await page.getByRole('button', { name: 'Eliminar: norte' }).click()
  await expect(page.getByRole('dialog')).toBeVisible()
  await page.screenshot({ path: 'capturas/puntos-modal-baja.png' })
  await page.keyboard.press('Escape')

  // Teléfono claro
  await page.setViewportSize({ width: 390, height: 844 })
  await page.goto('/puntos')
  await expect(page.getByText('norte')).toBeVisible()
  await capturar(page, 'puntos-lista-movil-claro')

  // Escritorio oscuro
  await ponerTema(page, 'dark')
  await page.setViewportSize({ width: 1440, height: 900 })
  await page.goto('/puntos')
  await expect(page.getByText('norte')).toBeVisible()
  await capturar(page, 'puntos-lista-escritorio-oscuro')
})

test('capturas de Ficha de punto en escritorio, teléfono, oscuro y modales', async ({ page }) => {
  await prepararMockPuntos(page)

  await ponerTema(page, 'light')
  await page.setViewportSize({ width: 1440, height: 900 })
  await page.goto('/puntos/p001')
  await expect(page.getByRole('heading', { name: 'norte' })).toBeVisible()
  await expect(page.getByText('p001-norte').first()).toBeVisible()
  await expect(page.getByText(/OpenVPN 2\.6\.9/)).toBeVisible()
  // descarte de la captura y lo que se pierde antes (receptor TZSP)
  await expect(page.locator('[data-prueba="ficha-descarte-tzsp"]')).toContainText('antes de la captura 0,10 %')
  await capturar(page, 'puntos-ficha-escritorio-claro')

  // Captura específica de la sección VPN con credenciales y comandos
  await page.locator('#vpn').scrollIntoViewIfNeeded()
  await page.locator('#vpn').screenshot({ path: 'capturas/puntos-ficha-vpn-comandos.png' })

  // Modal Probar conexión API
  await page.getByRole('button', { name: 'Probar la conexión' }).click()
  await expect(page.getByText('Conexión verificada correctamente')).toBeVisible()
  await page.screenshot({ path: 'capturas/puntos-modal-probar-api.png' })
  await page.keyboard.press('Escape')

  // Modal Confirmar (Parar punto)
  await page.getByRole('button', { name: 'Parar' }).click()
  await expect(page.getByRole('dialog')).toBeVisible()
  await page.screenshot({ path: 'capturas/puntos-modal-confirmar.png' })
  await page.keyboard.press('Escape')

  // Teléfono claro
  await page.setViewportSize({ width: 390, height: 844 })
  await page.goto('/puntos/p001')
  await expect(page.getByRole('heading', { name: 'norte' })).toBeVisible()
  await capturar(page, 'puntos-ficha-movil-claro')

  // Escritorio oscuro
  await ponerTema(page, 'dark')
  await page.setViewportSize({ width: 1440, height: 900 })
  await page.goto('/puntos/p001')
  await expect(page.getByRole('heading', { name: 'norte' })).toBeVisible()
  await capturar(page, 'puntos-ficha-escritorio-oscuro')
})

test('captura de la ventana «Crear punto» con los comandos', async ({ page }) => {
  await prepararMockPuntos(page)
  const datos = comandosData as { comandos: string; usuario: string; clave: string }
  await page.route('**/api/v1/operaciones/**', async (route) => {
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        orden: 'punto.crear', titulo: 'Crear punto', pid: 'p004', terminada: true, ok: true,
        mensaje: 'punto p004 creado',
        pasos: [{ nombre: 'Preparar contenedores VPN y Suricata', estado: 'ok', dur_s: 8.2 }],
        credenciales: {
          usuario: datos.usuario, clave: datos.clave, clave_guardada: true, comandos: datos.comandos,
          recomendaciones: ['Comprueba que el reloj del router está en hora.'], avisos: [],
        },
      }),
    })
  })
  for (const [nombre, ancho, alto] of [['escritorio', 1440, 900], ['movil', 390, 844]] as const) {
    await ponerTema(page, 'light')
    await page.setViewportSize({ width: ancho, height: alto })
    await page.goto('/puntos')
    await page.getByRole('button', { name: 'Agregar punto' }).click()
    await page.getByLabel(/Nombre del punto/i).fill('oeste')
    await page.getByRole('button', { name: 'Crear punto' }).click()
    await expect(page.getByRole('tab', { name: 'RouterOS v7' })).toBeVisible()
    // la ventana anterior se cierra con animación: esperar a que quede solo esta
    await expect(page.getByRole('dialog')).toHaveCount(1)
    await page.screenshot({ path: `capturas/puntos-modal-comandos-${nombre}.png`, animations: 'disabled' })
    // nada se sale a lo ancho: solo el bloque de código se desplaza
    const sobra = await page.getByRole('dialog').evaluate((el) => el.scrollWidth - el.clientWidth)
    expect(sobra).toBeLessThanOrEqual(1)
  }
})
