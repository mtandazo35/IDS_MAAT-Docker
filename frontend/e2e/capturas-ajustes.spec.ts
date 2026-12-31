import { expect, test, type Page } from '@playwright/test'
import { cargarJson, capturar, mockApi, ponerTema, type RutaSimulada } from './ayudas'

// Sesión de administrador con todos los permisos de Ajustes (la común solo trae algunos).
const sesionAdmin = cargarJson('ajustes-sesion.json')

const rutasAjustes: RutaSimulada[] = [
  { patron: '/api/v1/registro?tipo=log&cursor=MTA', cuerpo: cargarJson('ajustes-registro-pagina2.json') },
  { patron: '/api/v1/registro', cuerpo: cargarJson('ajustes-registro.json') },
  { patron: '/api/v1/usuarios', cuerpo: cargarJson('ajustes-usuarios.json') },
  { patron: '/api/v1/roles/', cuerpo: cargarJson('ajustes-rol.json') },
  { patron: '/api/v1/ajustes/confianza', cuerpo: cargarJson('ajustes-confianza.json') },
  { patron: '/api/v1/ajustes/feeds/groq/modelos', cuerpo: cargarJson('ajustes-groq-modelos.json') },
  { patron: '/api/v1/ajustes/feeds', cuerpo: cargarJson('ajustes-feeds.json') },
  { patron: '/api/v1/ajustes/telegram', cuerpo: cargarJson('ajustes-telegram.json') },
  { patron: '/api/v1/ajustes/dns-ids', cuerpo: cargarJson('ajustes-dns-ids.json') },
  { patron: '/api/v1/ajustes/dns', cuerpo: cargarJson('ajustes-dns.json') },
  { patron: '/api/v1/ajustes/empresa', cuerpo: cargarJson('ajustes-empresa.json') },
  { patron: '/api/v1/ajustes/reglas', cuerpo: cargarJson('ajustes-reglas.json') },
  { patron: '/api/v1/ajustes/mikrotik/reglas/estado', cuerpo: cargarJson('ajustes-mikrotik-estado.json') },
  { patron: '/api/v1/ajustes/mikrotik/reglas/ver', cuerpo: cargarJson('ajustes-mikrotik-ver.json') },
  { patron: '/api/v1/ajustes/mikrotik', cuerpo: cargarJson('ajustes-mikrotik.json') },
  { patron: '/api/v1/actualizacion', cuerpo: cargarJson('ajustes-actualizacion.json') },
  { patron: '/api/v1/yo/foto', estado: 404, cuerpo: { ok: false, codigo: 'NO_EXISTE' } },
]

async function preparar(page: Page, tema: 'light' | 'dark' = 'light') {
  await mockApi(page, { autenticado: true, rutas: rutasAjustes })
  // registrada después que la de mockApi, así que tiene preferencia
  await page.route('**/api/v1/sesion**', async (route) => {
    if (route.request().method() !== 'GET') return route.fallback()
    await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(sesionAdmin) })
  })
  await ponerTema(page, tema)
}

const SUBRUTAS: { ruta: string; nombre: string; titulo: string }[] = [
  { ruta: 'perfil', nombre: 'perfil', titulo: 'Mi cuenta' },
  { ruta: 'empresa', nombre: 'empresa', titulo: 'Empresa' },
  { ruta: 'usuarios', nombre: 'usuarios', titulo: 'Usuarios' },
  { ruta: 'roles', nombre: 'roles', titulo: 'Roles y permisos' },
  { ruta: 'confianza', nombre: 'confianza', titulo: 'IPs de confianza y bloqueos' },
  { ruta: 'feeds', nombre: 'feeds', titulo: 'Feeds y reputación' },
  { ruta: 'ia', nombre: 'ia', titulo: 'IA' },
  { ruta: 'dns', nombre: 'dns', titulo: 'DNS resolutores' },
  { ruta: 'telegram', nombre: 'telegram', titulo: 'Telegram' },
  { ruta: 'dns-ids', nombre: 'dns-ids', titulo: 'DNS del IDS' },
  { ruta: 'mikrotik', nombre: 'mikrotik', titulo: 'MikroTik — cuarentena, reglas y listas' },
  { ruta: 'reglas', nombre: 'reglas', titulo: 'Reglas de Suricata' },
  { ruta: 'actualizar', nombre: 'actualizar', titulo: 'Actualizar el panel' },
  { ruta: 'ventana', nombre: 'ventana', titulo: 'Ventana del resumen' },
]

test('capturas de Registro en escritorio, móvil y oscuro', async ({ page }) => {
  await preparar(page)
  await page.setViewportSize({ width: 1440, height: 900 })
  await page.goto('/registro')
  await expect(page.getByText('203.0.113.77').first()).toBeVisible()
  await capturar(page, 'ajustes-registro-escritorio-claro')

  await page.getByRole('button', { name: 'Fallos' }).click()
  await expect(page.getByText('ERROR-ENVIO')).toBeVisible()
  await capturar(page, 'ajustes-registro-fallos-escritorio-claro')

  await page.setViewportSize({ width: 390, height: 844 })
  await page.goto('/registro')
  await expect(page.getByText('203.0.113.77').first()).toBeVisible()
  await capturar(page, 'ajustes-registro-movil-claro')
})

test('capturas de Registro en oscuro', async ({ page }) => {
  await preparar(page, 'dark')
  await page.setViewportSize({ width: 1440, height: 900 })
  await page.goto('/registro')
  await expect(page.getByText('203.0.113.77').first()).toBeVisible()
  await capturar(page, 'ajustes-registro-escritorio-oscuro')
})

test('capturas del índice de Ajustes y cada tarjeta en escritorio y móvil', async ({ page }) => {
  test.setTimeout(180_000)
  await preparar(page)

  for (const ancho of [1440, 390]) {
    const sufijo = ancho > 820 ? 'escritorio-claro' : 'movil-claro'
    await page.setViewportSize(ancho > 820 ? { width: 1440, height: 900 } : { width: 390, height: 844 })
    await page.goto('/ajustes')
    await expect(page.getByRole('heading', { level: 2, name: 'Ajustes', exact: true })).toBeVisible()
    await capturar(page, `ajustes-indice-${sufijo}`)

    for (const s of SUBRUTAS) {
      await page.goto(`/ajustes/${s.ruta}`)
      await expect(page.getByRole('heading', { level: 2, name: s.titulo, exact: true })).toBeVisible()
      await page.waitForLoadState('networkidle')
      await capturar(page, `ajustes-${s.nombre}-${sufijo}`)
    }
  }
})

test('captura del índice de Ajustes en oscuro', async ({ page }) => {
  await preparar(page, 'dark')
  await page.setViewportSize({ width: 1440, height: 900 })
  await page.goto('/ajustes/mikrotik')
  await expect(page.getByRole('heading', { level: 2, name: 'MikroTik — cuarentena, reglas y listas' })).toBeVisible()
  await page.waitForLoadState('networkidle')
  await capturar(page, 'ajustes-mikrotik-escritorio-oscuro')
})

test('captura de editar un usuario con caducidad vigente: salen los días que le quedan', async ({ page }) => {
  await preparar(page)
  // vence dentro de 14 días contando desde hoy en Ecuador: quedan 15
  const vence = new Date(Date.now() - 5 * 3_600_000 + 14 * 86_400_000).toISOString().slice(0, 10)
  const datos = cargarJson('ajustes-usuarios.json') as { usuarios: { user: string; vence?: string }[] }
  for (const u of datos.usuarios) if (u.user === 'operador') u.vence = vence
  await page.route('**/api/v1/usuarios', async (route) => {
    if (route.request().method() !== 'GET') return route.fallback()
    await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(datos) })
  })
  await page.setViewportSize({ width: 1440, height: 900 })
  await page.goto('/ajustes/usuarios')
  await page.getByRole('button', { name: 'Editar: operador' }).click()
  await expect(page.getByLabel('Vigencia (días, contando hoy)')).toHaveValue('15')
  await capturar(page, 'ajustes-usuarios-modal-vigencia-activa', false)
})

test('capturas de los modales de Ajustes: formulario, confirmar, reglas RouterOS y aviso', async ({ page }) => {
  test.setTimeout(120_000)
  await preparar(page)
  await page.setViewportSize({ width: 1440, height: 900 })

  // formulario: alta de usuario
  await page.goto('/ajustes/usuarios')
  await expect(page.getByText('Lucía Lectura')).toBeVisible()
  await page.getByRole('button', { name: 'Nuevo usuario' }).click()
  await expect(page.getByRole('dialog')).toBeVisible()
  await capturar(page, 'ajustes-usuarios-modal-alta', false)
  await page.keyboard.press('Escape')
  await expect(page.getByRole('dialog')).toBeHidden()

  // editar una cuenta vencida: la fecha, «Quitar la caducidad» y días nuevos
  await page.getByRole('button', { name: 'Editar: lectura1' }).click()
  await expect(page.getByText(/Venció el 15\/01\/2020/).last()).toBeVisible()
  await page.getByLabel('Vigencia (días, contando hoy)').scrollIntoViewIfNeeded()
  await capturar(page, 'ajustes-usuarios-modal-vigencia', false)
  await page.keyboard.press('Escape')
  await expect(page.getByRole('dialog')).toBeHidden()

  // confirmar destructivo: eliminar usuario
  await page.getByRole('button', { name: 'Eliminar: lectura1' }).click()
  await expect(page.getByRole('dialog')).toBeVisible()
  await expect(page.getByText(/lectura1 dejará de poder entrar/)).toBeVisible()
  await capturar(page, 'ajustes-usuarios-confirmar-eliminar', false)
  await page.keyboard.press('Escape')

  // claves de los feeds: cambiar (ventana con el campo) y eliminar (confirmación)
  await page.goto('/ajustes/feeds')
  await expect(page.getByRole('heading', { level: 2, name: 'Feeds y reputación', exact: true })).toBeVisible()
  await page.locator('#feed-aidb').getByRole('button', { name: 'Cambiar' }).click()
  await expect(page.getByRole('dialog').getByLabel('Clave de AbuseIPDB')).toBeVisible()
  await capturar(page, 'ajustes-feeds-modal-cambiar', false)
  await page.keyboard.press('Escape')
  await expect(page.getByRole('dialog')).toBeHidden()
  await page.locator('#feed-aidb').getByRole('button', { name: 'Eliminar' }).click()
  await expect(page.getByRole('dialog').getByText(/Consultar IP dejará de funcionar/)).toBeVisible()
  await capturar(page, 'ajustes-feeds-confirmar-eliminar', false)
  await page.keyboard.press('Escape')
  await expect(page.getByRole('dialog')).toBeHidden()
  await page.goto('/ajustes/ia')
  await expect(page.getByRole('heading', { level: 2, name: 'IA', exact: true })).toBeVisible()
  await page.locator('#feed-groq').getByRole('button', { name: 'Cambiar modelo' }).click()
  await expect(page.getByRole('dialog').getByLabel(/Modelo \(4 disponibles/)).toHaveValue('llama-3.3-70b-versatile')
  await capturar(page, 'ajustes-feeds-modelo-groq', false)
  await page.keyboard.press('Escape')

  // Telegram: cambiar chat (ventana con Detectar / prueba) y eliminar el token
  await page.goto('/ajustes/telegram')
  await expect(page.getByRole('heading', { level: 2, name: 'Telegram', exact: true })).toBeVisible()
  await page.getByRole('button', { name: 'Cambiar chat' }).click()
  await expect(page.getByRole('dialog').getByLabel('Chat ID')).toHaveValue('-1001234567890')
  await capturar(page, 'ajustes-telegram-modal-chat', false)
  await page.keyboard.press('Escape')
  await expect(page.getByRole('dialog')).toBeHidden()
  await page.getByRole('button', { name: 'Cambiar token' }).click()
  await expect(page.getByRole('dialog').getByLabel('Token del bot')).toBeVisible()
  await capturar(page, 'ajustes-telegram-modal-token', false)
  await page.keyboard.press('Escape')
  await expect(page.getByRole('dialog')).toBeHidden()
  await page.getByRole('button', { name: 'Eliminar token' }).click()
  await expect(page.getByRole('dialog').getByText(/El Chat ID se conserva/)).toBeVisible()
  await capturar(page, 'ajustes-telegram-confirmar-eliminar', false)
  await page.keyboard.press('Escape')

  // reglas RouterOS en bloque monoespaciado con Copiar
  await page.goto('/ajustes/mikrotik')
  await expect(page.getByRole('heading', { level: 2, name: 'MikroTik — cuarentena, reglas y listas' })).toBeVisible()
  await page.getByRole('button', { name: 'Ver reglas' }).nth(1).click()
  await expect(page.getByRole('dialog')).toBeVisible()
  await expect(page.getByRole('dialog').getByText(/Tope de SYN por segundo/)).toBeVisible()
  await capturar(page, 'ajustes-mikrotik-modal-reglas', false)
  await page.keyboard.press('Escape')

  // aviso: resultado de quitar una IP de confianza
  await page.route('**/api/v1/ajustes/confianza', async (route) => {
    if (route.request().method() !== 'DELETE') return route.fallback()
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ ok: true, mensaje: 'Quitada 198.51.100.20 de las IPs de confianza.' }),
    })
  })
  await page.goto('/ajustes/confianza')
  await expect(page.getByText('198.51.100.20').first()).toBeVisible()
  await page.getByRole('button', { name: 'Quitar: 198.51.100.20' }).click()
  await expect(page.getByRole('dialog')).toBeVisible()
  await capturar(page, 'ajustes-confianza-confirmar-quitar', false)
  await page.getByRole('dialog').getByRole('button', { name: /^Quitar/ }).click()
  await expect(page.getByText('Quitada 198.51.100.20 de las IPs de confianza.')).toBeVisible()
  await capturar(page, 'ajustes-confianza-aviso', false)
})

test('capturas de Documentación en escritorio, móvil y guía completa', async ({ page }) => {
  await preparar(page)
  await page.setViewportSize({ width: 1440, height: 900 })
  await page.goto('/documentacion')
  await expect(page.getByRole('heading', { level: 2, name: 'Cómo moverse por el panel' })).toBeVisible()
  await capturar(page, 'ajustes-documentacion-escritorio-claro', false)

  await page.goto('/documentacion?p=reglas')
  await expect(
    page.getByRole('heading', { level: 2, name: 'De dónde saca Suricata para confirmar (reglas) y cómo se actualiza' }),
  ).toBeVisible()
  await capturar(page, 'ajustes-documentacion-reglas-escritorio-claro', false)

  await page.setViewportSize({ width: 390, height: 844 })
  await page.goto('/documentacion?p=colores-de-gravedad')
  await expect(page.getByRole('heading', { level: 2, name: 'Colores de gravedad' })).toBeVisible()
  await capturar(page, 'ajustes-documentacion-movil-claro', false)
})
