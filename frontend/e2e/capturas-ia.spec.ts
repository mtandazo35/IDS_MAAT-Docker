import { expect, test, type Page } from '@playwright/test'
import { cargarJson, capturar, mockApi, ponerTema, type RutaSimulada } from './ayudas'

const sesionAdmin = cargarJson('ajustes-sesion.json') as Record<string, unknown>
const feedsBase = cargarJson('ajustes-feeds.json') as Record<string, unknown>
const conductaBase = cargarJson('lectura-conducta.json') as Record<string, unknown>
const dnsIdsBase = cargarJson('ajustes-dns-ids.json') as Record<string, unknown>

const feedsOperativo = {
  ...feedsBase,
  groq: {
    ...(feedsBase.groq as Record<string, unknown>),
    estado: 'valida',
    comprobada: '2026-12-23T09:30:05-05:00',
    modelo_estado: {
      ok: true,
      msg: 'El modelo responde en 640 ms',
      comprobado: '23/12 09:30',
    },
  },
}

const feedsFallo = {
  ...feedsBase,
  groq: {
    ...(feedsBase.groq as Record<string, unknown>),
    modelo: 'meta-llama/llama-prompt-guard-2-22m',
    estado: 'valida',
    comprobada: '2026-12-23T09:30:05-05:00',
    modelo_estado: {
      ok: false,
      msg: 'Ese modelo no es de chat',
      comprobado: '23/12 09:30',
    },
  },
}

const victimasBase = conductaBase.victimas_phishing as Array<Record<string, unknown>>
const conductaConIa = {
  ...conductaBase,
  victimas_phishing: [
    {
      ...victimasBase[0],
      dominios: [['telemetria-tv.example.com', 3]],
      ia: {
        'telemetria-tv.example.com': {
          veredicto: 'legitimo',
          motivo: 'Servicio de telemetría de televisor inteligente.',
          revisado: 1766518000,
          modelo: 'llama-3.3-70b-versatile',
        },
      },
    },
    {
      ...victimasBase[1],
      ia: {
        'banco-falso.test': {
          veredicto: 'malicioso',
          motivo: 'Suplanta portal bancario para robar credenciales.',
          revisado: 1766518000,
          modelo: 'llama-3.3-70b-versatile',
        },
      },
    },
    {
      ...victimasBase[2],
      ia: {
        'soporte-phish.test': {
          veredicto: 'dudoso',
          motivo: 'Dominio reciente sin reputación clara.',
          revisado: 1766518000,
          modelo: 'llama-3.3-70b-versatile',
        },
      },
    },
  ],
}

async function preparar(page: Page, feedsRespuesta: unknown) {
  const rutas: RutaSimulada[] = [
    { patron: '/api/v1/ajustes/feeds/groq/comprobar-modelo', metodo: 'POST', cuerpo: { ok: true, msg: 'El modelo responde en 640 ms', ms: 640 } },
    { patron: '/api/v1/ajustes/feeds', metodo: 'GET', cuerpo: feedsRespuesta },
    { patron: '/api/v1/conducta', metodo: 'GET', cuerpo: conductaConIa },
    { patron: '/api/v1/ajustes/dns-ids/nunca', metodo: 'POST', cuerpo: { ok: true } },
    {
      patron: '/api/v1/ajustes/dns-ids/revisar-ia',
      metodo: 'POST',
      cuerpo: {
        ok: true,
        dominio: 'telemetria-tv.example.com',
        veredicto: {
          veredicto: 'legitimo',
          motivo: 'Servicio legítimo de telemetría de Smart TV.',
          revisado: 1798041600,
          modelo: 'llama-3.3-70b-versatile',
        },
        en_listas: ['phishing'],
        nunca: false,
        msg: '',
      },
    },
    { patron: '/api/v1/ajustes/dns-ids', metodo: 'GET', cuerpo: dnsIdsBase },
  ]

  await mockApi(page, { autenticado: true, rutas })
  await page.route('**/api/v1/sesion**', async (route) => {
    if (route.request().method() !== 'GET') return route.fallback()
    await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(sesionAdmin) })
  })
  await ponerTema(page, 'light')
}

test('capturas IA en escritorio (1440x900) y móvil (390x844)', async ({ page }) => {
  test.setTimeout(120_000)

  for (const ancho of [1440, 390]) {
    const sufijo = ancho > 820 ? 'escritorio-claro' : 'movil-claro'
    await page.setViewportSize(ancho > 820 ? { width: 1440, height: 900 } : { width: 390, height: 844 })

    // 1. Tarjeta Groq con modelo operativo + modal de comprobar
    await preparar(page, feedsOperativo)
    await page.goto('/ajustes/ia')
    await expect(page.getByText('Modelo operativo · 640 ms')).toBeVisible()
    await page.locator('#feed-groq').scrollIntoViewIfNeeded()
    await capturar(page, `ia-groq-operativo-${sufijo}`)

    if (ancho > 820) {
      await page.getByRole('button', { name: 'Comprobar modelo' }).click()
      await expect(page.getByRole('dialog')).toBeVisible()
      await capturar(page, 'ia-groq-modal-comprobar', false)
      await page.getByRole('button', { name: 'Entendido' }).click()
      await expect(page.getByRole('dialog')).toBeHidden()
    }

    // 2. Tarjeta Groq con modelo que no responde
    await preparar(page, feedsFallo)
    await page.goto('/ajustes/ia')
    await expect(page.getByText(/No responde( \(comprobado [^)]+\))?: Ese modelo no es de chat/)).toBeVisible()
    await page.locator('#feed-groq').scrollIntoViewIfNeeded()
    await capturar(page, `ia-groq-error-${sufijo}`)

    // 3. Conducta con columna IA y modal de agregar a nunca
    await page.goto('/conducta?nodo=_todos')
    await expect(page.getByRole('heading', { name: 'Víctimas de phishing' })).toBeVisible()
    await expect(page.getByText('Parece legítimo')).toBeVisible()
    await page.locator('#victimas-phishing').scrollIntoViewIfNeeded()
    await capturar(page, `ia-conducta-${sufijo}`)

    if (ancho > 820) {
      await page.getByRole('button', { name: 'Agregar a nunca bloquear: telemetria-tv.example.com' }).click()
      await expect(page.getByRole('dialog')).toBeVisible()
      await capturar(page, 'ia-conducta-modal-nunca', false)
      await page.keyboard.press('Escape')
      await expect(page.getByRole('dialog')).toBeHidden()
    }

    // 4. DNS del IDS con tarjeta y modal de revisión IA
    await page.goto('/ajustes/ia')
    await expect(page.getByRole('heading', { name: 'Revisar un dominio con IA' })).toBeVisible()
    await page.getByRole('heading', { name: 'Revisar un dominio con IA' }).scrollIntoViewIfNeeded()
    await capturar(page, `ia-dns-ids-${sufijo}`)

    if (ancho > 820) {
      await page.getByLabel('Dominio a revisar con IA').fill('telemetria-tv.example.com')
      await page.getByRole('button', { name: 'Revisar' }).click()
      await expect(page.getByRole('dialog')).toBeVisible()
      await capturar(page, 'ia-dns-ids-modal-revision', false)
      await page.getByRole('button', { name: 'Cerrar' }).first().click()
      await expect(page.getByRole('dialog')).toBeHidden()
    }
  }
})

// Reparto entre todas las IAs (el user, 2026-12-26): cada IA con su ficha en Ajustes → IA.
const proveedoresIa = [
  { id: 'groq', proveedor: 'groq', nombre: 'Groq', consola: 'https://console.groq.com/', claves: 'https://console.groq.com/keys', aviso: 'La cuenta gratuita da 100 peticiones al día con algunos modelos.', url_libre: false, preferible: false, cuota_defecto: 90 },
  { id: 'opencode', proveedor: 'opencode', nombre: 'OpenCode', consola: 'https://opencode.ai/console', claves: 'https://opencode.ai/console', aviso: 'Desde el panel solo sirven los modelos de pago por uso (saldo en opencode.ai): los gratis solo funcionan dentro de su aplicación y la suscripción Go solo sirve para agentes de programación.', url_libre: false, preferible: false, cuota_defecto: 45 },
  { id: 'openrouter', proveedor: 'openrouter', nombre: 'OpenRouter', consola: 'https://openrouter.ai/', claves: 'https://openrouter.ai/keys', aviso: 'Los modelos «:free» dan 50 peticiones al día (1.000 con 10 créditos comprados).', url_libre: false, preferible: false, cuota_defecto: 45 },
  { id: 'ollama', proveedor: 'otro', nombre: 'Ollama (tu red)', consola: '', claves: '', aviso: 'Un Ollama de tu red: su URL va por http con la IP privada de la máquina (http://10.0.0.5:11434/v1) y cualquier palabra como clave.', url_libre: true, preferible: true, cuota_defecto: 1000 },
  { id: 'otro', proveedor: 'otro', nombre: 'Otro (compatible con OpenAI)', consola: '', claves: '', aviso: 'Cualquier servicio con la API de OpenAI: escribe su URL base (https://…/v1).', url_libre: true, preferible: true, cuota_defecto: 90 },
]
const fichaBase = {
  url: '', tiene_clave: false, modelo: '', modelo_estado: null, estado: null, comprobada: null, gastadas: 0,
  atendidas: 0, activa: true, preferida: false, util: false, en_reparto: false, pausa_hasta: null,
}
const feedsConIa = {
  ...feedsOperativo,
  ia: {
    proveedores: proveedoresIa,
    orden: ['opencode', 'groq'],
    ias: [
      {
        ...fichaBase, id: 'groq', proveedor: 'groq', nombre: 'Groq', tiene_clave: true, modelo: 'openai/gpt-oss-20b',
        modelo_estado: { ok: true, msg: 'El modelo responde en 640 ms', comprobado: null }, estado: 'valida',
        comprobada: '2026-12-26T17:30:00-05:00', cuota: 90, gastadas: 90, atendidas: 84, util: true, en_reparto: true,
        pausa_hasta: '2026-12-26T18:05:00-05:00',
      },
      {
        ...fichaBase, id: 'opencode', proveedor: 'opencode', nombre: 'OpenCode', tiene_clave: true,
        modelo: 'modelo-de-pago', modelo_estado: { ok: true, msg: 'El modelo responde en 910 ms', comprobado: null },
        estado: 'valida', comprobada: '2026-12-26T17:31:00-05:00', cuota: 45, gastadas: 7, atendidas: 7,
        util: true, en_reparto: true,
      },
      { ...fichaBase, id: 'openrouter', proveedor: 'openrouter', nombre: 'OpenRouter', cuota: 45, activa: false },
      { ...fichaBase, id: 'ollama', proveedor: 'otro', nombre: 'Ollama (tu red)', cuota: 1000 },
      { ...fichaBase, id: 'otro', proveedor: 'otro', nombre: 'Otro (compatible con OpenAI)', cuota: 90 },
    ],
  },
}

test('capturas del apartado IA con el reparto entre todas las IAs', async ({ page }) => {
  test.setTimeout(120_000)
  for (const [ancho, tema] of [[1440, 'light'], [1440, 'dark'], [390, 'light']] as const) {
    const sufijo = `${ancho > 820 ? 'escritorio' : 'movil'}-${tema === 'dark' ? 'oscuro' : 'claro'}`
    await page.setViewportSize(ancho > 820 ? { width: 1440, height: 900 } : { width: 390, height: 844 })
    await preparar(page, feedsConIa)
    await ponerTema(page, tema)
    await page.goto('/ajustes/ia')
    await expect(page.getByRole('heading', { name: 'IAs soportadas' })).toBeVisible()
    await expect(page.getByText('Orden ahora: OpenCode → Groq')).toBeVisible()
    await capturar(page, `ia-reparto-${sufijo}`)
    await page.locator('[data-prueba="ia-soportada-ollama"]').scrollIntoViewIfNeeded()
    await expect(page.locator('[data-prueba="ia-soportada-ollama"]').getByText('Falta la URL')).toBeVisible()
    await capturar(page, `ia-soportadas-${sufijo}`)
    if (ancho > 820 && tema === 'light') {
      await page.locator('[data-prueba="ia-soportada-openrouter"]').getByRole('button', { name: /Agregar clave/ }).click()
      await expect(page.getByRole('dialog')).toBeVisible()
      await capturar(page, 'ia-reparto-modal-clave', false)
      await page.keyboard.press('Escape')
      await expect(page.getByRole('dialog')).toBeHidden()
    }
  }
})

// Una IA con error de cuenta (402 sin saldo) sale del reparto hasta que se arregle o se reintente sola.
test('capturas del reparto con una IA fuera por error de cuenta', async ({ page }) => {
  const conAveria = {
    ...feedsConIa,
    ia: {
      ...feedsConIa.ia,
      orden: ['groq'],
      ias: feedsConIa.ia.ias.map((f) =>
        f.id === 'opencode'
          ? {
              ...f, en_reparto: false,
              averia: {
                motivo: 'Ese modelo se cobra del saldo de OpenCode (pago por uso) y la cuenta no tiene saldo: recárgalo en opencode.ai (la suscripción Go no sirve para el panel)',
                codigo: 402, hasta: '2026-12-26T23:40:00-05:00',
              },
            }
          : f,
      ),
    },
  }
  for (const [ancho, tema] of [[1440, 'light'], [1440, 'dark']] as const) {
    await page.setViewportSize({ width: ancho, height: 900 })
    await preparar(page, conAveria)
    await ponerTema(page, tema)
    await page.goto('/ajustes/ia')
    const opencode = page.locator('[data-prueba="ia-soportada-opencode"]')
    await expect(opencode.getByText('Fuera del reparto por error')).toBeVisible()
    await expect(page.locator('[data-prueba="ia-averia-opencode"]')).toContainText('se reintenta a las')
    await capturar(page, `ia-reparto-averia-${tema === 'dark' ? 'oscuro' : 'claro'}`)
  }
})
