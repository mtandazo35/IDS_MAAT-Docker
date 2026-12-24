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
    await page.goto('/ajustes/feeds')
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
    await page.goto('/ajustes/feeds')
    await expect(page.getByText('No responde: Ese modelo no es de chat')).toBeVisible()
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
    await page.goto('/ajustes/dns-ids')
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
