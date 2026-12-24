// Capturas de lo que traía la interfaz anterior y faltaba en la nueva (encargo F3-H): salud del sensor,
// quitado masivo con avance, «En el router», Tus IPs públicas, atacantes por punto, ficha y operaciones
// de un punto, menú de usuario con el aviso de versión, «Usar mi IP» y la retención de Eventos.
import { expect, test, type Page } from '@playwright/test'
import { cargarJson, capturar, mockApi, ponerTema, type RutaSimulada } from './ayudas'

const sesionBase = cargarJson('sesion.json') as Record<string, unknown>
const cuarentenaBase = cargarJson('proteccion-cuarentena.json') as Record<string, unknown>
const historicoBase = cargarJson('lectura-historico.json') as Record<string, unknown>
const reputacionBase = cargarJson('proteccion-reputacion.json') as Record<string, unknown>
const mikrotikBase = cargarJson('ajustes-mikrotik.json') as Record<string, unknown>
const mikrotikEstado = cargarJson('ajustes-mikrotik-estado.json')
const confianzaData = cargarJson('ajustes-confianza.json')
const fichaBase = cargarJson('puntos-ficha.json') as { ok: boolean; punto: Record<string, Record<string, unknown>> }
const comandosBase = cargarJson('puntos-comandos.json') as Record<string, unknown>
const huellaData = cargarJson('puntos-huella.json') as { texto: string }
const eventosBase = cargarJson('lectura-eventos.json') as Record<string, unknown>

const OP_FALLO = '33333333-3333-4333-8333-333333333333'
const OP_CLAVE = '44444444-4444-4444-8444-444444444444'
const OP_NUEVA = '55555555-5555-4555-8555-555555555555'

const sesionCompleta = {
  ...sesionBase,
  rol: 'admin',
  ip: '198.51.100.25',
  permisos: [
    ...(Array.isArray(sesionBase.permisos) ? sesionBase.permisos : []),
    'cuarentena.enviar',
    'cuarentena.masivo',
    'ajustes.mikrotik',
    'ajustes.confianza',
    'ajustes.publicas',
    'ajustes.actualizar',
    'puntos.atacantes',
    'puntos.api',
    'puntos.vpn_ver',
    'puntos.vpn_regenerar',
    'puntos.logs',
  ],
}

async function montar(page: Page, rutas: RutaSimulada[]) {
  await mockApi(page, {
    autenticado: true,
    rutas: [
      // el aviso de versión nueva del menú de usuario (solo administrador)
      {
        patron: '/api/v1/actualizacion',
        cuerpo: {
          ok: true,
          avance: {},
          busqueda: { disponible: true, objetivo: 'a'.repeat(40), instalada: '0.1.19', n: 3, mejoras: [] },
        },
      },
      ...rutas,
    ],
  })
  await page.route('**/api/v1/sesion**', async (route) => {
    if (route.request().method() !== 'GET') return route.fallback()
    await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(sesionCompleta) })
  })
}

test('Cuarentena: salud del sensor, «Falta configurar la conexión» y quitado IP por IP', async ({ page }) => {
  const cuarentena = {
    ...cuarentenaBase,
    listos: [],
    estado_envio: 'falta_conexion',
    refresco_s: 300,
    sensor: {
      nivel: 'warn',
      titulo: 'Punto Norte: tráfico bajo, el espejo llega a ratos',
      suricata: true,
      tzsp_mode: true,
      tzsp: true,
      ifaces: ['tzsp0'],
      pps: 0.4,
      drop_ratio: 0.031,
      reporte_edad: 240,
      ts: Math.floor(Date.now() / 1000) - 25,
    },
    enviados: {
      ...(cuarentenaBase.enviados as Record<string, unknown>),
      'p002|192.0.2.98': { cuando: 1734955100, por: 'operador', lista: 'suricata-botnet' },
    },
  }
  let llamadas = 0
  await montar(page, [
    { patron: '/api/v1/cuarentena/ficha', cuerpo: cargarJson('proteccion-cuarentena-ficha.json') },
    { patron: '/api/v1/cuarentena', cuerpo: cuarentena },
  ])
  // la segunda IP falla: se ve el ✗ con el motivo y el resto sigue
  await page.route('**/api/v1/cuarentena/ips', async (route) => {
    if (route.request().method() !== 'DELETE') return route.fallback()
    llamadas += 1
    const ip = (JSON.parse(route.request().postData() || '{}') as { ips: string[] }).ips[0]
    const ok = llamadas === 1
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ ok: true, resultados: [{ ip, ok, error: ok ? '' : 'el router no responde' }] }),
    })
  })

  await ponerTema(page, 'light')
  await page.setViewportSize({ width: 1440, height: 900 })
  await page.goto('/cuarentena')
  await expect(page.getByText('Punto Norte: tráfico bajo, el espejo llega a ratos')).toBeVisible()
  await expect(page.getByRole('alert')).toContainText('Falta configurar la conexión.')
  await capturar(page, 'huecos-cuarentena-salud-falta-conexion')

  await page.getByRole('checkbox', { name: 'Seleccionar todas' }).check()
  await page.getByRole('button', { name: /Quitar seleccionados \(2\)/ }).click()
  await expect(page.getByText(/Se sacarán del MikroTik 2 IP/)).toBeVisible()
  await capturar(page, 'huecos-cuarentena-quitado-confirmar', false)
  await page.getByRole('button', { name: 'Quitar 2' }).click()
  await expect(page.getByText('el router no responde', { exact: true })).toBeVisible()
  await capturar(page, 'huecos-cuarentena-quitado-avance', false)
})

test('Histórico: «En el router» y qué es cada feed', async ({ page }) => {
  const atacantes = (historicoBase.atacantes as Record<string, unknown>[]) ?? []
  const historico = {
    ...historicoBase,
    atacantes: atacantes.map((a, i) => ({
      ...a,
      puntos: i === 0 ? [{ pid: 'p001', alertas: 9 }, { pid: 'p002', alertas: 2 }] : [{ pid: 'p002', alertas: 4 }],
      en_router:
        i === 0
          ? { estado: 'en_router', ts: Math.floor(Date.now() / 1000) - 600, hasta: Math.floor(Date.now() / 1000) + 80000, en: 1, va: 2 }
          : i === 1
            ? { estado: 'pendiente' }
            : { estado: 'no_va' },
    })),
    cortar: {
      activos: 1,
      auto: 1,
      lista: 'suricata-atacantes',
      min_alertas: 20,
      min_destinos: 3,
      feeds: [
        { id: 'cins', nombre: 'CINS Army', que: 'IPs que la red de sensores de CINS (Sentinel IPS) ha visto atacando', url: 'https://cinsscore.com/', ips: 15000, bajada: Math.floor(Date.now() / 1000) - 7200, contexto: false },
        { id: 'tor-exit', nombre: 'Salida de Tor', que: 'salidas de la red Tor: es contexto, no prueba de ataque', url: 'https://check.torproject.org/', ips: 1200, bajada: null, contexto: true },
      ],
    },
  }
  await montar(page, [
    { patron: '/api/v1/historico', cuerpo: historico },
    { patron: '/api/v1/duenos', cuerpo: { ok: true, duenos: {} } },
  ])
  await ponerTema(page, 'light')
  await page.setViewportSize({ width: 1440, height: 900 })
  await page.goto('/historico')
  await expect(page.getByText('En el router', { exact: true }).first()).toBeVisible()
  await capturar(page, 'huecos-historico-en-el-router')
})

test('Consultar IP: Tus IPs públicas con candidatos, qué toca hacer e historial de listas negras', async ({ page }) => {
  const reputacion = {
    ...reputacionBase,
    dnsbl: {
      ...(reputacionBase.dnsbl as Record<string, unknown>),
      '198.51.100.0/24': {
        ts: 1734958000,
        n_listadas: 1,
        n_pbl: 3,
        ips: { '198.51.100.20': { listas: ['Lista de ejemplo'] } },
        eventos: [
          { ts: 1734700000, ip: '198.51.100.21', ev: 'entra', lista: 'Otra lista' },
          { ts: 1734800000, ip: '198.51.100.21', ev: 'sale', lista: 'Otra lista', estuvo: 100000 },
          { ts: 1734900000, ip: '198.51.100.20', ev: 'entra', lista: 'Lista de ejemplo' },
        ],
      },
    },
    analisis: {
      '198.51.100.0/24': {
        con_categorias: true,
        causantes: [
          { clave: 'p001|10.20.0.15', ip: '10.20.0.15', motivos: ['42 alertas por 25/tcp', '3 de spam'], riesgo: 64, en_cuarentena: false },
          { clave: 'p001|10.20.0.31', ip: '10.20.0.31', motivos: ['8 alertas por 587/tcp'], riesgo: 20, en_cuarentena: true },
        ],
        listado: {
          solo_infra: false,
          por_que: 'correo saliente',
          culpables: [
            { clave: 'p001|10.20.0.15', ip: '10.20.0.15', motivos: ['42 alertas por 25/tcp'], riesgo: 64, en_cuarentena: false },
          ],
        },
        salida: {
          estado: 'espera',
          titulo: 'Todavía no conviene pedir la salida',
          detalle: 'Lleva 2 día(s) sin abuso saliente y hacen falta 7.',
          tendencia: { pico: 4, hoy: 1, desde_pico: 3 },
          listas: [{ nombre: 'Lista de ejemplo', politica: 'hay que pedirla', url: 'https://example.org/', nota: 'Pide el texto del formulario y que el abuso haya parado.' }],
          expediente: '',
          plan: {
            dias: 7,
            filas: [
              { n: 1, puerto: '25/tcp', que_es: 'correo saliente (SMTP)', alertas: 420, peso: 81, motivo: '' },
              { n: 2, puerto: '587/tcp', que_es: 'correo saliente (envío autenticado)', alertas: 98, peso: 19, motivo: '' },
            ],
            ia: null,
            reglas: '/ip firewall filter add chain=forward src-address-list=clientes-otros protocol=tcp dst-port=25 action=drop',
            limpio: 2,
          },
        },
      },
    },
  }
  await montar(page, [
    { patron: '/api/v1/reputacion', cuerpo: reputacion },
    { patron: '/api/v1/redes-publicas/estado', cuerpo: { ok: true, revisando: [] } },
    { patron: '/api/v1/redes-publicas', cuerpo: { ok: true, redes: {}, origen: {} } },
  ])
  await ponerTema(page, 'light')
  await page.setViewportSize({ width: 1440, height: 900 })
  await page.goto('/reputacion')
  await expect(page.getByText(/Quién lo está causando \(2\)/)).toBeVisible()
  await page.getByText(/Historial de listas negras/).click()
  await capturar(page, 'huecos-reputacion-publicas')
})

test('Ajustes: atacantes de internet por punto, blocklist.rsc del punto elegido y «Usar mi IP»', async ({ page }) => {
  await montar(page, [
    { patron: '/api/v1/ajustes/mikrotik/reglas/estado', cuerpo: mikrotikEstado },
    {
      patron: '/api/v1/ajustes/mikrotik',
      metodo: 'GET',
      cuerpo: {
        ...mikrotikBase,
        atacantes_lista: 'suricata-atacantes',
        atacantes_puntos: [
          { id: 'p001', nombre: 'Punto Norte', modo: 'auto', api: 'lista', en_router: 124 },
          { id: 'p002', nombre: 'Punto Sur', modo: '', api: 'falta_clave', en_router: 0 },
        ],
      },
    },
    { patron: '/api/v1/ajustes/confianza', cuerpo: confianzaData },
  ])
  await ponerTema(page, 'light')
  await page.setViewportSize({ width: 1440, height: 900 })
  await page.goto('/ajustes/mikrotik')
  await expect(page.getByText('Atacantes de internet por punto', { exact: true }).first()).toBeVisible()
  await expect(page.getByLabel('Punto de blocklist.rsc')).toBeVisible()
  await capturar(page, 'huecos-ajustes-mikrotik-atacantes')

  await page.goto('/ajustes/confianza')
  await expect(page.getByRole('button', { name: 'Usar mi IP' })).toBeVisible()
  await page.getByRole('button', { name: 'Usar mi IP' }).click()
  await capturar(page, 'huecos-ajustes-confianza-usar-mi-ip')
})

test('Puntos: recomendaciones, origen de la VPN, revisar la huella y operaciones', async ({ page }) => {
  const punto = fichaBase.punto
  const ficha = {
    ...fichaBase,
    punto: {
      ...punto,
      vpn: { ...punto.vpn, origen: { fijo: null, orden: 'ids-orq punto ajustar p001 --origen-ip 198.51.100.10' } },
      api: {
        ...punto.api,
        tls: true,
        huella_fijada: true,
        huella: { estado: 'automatica', fijada: huellaData.texto, quien: null, cuando: null },
      },
    },
  }
  const comandos = {
    ...comandosBase,
    recomendaciones: [
      'Punto p001 (Punto Norte): VPN al puerto 11941/tcp, túnel 10.99.1.0/24.',
      'Conecta el bloque de RouterOS 7; con RouterOS 6.49 usa el mismo bloque.',
      'Comprueba que el reloj del router está en hora: con el reloj atrasado rechaza el certificado del servidor.',
    ],
    avisos: [],
  }
  await montar(page, [
    { patron: `/api/v1/operaciones/${OP_FALLO}`, cuerpo: {
      orden: 'punto.crear', titulo: 'Crear punto', pid: 'p004', terminada: true, ok: false,
      mensaje: 'Suricata no arrancó: se deshizo el alta.',
      pasos: [{ nombre: 'Arrancar Suricata', estado: 'fallo', dur_s: 12.4 }],
      logs: ['suricata | <Error> - [ERRCODE: SC_ERR_AFP_CREATE(190)] - Couldn\'t init AF_PACKET socket', 'vpn | Initialization Sequence Completed'],
    } },
    { patron: `/api/v1/operaciones/${OP_CLAVE}`, cuerpo: {
      orden: 'punto.vpn.regenerar', titulo: 'Regenerar la clave de la VPN', pid: 'p001', terminada: true, ok: true,
      mensaje: 'Operación terminada.', clave_no_llego: true,
    } },
    { patron: `/api/v1/operaciones/${OP_NUEVA}`, cuerpo: {
      orden: 'punto.vpn.regenerar', titulo: 'Regenerar la clave de la VPN', pid: 'p001', terminada: true, ok: true,
      mensaje: 'Clave de la VPN regenerada.',
      credenciales: {
        usuario: 'p001-norte', clave: 'Ejemplo-Clave-VPN-01', clave_guardada: true,
        comandos: String(comandosBase.comandos ?? ''), recomendaciones: comandos.recomendaciones, avisos: [],
        orden_set: '/interface ovpn-client set [find name=ids-vpn] password=Ejemplo-Clave-VPN-01 verify-server-certificate=yes disabled=no\n',
        certificado_renovado: false,
      },
    } },
    { patron: '/api/v1/puntos/p001/regenerar', metodo: 'POST', estado: 202, cuerpo: { ok: true, op_id: OP_NUEVA } },
    { patron: '/api/v1/puntos/p001/comandos', cuerpo: comandos },
    { patron: '/api/v1/puntos/p001/huella', cuerpo: huellaData },
    { patron: '/api/v1/puntos/p001/logs', cuerpo: { ok: true, parte: 'vpn', lineas: [] } },
    { patron: '/api/v1/puntos/p001', metodo: 'GET', cuerpo: ficha },
  ])
  await ponerTema(page, 'light')
  await page.setViewportSize({ width: 1440, height: 900 })
  await page.goto('/puntos/p001')
  await expect(page.getByText('Origen de la VPN', { exact: true })).toBeVisible()
  await page.getByText('Recomendaciones antes de pegar', { exact: true }).click()
  await page.getByText('Revisar la huella', { exact: true }).click()
  await capturar(page, 'huecos-puntos-ficha')

  await page.goto(`/puntos/operaciones/${OP_FALLO}`)
  await page.getByText('Ver los últimos logs', { exact: true }).click()
  await capturar(page, 'huecos-puntos-operacion-logs')

  await page.goto(`/puntos/operaciones/${OP_CLAVE}`)
  await expect(page.getByText(/La clave no llegó al panel/).first()).toBeVisible()
  await capturar(page, 'huecos-puntos-operacion-clave-no-llego')
  await page.getByRole('button', { name: 'Regenerar la clave VPN' }).click()
  await expect(page.getByText('Si el router ya tiene la VPN', { exact: true })).toBeVisible()
  await capturar(page, 'huecos-puntos-operacion-regenerar')
})

test('Menú de usuario con el aviso de versión nueva y retención de Eventos', async ({ page }) => {
  await montar(page, [
    {
      patron: '/api/v1/eventos',
      cuerpo: {
        ...eventosBase,
        disponible_desde: [
          { pid: 'p001', desde: '2026-11-24T08:30:00-05:00' },
          { pid: 'p002', desde: null },
        ],
      },
    },
  ])
  await ponerTema(page, 'light')
  await page.setViewportSize({ width: 1440, height: 900 })
  await page.goto('/eventos')
  await expect(page.getByText(/Eventos disponibles desde/)).toBeVisible()
  await capturar(page, 'huecos-eventos-retencion')

  await page.getByRole('button', { name: 'Menú de usuario' }).click()
  await expect(page.getByRole('menuitem', { name: /Actualización disponible/ })).toBeVisible()
  await capturar(page, 'huecos-menu-usuario-actualizacion', false)
})
