import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { describe, expect, it, vi } from 'vitest'
import { RutasAplicacion } from '../rutas/Router'

function crearRespuesta(datos: unknown, status = 200) {
  return new Response(JSON.stringify(datos), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

const sesionEjemplo = {
  usuario: 'admin',
  nombre: 'Administrador',
  rol: 'admin',
  permisos: [
    'cuarentena.ver',
    'cuarentena.enviar',
    'cuarentena.dns',
    'cuarentena.graduada',
    'cuarentena.masivo',
    'cuarentena.destinos',
    'cuarentena.confianza',
  ],
  puntos: [{ id: 'p001', nombre: 'Punto Norte' }],
  puede_todos: true,
  nodo_inicial: 'p001',
  sin_puntos: false,
  inicio: '/',
  empresa: { nombre: 'Empresa Ejemplo', tiene_logo: false },
  version: '2.0.0',
}

const cuarentenaEjemplo = {
  ok: true,
  datos: {
    generado: Math.floor(Date.now() / 1000) - 120,
    ventana_min: 1440,
    umbral_dns: 3,
    candidatos: [
      {
        ip: '192.0.2.15',
        router: 'p001',
        riesgo: 88,
        banda: 'ALTO',
        confianza: 'alta',
        n_evidencias: 3,
        evidencias: ['2 firmas CnC', 'destino en Feodo'],
        firma: 'ET MALWARE Mirai Botnet CnC',
        destinos: 2,
        puertos: 1,
        total_alertas: 42,
      },
    ],
    dns_candidatos: [],
  },
  listos: ['p001'],
  enviados: {
    'p001|192.0.2.99': {
      cuando: 1734960000,
      por: 'operador',
      lista: 'suricata-botnet',
      motivo: { firma: 'ET TROJAN Generic CnC', tipo: 'infeccion' },
    },
  },
  enviados_dns: {},
  enviados_graduada: {},
  destinos: [
    {
      ip: '198.51.100.77',
      pais: 'DE',
      categoria: 'Botnet C2',
      fuente: 'feodo',
      cpes: 2,
      alertas: 15,
      enviado: false,
    },
  ],
  destinos_confianza: ['203.0.113.53'],
}

const fichaEjemplo = {
  ok: true,
  ip: 'p001|192.0.2.15',
  pid: 'p001',
  categoria: 'Infección CnC',
  candidato: {
    ip: '192.0.2.15',
    router: 'p001',
    riesgo: 88,
    banda: 'ALTO',
    confianza: 'alta',
    n_evidencias: 2,
    evidencias: ['2 firmas CnC', 'destino en Feodo'],
    total_alertas: 42,
    firmas_cnc: 2,
    destinos: 2,
    puertos: 1,
    pruebas: [
      {
        sid: 2027865,
        rev: 1,
        sig: 'ET MALWARE Mirai Botnet CnC',
        ts: 1734960000,
        dst: '198.51.100.77',
        dport: 4444,
      },
    ],
    reputacion: [
      {
        ip: '198.51.100.77',
        fuente: 'feodo',
        categoria: 'C2',
        vigente: true,
        fetched_valid: 1734950000,
        expira: 1735040000,
      },
    ],
  },
  enviado: null,
}

describe('Cuarentena', () => {
  it('muestra candidatos, enviados, destinos y abre ficha de evidencia', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = typeof input === 'string' ? input : input.toString()
      if (url.startsWith('/api/v1/sesion')) return Promise.resolve(crearRespuesta(sesionEjemplo))
      if (url.startsWith('/api/v1/cuarentena/ficha')) {
        return Promise.resolve(crearRespuesta(fichaEjemplo))
      }
      if (url.startsWith('/api/v1/cuarentena/ips') && init?.method === 'POST') {
        return Promise.resolve(crearRespuesta({ ok: true, mensaje: '192.0.2.15 enviado a suricata-botnet.' }))
      }
      if (url.startsWith('/api/v1/cuarentena')) {
        return Promise.resolve(crearRespuesta(cuarentenaEjemplo))
      }
      return Promise.resolve(crearRespuesta({ ok: false }, 404))
    })

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/cuarentena']}>
          <RutasAplicacion />
        </MemoryRouter>
      </QueryClientProvider>,
    )

    await waitFor(() => {
      expect(screen.getByText('192.0.2.15')).toBeInTheDocument()
    })

    expect(screen.getByText('Cuarentena y control de CPEs')).toBeInTheDocument()
    // Riesgo y Confianza son columnas separadas
    expect(screen.getAllByText('Riesgo').length).toBeGreaterThan(0)
    expect(screen.getAllByText('Confianza').length).toBeGreaterThan(0)
    expect(screen.getByText('192.0.2.99')).toBeInTheDocument()
    expect(screen.getByText('198.51.100.77')).toBeInTheDocument()
    expect(screen.getByText('203.0.113.53')).toBeInTheDocument()

    // Abrir ficha de evidencia
    fireEvent.click(screen.getByRole('button', { name: /Ver evidencia: 192\.0\.2\.15/i }))
    await waitFor(() => {
      expect(screen.getByText('Ficha de evidencia')).toBeInTheDocument()
    })
    expect(await screen.findByText(/Investigar \/ poner en cuarentena/i)).toBeInTheDocument()

    // Cerrar modal de ficha y probar enviar IP
    fireEvent.click(screen.getByRole('button', { name: 'Cerrar' }))
    fireEvent.click(screen.getByRole('button', { name: 'Enviar' }))
    await waitFor(() => {
      expect(screen.getByText('Enviar al MikroTik')).toBeInTheDocument()
    })
    const dialogBtns = screen.getAllByRole('button', { name: 'Enviar' })
    fireEvent.click(dialogBtns[dialogBtns.length - 1])

    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledWith(
        '/api/v1/cuarentena/ips',
        expect.objectContaining({ method: 'POST' }),
      )
    })
  })
})

describe('Cuarentena: lo que traía la página anterior', () => {
  function montar(datos: unknown, extra?: (url: string, init?: RequestInit) => Response | undefined) {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = typeof input === 'string' ? input : input.toString()
      const propia = extra?.(url, init)
      if (propia) return Promise.resolve(propia)
      if (url.startsWith('/api/v1/sesion')) return Promise.resolve(crearRespuesta(sesionEjemplo))
      if (url.startsWith('/api/v1/cuarentena')) return Promise.resolve(crearRespuesta(datos))
      return Promise.resolve(crearRespuesta({ ok: false }, 404))
    })
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/cuarentena']}>
          <RutasAplicacion />
        </MemoryRouter>
      </QueryClientProvider>,
    )
    return fetchSpy
  }

  it('enseña la salud del sensor y el aviso rojo «Falta configurar la conexión»', async () => {
    montar({
      ...cuarentenaEjemplo,
      listos: [],
      estado_envio: 'falta_conexion',
      refresco_s: 300,
      sensor: {
        nivel: 'warn',
        titulo: 'Sin tráfico: el espejo no llega',
        suricata: true,
        tzsp_mode: true,
        tzsp: false,
        pps: 0,
        drop_ratio: 0.05,
        reporte_edad: 900,
        ts: Math.floor(Date.now() / 1000) - 30,
      },
    })
    expect(await screen.findByText('Sin tráfico: el espejo no llega')).toBeInTheDocument()
    expect(screen.getByText('Receptor TZSP CAÍDO')).toBeInTheDocument()
    expect(screen.getByText('Pérdidas: 5,00 %')).toBeInTheDocument()
    expect(screen.getByText('Reporte: hace 15 min')).toBeInTheDocument()
    expect(screen.getByRole('alert')).toHaveTextContent('Falta configurar la conexión.')
    expect(screen.getByText('Falta configurar')).toBeInTheDocument()
  })

  it('el descarte real sostenido sale en rojo, con la edad del stats y la fecha de las reglas (issue #12)', async () => {
    const ahora = Math.floor(Date.now() / 1000)
    montar({
      ...cuarentenaEjemplo,
      estado_envio: 'activo',
      sensor: {
        nivel: 'down',
        titulo: 'Captura con pérdidas críticas: 6,00% de los paquetes en los últimos 5 min',
        suricata: true,
        drop_ratio: 0.061,
        descarte: { pct: 6.1, pct_ventana: 6, nivel: 'critico', aviso: 1, critico: 5, ventana: 300 },
        stats_edad: 420,
        reglas_ts: Date.UTC(2026, 11, 26, 8, 0, 0) / 1000,
        reglas_edad: 4 * 86400,
        ts: ahora - 10,
      },
    })
    expect(await screen.findByText('Pérdidas: 6,10 %')).toBeInTheDocument()
    expect(screen.getByText('Estadísticas: hace 7 min')).toBeInTheDocument()
    expect(screen.getByText('Reglas del 26/12/2026')).toBeInTheDocument()
  })

  it('lo que se pierde antes de la captura (receptor TZSP) sale en su propio chip', async () => {
    montar({
      ...cuarentenaEjemplo,
      estado_envio: 'activo',
      sensor: {
        nivel: 'warn',
        titulo: 'Espejo (antes de la captura) con pérdidas: 3,00% de los paquetes en los últimos 5 min',
        suricata: true,
        drop_ratio: 0,
        descarte: { pct: 0, pct_ventana: 0, nivel: 'ok' },
        descarte_tzsp: { pct: 3, pct_ventana: 3, nivel: 'aviso' },
        ts: Math.floor(Date.now() / 1000),
      },
    })
    expect(await screen.findByText('Antes de la captura: 3,00 %')).toBeInTheDocument()
    expect(screen.getByText('Pérdidas: 0,00 %')).toBeInTheDocument()
  })

  it('un sensor sin la medida del TZSP no enseña ese chip', async () => {
    montar({
      ...cuarentenaEjemplo,
      estado_envio: 'activo',
      sensor: { nivel: 'ok', titulo: 'Viendo tráfico', suricata: true, drop_ratio: 0, ts: Math.floor(Date.now() / 1000) },
    })
    expect(await screen.findByText('Pérdidas: 0,00 %')).toBeInTheDocument()
    expect(screen.queryByText(/Antes de la captura/)).not.toBeInTheDocument()
  })

  it('sin dato fiable del descarte dice N/D, no 0 %', async () => {
    montar({
      ...cuarentenaEjemplo,
      estado_envio: 'activo',
      sensor: { nivel: 'ok', titulo: 'Viendo tráfico', suricata: true, drop_ratio: null, ts: Math.floor(Date.now() / 1000) },
    })
    expect(await screen.findByText('Pérdidas: N/D')).toBeInTheDocument()
  })

  it('sin medición del sensor lo dice', async () => {
    montar({ ...cuarentenaEjemplo, sensor: null, estado_envio: 'activo' })
    expect(await screen.findByText(/aún sin medición/)).toBeInTheDocument()
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
  })

  it('«Seleccionar todas» y el quitado IP por IP con su avance', async () => {
    const datos = {
      ...cuarentenaEjemplo,
      estado_envio: 'activo',
      sensor: null,
      enviados: {
        'p001|192.0.2.99': { cuando: 1734960000, por: 'operador', lista: 'suricata-botnet' },
        'p001|192.0.2.98': { cuando: 1734960000, por: 'operador', lista: 'suricata-botnet' },
      },
    }
    const quitadas: string[] = []
    const fetchSpy = montar(datos, (url, init) => {
      if (url === '/api/v1/cuarentena/ips' && init?.method === 'DELETE') {
        const cuerpo = JSON.parse(String(init.body)) as { ips: string[] }
        quitadas.push(...cuerpo.ips)
        const ip = cuerpo.ips[0]
        return crearRespuesta({
          ok: true,
          resultados: [
            ip.endsWith('.98')
              ? { ip, ok: false, error: 'el router no responde' }
              : { ip, ok: true, error: '' },
          ],
        })
      }
      return undefined
    })
    fireEvent.click(await screen.findByRole('checkbox', { name: 'Seleccionar todas' }))
    fireEvent.click(screen.getByRole('button', { name: /Quitar seleccionados \(2\)/ }))
    expect(await screen.findByText(/Se sacarán del MikroTik 2 IP/)).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Quitar 2' }))
    expect(await screen.findByText(/el router no responde/)).toBeInTheDocument()
    await waitFor(() => expect(screen.getByRole('progressbar', { name: 'Avance del quitado' })).toHaveAttribute('aria-valuenow', '100'))
    // una por una: dos llamadas, cada una con su IP
    expect(quitadas).toEqual(['p001|192.0.2.99', 'p001|192.0.2.98'])
    expect(fetchSpy.mock.calls.filter(([, init]) => init?.method === 'DELETE')).toHaveLength(2)
    expect(screen.getByLabelText('ok')).toHaveTextContent('✓')
    expect(screen.getByLabelText('fallo')).toHaveTextContent('✗')
    expect(screen.getByText(/con error/)).toBeInTheDocument()
  })
})
