import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { RutasAplicacion } from '../rutas/Router'

function crearRespuesta(datos: unknown, status = 200) {
  return new Response(JSON.stringify(datos), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

const sesionEjemplo = {
  usuario: 'operador',
  nombre: 'Carlos Operador',
  rol: 'admin',
  permisos: ['resumen.historico', 'puntos.atacantes'],
  puntos: [{ id: 'p001', nombre: 'Punto Norte' }],
  puede_todos: true,
  nodo_inicial: 'p001',
  sin_puntos: false,
  inicio: '/',
  empresa: { nombre: 'Empresa Ejemplo', tiene_logo: false },
  version: '2.0.0',
}

const historicoEjemplo = {
  ok: true,
  dias: 7,
  serie: [
    ['2026-12-21', {}],
    ['2026-12-22', { sal: 120, ruido: 10, cpes_n: 4, cats: { Escaneo: 80 }, puertos: { '23': 80 } }],
    ['2026-12-23', { sal: 90, ruido: 5, cpes_n: 3, hueco: true, cats: { Escaneo: 60 }, puertos: { '23': 60 } }],
  ],
  acciones: {},
  hay: true,
  hoy: '2026-12-23',
  tendencia_detalle: 'Comparación entre periodos completos.',
  con_datos: [
    ['2026-12-22', { sal: 120 }],
    ['2026-12-23', { sal: 90 }],
  ],
  media_actual: 120,
  media_anterior: 100,
  dias_completos_actual: 1,
  dias_completos_anterior: 1,
  incompletos: 1,
  total: 210,
  ruido: 15,
  cpes_pico: 4,
  enviados: 2,
  liberados: 1,
  atacantes: [
    {
      ip: '203.0.113.45',
      pais: 'DE',
      fuente: 'cins',
      fuentes: ['cins'],
      firma: 'ET SCAN SSH',
      puertos: ['22'],
      alertas: 55,
      destinos: 6,
      ultima: 1766518200,
    },
  ],
}

describe('Historico', () => {
  afterEach(() => {
    vi.restoreAllMocks()
  })

  it('muestra KPIs, serie, atacantes y permite enviar al MikroTik', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = typeof input === 'string' ? input : input.toString()
      if (url.startsWith('/api/v1/sesion')) return Promise.resolve(crearRespuesta(sesionEjemplo))
      if (url.startsWith('/api/v1/historico')) return Promise.resolve(crearRespuesta(historicoEjemplo))
      if (url.startsWith('/api/v1/duenos')) return Promise.resolve(crearRespuesta({ ok: true, duenos: {} }))
      if (url.startsWith('/api/v1/atacantes/enviar') && init?.method === 'POST') {
        return Promise.resolve(crearRespuesta({ ok: true, mensaje: 'Enviados al MikroTik.' }))
      }
      return Promise.resolve(crearRespuesta({ ok: true }))
    })

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/historico']}>
          <RutasAplicacion />
        </MemoryRouter>
      </QueryClientProvider>,
    )

    await waitFor(() => {
      expect(screen.getByText('210')).toBeInTheDocument()
    })

    expect(screen.getByText('Día sin medir')).toBeInTheDocument()
    expect(screen.getByRole('cell', { name: '21/12: sin datos' })).toBeInTheDocument()
    expect(screen.getByText('203.0.113.45')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: /Enviar al MikroTik ahora/i }))
    await waitFor(() => {
      expect(screen.getByRole('dialog')).toBeInTheDocument()
    })

    fireEvent.click(screen.getByRole('button', { name: 'Enviar ahora' }))
    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledWith(
        expect.stringContaining('/api/v1/atacantes/enviar'),
        expect.objectContaining({ method: 'POST' }),
      )
    })
  })

  it('columna «En el router» y qué es cada feed de la tabla', async () => {
    const conRouter = {
      ...historicoEjemplo,
      atacantes: [
        { ...historicoEjemplo.atacantes[0], puntos: [{ pid: 'p003', alertas: 9 }, { pid: 'p004', alertas: 2 }], en_router: { estado: 'en_router', ts: 1766518200, hasta: 1766604600, en: 1, va: 2 } },
        { ip: '198.51.100.9', pais: 'US', fuente: '', alertas: 25, destinos: 3, en_router: { estado: 'pendiente' } },
      ],
      cortar: {
        activos: 1,
        auto: 1,
        lista: 'suricata-atacantes',
        min_alertas: 20,
        min_destinos: 3,
        feeds: [
          { id: 'cins', nombre: 'CINS Army', que: 'IPs que la red de sensores de CINS ha visto atacando', url: 'https://cinsscore.com/', ips: 15000, bajada: null, contexto: false },
        ],
      },
    }
    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = typeof input === 'string' ? input : input.toString()
      if (url.startsWith('/api/v1/sesion')) return Promise.resolve(crearRespuesta(sesionEjemplo))
      if (url.startsWith('/api/v1/historico')) return Promise.resolve(crearRespuesta(conRouter))
      return Promise.resolve(crearRespuesta({ ok: true, duenos: {} }))
    })
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/historico']}>
          <RutasAplicacion />
        </MemoryRouter>
      </QueryClientProvider>,
    )
    expect(await screen.findByText('En el router')).toBeInTheDocument()
    expect(screen.getByText('pendiente')).toBeInTheDocument()
    expect(screen.getByText('Cliente')).toBeInTheDocument()
    expect(screen.getByText('p003')).toBeInTheDocument()
    expect(screen.getByText('+1')).toBeInTheDocument()
    expect(screen.getByText(/\(1\/2\)/)).toBeInTheDocument()
    const leyenda = screen.getByRole('list', { name: 'Qué es cada feed de la tabla' })
    expect(leyenda).toHaveTextContent('CINS Army: IPs que la red de sensores de CINS ha visto atacando')
    expect(leyenda).toHaveTextContent('15.000 IPs en su lista')
    expect(leyenda).toHaveTextContent('ninguno')
    expect(screen.getByText(/El panel las manda solo cada 15 min a 1 punto/)).toBeInTheDocument()
  })
})
