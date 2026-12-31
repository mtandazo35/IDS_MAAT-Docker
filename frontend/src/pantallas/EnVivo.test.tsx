import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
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
  permisos: ['resumen.ver', 'ajustes.ventana', 'resumen.historico'],
  puntos: [{ id: 'p001', nombre: 'Punto Norte' }],
  puede_todos: true,
  nodo_inicial: 'p001',
  sin_puntos: false,
  inicio: '/',
  empresa: { nombre: 'Empresa Ejemplo', tiene_logo: false },
  version: '2.0.0',
}

const resumenEjemplo = {
  ok: true,
  pendiente: false,
  version: 'v1',
  generado: '2026-12-23T15:00:00-05:00',
  ventana_min: 1440,
  punto: 'p001',
  nombre: 'Punto Norte',
  cobertura: 'últimas 24 horas',
  estado: { elegida: 1440, generada: 1440, pendiente: false, listos: 1, total: 1, v: 'v1' },
  ventana: 1440,
  resumen: {
    alertas: 125,
    origenes: 8,
    destinos: 14,
    ips_vistas: 420,
    ips_vistas_limite: false,
    puertos: 6,
    intervalos: [[999000, 15], [999001, 25]],
    intervalo_s: 1800,
    atacantes_puerto: [[['192.0.2.10', '', '23/TCP'], 45]],
    origenes_top: [[['192.0.2.10', '', ''], 45]],
    destinos_top: [[['198.51.100.20', '', '443/TCP', '+1', ''], 30]],
    atacantes_destino: {
      '198.51.100.20': { total: 3, top: [['192.0.2.55', '', 20], ['192.0.2.56', '', 7], ['192.0.2.57', '', 3]] },
    },
    firmas_top: [['ET SCAN Potential SSH Scan', 40]],
    mapa: {
      paises: { US: 30, DE: 12 },
      total: 42,
      detalle: {
        US: { ips: [['198.51.100.20', 30]], ports: [['443/TCP', 30]], srcs: [['192.0.2.10', 30]], nip: 1, npt: 1, nsr: 1 },
      },
      origen: [-78.1, -1.8],
    },
  },
}

describe('EnVivo', () => {
  it('muestra KPIs y rankings en tabla, sin el desglose del Top 5, y permite cambiar la ventana', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = typeof input === 'string' ? input : input.toString()
      if (url.startsWith('/api/v1/sesion')) return Promise.resolve(crearRespuesta(sesionEjemplo))
      if (url.startsWith('/api/v1/resumen/ventana') && init?.method === 'PUT') {
        return Promise.resolve(crearRespuesta({ ok: true }))
      }
      if (url.startsWith('/api/v1/resumen/estado')) {
        return Promise.resolve(crearRespuesta(resumenEjemplo.estado))
      }
      if (url.startsWith('/api/v1/resumen')) return Promise.resolve(crearRespuesta(resumenEjemplo))
      if (url.includes('countries-110m.json')) {
        return Promise.resolve(crearRespuesta({ type: 'Topology', objects: { countries: { type: 'GeometryCollection', geometries: [] } }, arcs: [] }))
      }
      return Promise.resolve(crearRespuesta({ ok: true }))
    })

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/']}>
          <RutasAplicacion />
        </MemoryRouter>
      </QueryClientProvider>,
    )

    await waitFor(() => {
      expect(screen.getByText('125')).toBeInTheDocument()
    })

    expect(screen.getByText('Alertas graves')).toBeInTheDocument()
    expect(screen.getAllByText('192.0.2.10').length).toBeGreaterThanOrEqual(1)
    for (const nombre of ['Atacantes por puerto', 'IPs origen (atacantes)', 'IPs destino (objetivos)', 'Firmas más frecuentes']) {
      expect(screen.getByRole('table', { name: nombre })).toBeInTheDocument()
    }
    const puertos = screen.getByRole('table', { name: 'Atacantes por puerto' })
    expect(puertos).toHaveTextContent('23/TCP')
    expect(puertos).toHaveTextContent('45')
    const destinos = screen.getByRole('table', { name: 'IPs destino (objetivos)' })
    expect(destinos).toHaveTextContent('Atacado por')
    expect(destinos).toHaveTextContent('192.0.2.55')
    // los demás salen al abrir «+N», con sus alertas
    expect(destinos).not.toHaveTextContent('192.0.2.56')
    fireEvent.keyDown(screen.getByRole('button', { name: 'Ver quién ataca a 198.51.100.20: 2 más' }), { key: 'Enter' })
    expect(await screen.findByRole('menuitem', { name: /192\.0\.2\.56.*7/ })).toBeInTheDocument()
    expect(screen.getByRole('menuitem', { name: 'Ver todo en Detalle' })).toHaveAttribute(
      'href',
      expect.stringContaining('/detalle?destino=198.51.100.20'),
    )
    fireEvent.keyDown(screen.getByRole('menu'), { key: 'Escape' })
    await waitFor(() => expect(screen.queryByRole('menu')).not.toBeInTheDocument())
    const origenes = screen.getByRole('table', { name: 'IPs origen (atacantes)' })
    expect(within(origenes).getByRole('link', { name: 'Ver en Detalle los flujos de 192.0.2.10' })).toHaveAttribute(
      'href',
      expect.stringContaining('/detalle?origen=192.0.2.10'),
    )
    // sin punto en los datos (un solo punto elegido) no hay columna vacía
    expect(puertos).not.toHaveTextContent('Punto')
    // el desglose por origen vive solo en «Top orígenes»
    expect(screen.queryByText(/Top 5 IPs origen/)).not.toBeInTheDocument()
    expect(fetchSpy.mock.calls.some(([u]) => String(u).startsWith('/api/v1/top'))).toBe(false)

    fireEvent.click(screen.getByRole('button', { name: /^Ventana de tiempo/ }))
    fireEvent.change(await screen.findByRole('combobox', { name: 'Buscar rango' }), { target: { value: 'ultima hora' } })
    expect(within(screen.getByRole('listbox', { name: 'Rangos' })).getAllByRole('option').map((o) => o.textContent)).toEqual(['Última hora', 'Últimas 3 horas', 'Últimas 6 horas', 'Últimas 12 horas', 'Últimas 24 horas'])
    fireEvent.click(screen.getByRole('option', { name: 'Última hora' }))

    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledWith(
        '/api/v1/resumen/ventana',
        expect.objectContaining({ method: 'PUT', body: JSON.stringify({ min: 60, nodo: 'p001' }) }),
      )
    })
  })
})

describe('EnVivo: sin primer resumen', () => {
  function montar(primera: () => Response) {
    let veces = 0
    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = String(input)
      if (url.startsWith('/api/v1/sesion')) return Promise.resolve(crearRespuesta(sesionEjemplo))
      if (url.startsWith('/api/v1/resumen/estado')) return Promise.resolve(crearRespuesta(resumenEjemplo.estado))
      if (url.startsWith('/api/v1/resumen')) {
        veces += 1
        return Promise.resolve(veces === 1 ? primera() : crearRespuesta(resumenEjemplo))
      }
      return Promise.resolve(crearRespuesta({ ok: false }, 404))
    })
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/']}>
          <RutasAplicacion />
        </MemoryRouter>
      </QueryClientProvider>,
    )
  }

  it('si falla lo dice y deja reintentar', async () => {
    montar(() => crearRespuesta({ ok: false, codigo: 'ERROR', mensaje: 'Sin reporte.' }, 500))
    expect(await screen.findByText('No se pudo cargar el resumen')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Reintentar' }))
    expect(await screen.findByText('Alertas graves')).toBeInTheDocument()
  })

  it('mientras está pendiente vuelve a preguntar solo', async () => {
    montar(() => crearRespuesta({ ok: true, pendiente: true }))
    expect(await screen.findByText('Alertas graves', {}, { timeout: 8000 })).toBeInTheDocument()
  }, 10_000)
})

describe('EnVivo: rango en días (solo consulta)', () => {
  const rango = {
    ok: true,
    dias: 7,
    desde: '2026-03-03',
    hasta: '2026-03-09',
    datos_desde: '2026-03-05',
    generado: 1,
    serie: [
      { dia: '2026-03-04', alertas: null },
      { dia: '2026-03-05', alertas: 4 },
    ],
    total: 4,
    equipos: 1,
    firmas_distintas: 1,
    firmas: [{ firma: 'ET SCAN x', nombre: 'Escaneo', alertas: 4 }],
    origenes: [{ ip: '192.0.2.10', punto: 'Norte', alertas: 4 }],
    dominios: [],
    entrantes: [],
    puertos_entrantes: [],
    sin_historial: [],
  }

  it('lee el historial sin cambiar la ventana y dice desde cuándo hay datos', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = String(input)
      if (url.startsWith('/api/v1/sesion')) return Promise.resolve(crearRespuesta(sesionEjemplo))
      if (url.startsWith('/api/v1/resumen/rango')) return Promise.resolve(crearRespuesta(rango))
      if (url.startsWith('/api/v1/resumen/estado')) return Promise.resolve(crearRespuesta(resumenEjemplo.estado))
      if (url.startsWith('/api/v1/resumen')) return Promise.resolve(crearRespuesta(resumenEjemplo))
      return Promise.resolve(crearRespuesta({ ok: true }))
    })
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/?dias=7']}>
          <RutasAplicacion />
        </MemoryRouter>
      </QueryClientProvider>,
    )

    expect(await screen.findByText(/Solo hay datos desde el 05\/03/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Ventana de tiempo: Últimos 7 días' })).toBeInTheDocument()
    expect(screen.getByLabelText('04/03: sin datos')).toBeInTheDocument()
    expect(screen.queryByText('EN VIVO')).not.toBeInTheDocument()
    expect(fetchSpy.mock.calls.some(([u]) => String(u).startsWith('/api/v1/resumen/ventana'))).toBe(false)
  })
})
