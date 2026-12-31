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
  rol: 'operador',
  permisos: ['resumen.ver'],
  puntos: [{ id: 'p001', nombre: 'Punto Norte' }],
  puede_todos: true,
  nodo_inicial: 'p001',
  sin_puntos: false,
  inicio: '/',
  empresa: { nombre: 'Empresa Ejemplo', tiene_logo: false },
  version: '2.0.0',
}

const detalleEjemplo = {
  ok: true,
  pendiente: false,
  filas: [
    {
      origen: '192.0.2.15',
      punto: 'p001',
      nombre_punto: 'Punto Norte',
      puerto_origen: '51422',
      destino: '198.51.100.10',
      puerto_destino: '23',
      protocolo: 'TCP',
      firma: 'ET SCAN Telnet',
      firma_es: 'Escaneo Telnet',
      alertas: 95,
      primera: '2026-12-23T10:00:00-05:00',
      ultima: '2026-12-23T10:15:00-05:00',
      duracion_s: 900,
    },
    {
      origen: '192.0.2.25',
      punto: 'p001',
      nombre_punto: 'Punto Norte',
      puerto_origen: '44120',
      destino: '203.0.113.50',
      puerto_destino: '443',
      protocolo: 'TCP',
      firma: 'ET MALWARE CnC',
      firma_es: 'Botnet CnC',
      alertas: 30,
      primera: '2026-12-23T11:00:00-05:00',
      ultima: '2026-12-23T11:02:00-05:00',
      duracion_s: 120,
    },
  ],
}

describe('Detalle', () => {
  afterEach(() => {
    vi.restoreAllMocks()
  })

  it('muestra la tabla de flujos y permite filtrar por texto', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = typeof input === 'string' ? input : input.toString()
      if (url.startsWith('/api/v1/sesion')) return Promise.resolve(crearRespuesta(sesionEjemplo))
      if (url.startsWith('/api/v1/detalle')) return Promise.resolve(crearRespuesta(detalleEjemplo))
      return Promise.resolve(crearRespuesta({ ok: true }))
    })

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/detalle']}>
          <RutasAplicacion />
        </MemoryRouter>
      </QueryClientProvider>,
    )

    await waitFor(() => {
      expect(screen.getByText('192.0.2.15')).toBeInTheDocument()
    })

    expect(screen.getByText('Escaneo Telnet')).toBeInTheDocument()
    expect(screen.getByText('Botnet CnC')).toBeInTheDocument()

    const buscador = screen.getByLabelText('Filtrar flujos')
    fireEvent.change(buscador, { target: { value: 'Botnet' } })

    expect(screen.queryByText('192.0.2.15')).not.toBeInTheDocument()
    expect(screen.getByText('192.0.2.25')).toBeInTheDocument()
    expect(screen.getByText('1 de 2 flujos')).toBeInTheDocument()
  })
})

describe('Detalle: falla un refresco', () => {
  it('sigue enseñando los datos con un aviso', async () => {
    let falla = false
    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = String(input)
      if (url.startsWith('/api/v1/sesion')) return Promise.resolve(crearRespuesta(sesionEjemplo))
      if (url.startsWith('/api/v1/detalle')) {
        return Promise.resolve(falla ? crearRespuesta({ ok: false, codigo: 'ERROR' }, 500) : crearRespuesta(detalleEjemplo))
      }
      return Promise.resolve(crearRespuesta({ ok: true }))
    })
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/detalle']}>
          <RutasAplicacion />
        </MemoryRouter>
      </QueryClientProvider>,
    )
    await screen.findAllByText('Escaneo Telnet')
    falla = true
    await qc.refetchQueries()
    expect(await screen.findByText(/No se pudo actualizar/)).toBeInTheDocument()
    expect(screen.getAllByText('Escaneo Telnet').length).toBeGreaterThan(0)
  })

  it('toma de la URL el filtro por IP, lo pide a la API, lo avisa y deja quitarlo', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = String(input)
      if (url.startsWith('/api/v1/sesion')) return Promise.resolve(crearRespuesta(sesionEjemplo))
      if (url.startsWith('/api/v1/detalle?')) {
        return Promise.resolve(crearRespuesta({ ...detalleEjemplo, filas: [detalleEjemplo.filas[0]], total: 250 }))
      }
      if (url.startsWith('/api/v1/detalle')) return Promise.resolve(crearRespuesta(detalleEjemplo))
      return Promise.resolve(crearRespuesta({ ok: true }))
    })
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/detalle?destino=198.51.100.10']}>
          <RutasAplicacion />
        </MemoryRouter>
      </QueryClientProvider>,
    )

    expect(await screen.findByText(/Se muestran 1 de 250 flujos/)).toBeInTheDocument()
    expect(fetchSpy.mock.calls.some(([u]) => String(u).includes('destino=198.51.100.10'))).toBe(true)
    expect(screen.queryByText('192.0.2.25')).not.toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Quitar filtro' }))
    expect(await screen.findByText('192.0.2.25')).toBeInTheDocument()
    expect(screen.queryByText(/Filtro puesto/)).not.toBeInTheDocument()
  })
})
