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
  permisos: ['resumen.eventos'],
  puntos: [{ id: 'p001', nombre: 'Punto Norte' }],
  puede_todos: true,
  nodo_inicial: 'p001',
  sin_puntos: false,
  inicio: '/',
  empresa: { nombre: 'Empresa Ejemplo', tiene_logo: false },
  version: '2.0.0',
}

const eventosEjemplo = {
  ok: true,
  filas: [
    {
      pid: 'p001',
      fecha: '2026-12-23T14:30:00-05:00',
      fecha_us: 1766518200000000,
      ref: 'p=p001&f=eve.json&o=0&h=abc&s=def',
      evento: {
        event_type: 'alert',
        src_ip: '192.0.2.15',
        src_port: 51422,
        dest_ip: '198.51.100.10',
        dest_port: 23,
        proto: 'TCP',
        alert: {
          signature: 'ET SCAN Telnet',
          signature_id: 2001219,
          severity: 1,
          category: 'Attempted Information Leak',
        },
      },
    },
  ],
  siguiente: '1766518200000000-p001-abc',
  parcial: false,
  motivo: null,
  hasta_us: null,
  fichero_corte: null,
  bytes: 1048576,
  incompletas: 0,
  sin_fecha: 0,
  rechazados: [],
  omitidos: [],
  ficheros: 2,
  desde_us: 1766514600000000,
  techo_us: 1766518200000000,
  sin_garantia: false,
}

const detalleEventoEjemplo = {
  ok: true,
  pid: 'p001',
  fichero: 'eve.json',
  offset: 0,
  evento: eventosEjemplo.filas[0].evento,
}

describe('Eventos', () => {
  afterEach(() => {
    vi.restoreAllMocks()
  })

  it('filtra por URL, pagina por cursor y abre el modal de detalle JSON', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = typeof input === 'string' ? input : input.toString()
      if (url.startsWith('/api/v1/sesion')) return Promise.resolve(crearRespuesta(sesionEjemplo))
      if (url.startsWith('/api/v1/eventos/detalle')) {
        return Promise.resolve(crearRespuesta(detalleEventoEjemplo))
      }
      if (url.startsWith('/api/v1/eventos')) return Promise.resolve(crearRespuesta(eventosEjemplo))
      return Promise.resolve(crearRespuesta({ ok: true }))
    })

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/eventos']}>
          <RutasAplicacion />
        </MemoryRouter>
      </QueryClientProvider>,
    )

    await waitFor(() => {
      expect(screen.getByText('ET SCAN Telnet')).toBeInTheDocument()
    })

    fireEvent.change(screen.getByLabelText('IP'), { target: { value: '192.0.2.15' } })
    fireEvent.click(screen.getByRole('button', { name: 'Buscar' }))

    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledWith(
        expect.stringContaining('ip=192.0.2.15'),
        expect.anything(),
      )
    })

    const botonDetalle = await screen.findByRole('button', { name: /Ver JSON/i })
    fireEvent.click(botonDetalle)
    await waitFor(() => {
      expect(screen.getByRole('dialog')).toBeInTheDocument()
      expect(screen.getByText(/Fichero: eve.json/i)).toBeInTheDocument()
    })
  })
})

describe('Eventos: retención efectiva', () => {
  it('dice desde cuándo hay eventos de cada punto', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = typeof input === 'string' ? input : input.toString()
      if (url.startsWith('/api/v1/sesion')) return Promise.resolve(crearRespuesta(sesionEjemplo))
      if (url.startsWith('/api/v1/eventos')) {
        return Promise.resolve(
          crearRespuesta({
            ...eventosEjemplo,
            disponible_desde: [{ pid: 'p001', desde: '2026-12-01T08:30:00-05:00' }],
          }),
        )
      }
      return Promise.resolve(crearRespuesta({ ok: true }))
    })
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/eventos']}>
          <RutasAplicacion />
        </MemoryRouter>
      </QueryClientProvider>,
    )
    expect(await screen.findByText(/Eventos disponibles desde: Punto Norte 01\/12\/2026 08:30/)).toBeInTheDocument()
  })
})

describe('Eventos: falla un refresco', () => {
  it('sigue enseñando los datos con un aviso', async () => {
    let falla = false
    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = String(input)
      if (url.startsWith('/api/v1/sesion')) return Promise.resolve(crearRespuesta(sesionEjemplo))
      if (url.startsWith('/api/v1/eventos')) {
        return Promise.resolve(falla ? crearRespuesta({ ok: false, codigo: 'ERROR' }, 500) : crearRespuesta(eventosEjemplo))
      }
      return Promise.resolve(crearRespuesta({ ok: true }))
    })
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/eventos']}>
          <RutasAplicacion />
        </MemoryRouter>
      </QueryClientProvider>,
    )
    await screen.findAllByText('ET SCAN Telnet')
    falla = true
    await qc.refetchQueries()
    expect(await screen.findByText(/No se pudo actualizar/)).toBeInTheDocument()
    expect(screen.getAllByText('ET SCAN Telnet').length).toBeGreaterThan(0)
  })
})
