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
  permisos: ['resumen.ver', 'ajustes.ventana'],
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

const topEjemplo = {
  ok: true,
  pendiente: false,
  filas: [
    {
      identidad: 'p001|192.0.2.10',
      ip: '192.0.2.10',
      punto: 'Punto Norte',
      alertas: 45,
      riesgo: 75,
      banda: 'ALTO',
      cuarentena: false,
      destinos: 2,
      puertos: 2,
      filas: [
        {
          puerto_origen: '51234',
          destino: '198.51.100.20',
          puerto_destino: '443',
          protocolo: 'tcp',
          alertas: 30,
          dueno: { org: 'Ejemplo Cloud', legit: true, via: 'ptr', pendiente: false, fuente: '' },
        },
      ],
    },
  ],
  destinos: [],
  dominios: [],
  entrantes: [],
  resolutores: [],
}

describe('EnVivo', () => {
  it('muestra KPIs, gráficas, top 5 y permite cambiar la ventana', async () => {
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
      if (url.startsWith('/api/v1/top')) return Promise.resolve(crearRespuesta(topEjemplo))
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
    expect(screen.getByText('Ejemplo Cloud')).toBeInTheDocument()

    const selectorVentana = screen.getByLabelText('Ventana de tiempo')
    fireEvent.change(selectorVentana, { target: { value: '60' } })

    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledWith(
        '/api/v1/resumen/ventana',
        expect.objectContaining({ method: 'PUT', body: JSON.stringify({ min: 60 }) }),
      )
    })
  })
})
