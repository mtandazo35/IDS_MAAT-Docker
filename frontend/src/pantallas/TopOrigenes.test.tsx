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
  permisos: ['resumen.ver', 'cuarentena.enviar', 'reputacion.denunciar'],
  puntos: [{ id: 'p001', nombre: 'Punto Norte' }],
  puede_todos: true,
  nodo_inicial: 'p001',
  sin_puntos: false,
  inicio: '/',
  empresa: { nombre: 'Empresa Ejemplo', tiene_logo: false },
  version: '2.0.0',
}

const topEjemplo = {
  ok: true,
  pendiente: false,
  filas: [
    {
      identidad: 'p001|192.0.2.15',
      ip: '192.0.2.15',
      punto: 'Punto Norte',
      alertas: 142,
      riesgo: 82,
      banda: 'ALTO',
      cuarentena: false,
      destinos: 2,
      puertos: 2,
      filas: [
        {
          puerto_origen: '51422',
          destino: '198.51.100.10',
          puerto_destino: '23',
          protocolo: 'tcp',
          alertas: 95,
          servicio: 'Telnet',
          dueno: { org: null, legit: false, via: '', pendiente: true, fuente: '' },
        },
      ],
    },
  ],
  destinos: [
    {
      ip: '198.51.100.20',
      alertas: 40,
      origenes: 1,
      dueno: { org: 'Proveedor Ejemplo', legit: true, via: 'ptr', pendiente: false, fuente: '' },
      filas: [
        {
          origen: '192.0.2.31',
          punto: 'p001',
          cliente: 'Cliente Ejemplo 1',
          puerto_origen: '40112',
          puerto_destino: '443',
          protocolo: 'tcp',
          alertas: 40,
        },
      ],
    },
  ],
  dominios: [
    {
      dominio: 'malo.example.com',
      por: 'ThreatFox',
      consultas: 12,
      cpes: 1,
      origenes: [['192.0.2.15', 12]],
      resolutores: ['203.0.113.53'],
    },
  ],
  entrantes: [],
  resolutores: [],
}

describe('TopOrigenes', () => {
  afterEach(() => {
    vi.restoreAllMocks()
  })

  it('muestra el top, resuelve dueños pendientes y permite enviar a cuarentena', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = typeof input === 'string' ? input : input.toString()
      if (url.startsWith('/api/v1/sesion')) return Promise.resolve(crearRespuesta(sesionEjemplo))
      if (url.startsWith('/api/v1/top')) return Promise.resolve(crearRespuesta(topEjemplo))
      if (url.startsWith('/api/v1/duenos')) {
        return Promise.resolve(
          crearRespuesta({
            ok: true,
            duenos: {
              '198.51.100.10': { org: 'Proveedor Ejemplo', legit: true, via: 'ptr' },
            },
          }),
        )
      }
      if (url.startsWith('/api/v1/cuarentena/ips') && init?.method === 'POST') {
        return Promise.resolve(crearRespuesta({ ok: true, mensaje: 'IP enviada a cuarentena.' }))
      }
      return Promise.resolve(crearRespuesta({ ok: true }))
    })

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/top']}>
          <RutasAplicacion />
        </MemoryRouter>
      </QueryClientProvider>,
    )

    await waitFor(() => {
      expect(screen.getByText('192.0.2.15')).toBeInTheDocument()
    })

    expect(screen.getByText('malo.example.com')).toBeInTheDocument()
    // columna Servicio en el Top orígenes y Cliente en el Top destinos
    expect(screen.getByText('Telnet')).toBeInTheDocument()
    expect(screen.getByText('Cliente Ejemplo 1')).toBeInTheDocument()

    await waitFor(() => {
      expect(screen.getByText('Proveedor Ejemplo')).toBeInTheDocument()
    })

    fireEvent.click(screen.getByRole('button', { name: /Cuarentena/i }))
    await waitFor(() => {
      expect(screen.getByRole('dialog')).toBeInTheDocument()
    })

    fireEvent.click(screen.getByRole('button', { name: 'Enviar a cuarentena' }))
    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledWith(
        expect.stringContaining('/api/v1/cuarentena/ips'),
        expect.objectContaining({ method: 'POST' }),
      )
    })
  })
})
