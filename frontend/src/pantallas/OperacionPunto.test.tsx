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

const sesion = {
  usuario: 'admin',
  nombre: 'Administrador',
  rol: 'admin',
  permisos: ['puntos.ver', 'puntos.vpn_regenerar'],
  puntos: [{ id: 'p001', nombre: 'norte' }],
  puede_todos: true,
  nodo_inicial: 'p001',
  sin_puntos: false,
  inicio: '/',
  empresa: { nombre: 'Empresa Ejemplo', tiene_logo: false },
  version: '2.0.0',
}

const OP1 = '11111111-1111-4111-8111-111111111111'
const OP2 = '22222222-2222-4222-8222-222222222222'

function montar(respuestas: Record<string, unknown>, extra?: (url: string, init?: RequestInit) => Response | undefined) {
  const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
    const url = typeof input === 'string' ? input : input.toString()
    if (url.startsWith('/api/v1/sesion')) return Promise.resolve(crearRespuesta(sesion))
    const propia = extra?.(url, init)
    if (propia) return Promise.resolve(propia)
    for (const [op, datos] of Object.entries(respuestas)) {
      if (url === `/api/v1/operaciones/${op}`) return Promise.resolve(crearRespuesta(datos))
    }
    return Promise.resolve(crearRespuesta({ ok: false }, 404))
  })
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[`/puntos/operaciones/${OP1}`]}>
        <RutasAplicacion />
      </MemoryRouter>
    </QueryClientProvider>,
  )
  return fetchSpy
}

describe('Operación de un punto', () => {
  it('una operación fallida enseña «Ver los últimos logs»', async () => {
    montar({
      [OP1]: {
        orden: 'punto.crear',
        titulo: 'Alta de punto',
        pid: 'p001',
        terminada: true,
        ok: false,
        mensaje: 'Suricata no arrancó.',
        logs: ['suricata: error al abrir la interfaz', 'vpn: listo'],
      },
    })
    expect(await screen.findByText('Ver los últimos logs')).toBeInTheDocument()
    expect(screen.getByText(/suricata: error al abrir la interfaz/)).toBeInTheDocument()
  })

  it('«La clave no llegó al panel» con su botón, y el resultado de Regenerar con la clave', async () => {
    const fetchSpy = montar(
      {
        [OP1]: {
          orden: 'punto.vpn.regenerar',
          titulo: 'Regenerar la clave de la VPN',
          pid: 'p001',
          terminada: true,
          ok: true,
          mensaje: 'Terminado.',
          clave_no_llego: true,
        },
        [OP2]: {
          orden: 'punto.vpn.regenerar',
          titulo: 'Regenerar la clave de la VPN',
          pid: 'p001',
          terminada: true,
          ok: true,
          mensaje: 'Clave regenerada.',
          credenciales: {
            usuario: 'p001-norte',
            clave: 'Clave-De-Prueba-01',
            clave_guardada: true,
            comandos: '/interface ovpn-client add name=ids-vpn',
            recomendaciones: ['Comprueba el reloj del router'],
            avisos: [],
            orden_set: '/interface ovpn-client set [find name=ids-vpn] password=Clave-De-Prueba-01\n',
            certificado_renovado: false,
          },
        },
      },
      (url, init) =>
        url === '/api/v1/puntos/p001/regenerar' && init?.method === 'POST'
          ? crearRespuesta({ ok: true, op_id: OP2 }, 202)
          : undefined,
    )
    expect(await screen.findByText(/La clave no llegó al panel/)).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Regenerar la clave VPN' }))
    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledWith('/api/v1/puntos/p001/regenerar', expect.objectContaining({ method: 'POST' }))
    })
    expect(await screen.findByText('Si el router ya tiene la VPN')).toBeInTheDocument()
    expect(screen.getAllByText('Clave-De-Prueba-01').length).toBeGreaterThan(0)
    expect(screen.getByText('Cambiar la clave en el MikroTik')).toBeInTheDocument()
    expect(screen.getByText('Recomendaciones antes de pegar')).toBeInTheDocument()
    expect(screen.queryByText(/La clave no llegó al panel/)).not.toBeInTheDocument()
  })
})
