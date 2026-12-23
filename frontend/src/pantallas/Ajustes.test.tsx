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

function sesion(rol: string, permisos: string[]) {
  return {
    usuario: 'admin',
    nombre: 'Ana Administradora',
    rol,
    permisos,
    puntos: [
      { id: 'p001', nombre: 'Punto Norte' },
      { id: 'p002', nombre: 'Punto Sur' },
    ],
    puede_todos: true,
    nodo_inicial: 'p001',
    sin_puntos: false,
    inicio: '/',
    empresa: { nombre: 'Empresa Ejemplo', tiene_logo: false },
    version: '0.1.19',
  }
}

const usuarios = {
  ok: true,
  usuarios: [
    { user: 'admin', nombre: 'Ana Administradora', correo: 'admin@example.com', role: 'admin', activo: true },
    { user: 'lectura1', nombre: 'Lucía Lectura', correo: '', role: 'lectura', activo: true, puntos: ['p001'] },
  ],
}

const confianza = {
  ok: true,
  redes: [{ red: '192.0.2.0/24', nota: 'Oficina central' }],
  bloqueos: [{ ip: '203.0.113.77', segundos: 842, intentos: 5 }],
}

type Manejador = (url: string, init?: RequestInit) => Response | undefined

function montar(ruta: string, datosSesion: ReturnType<typeof sesion>, manejar: Manejador = () => undefined) {
  const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
    const url = typeof input === 'string' ? input : input.toString()
    if (url.startsWith('/api/v1/sesion')) return Promise.resolve(crearRespuesta(datosSesion))
    const propia = manejar(url, init)
    if (propia) return Promise.resolve(propia)
    return Promise.resolve(crearRespuesta({ ok: false, codigo: 'NO_EXISTE' }, 404))
  })
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[ruta]}>
        <RutasAplicacion />
      </MemoryRouter>
    </QueryClientProvider>,
  )
  return fetchSpy
}

describe('Ajustes', () => {
  it('el índice solo enseña las tarjetas de los permisos de la cuenta', async () => {
    montar('/ajustes', sesion('operador', ['ajustes.confianza', 'usuarios.editar']))

    const tarjetas = await screen.findByRole('region', { name: 'Tarjetas de configuración' })
    expect(within(tarjetas).getByText('Mi cuenta')).toBeInTheDocument()
    expect(within(tarjetas).getByText('IPs de confianza')).toBeInTheDocument()
    expect(within(tarjetas).getByText('Usuarios')).toBeInTheDocument()
    expect(within(tarjetas).queryByText('Empresa')).not.toBeInTheDocument()
    expect(within(tarjetas).queryByText('MikroTik')).not.toBeInTheDocument()
    // Roles y permisos: solo administrador que ve todos los puntos
    expect(within(tarjetas).queryByText('Roles y permisos')).not.toBeInTheDocument()
  })

  it('el administrador ve todas las tarjetas, Roles incluida', async () => {
    montar(
      '/ajustes',
      sesion('admin', [
        'usuarios.ver',
        'ajustes.empresa',
        'ajustes.mikrotik',
        'ajustes.feeds',
        'ajustes.telegram',
        'ajustes.dns',
        'ajustes.dnsids',
        'ajustes.confianza',
        'ajustes.ventana',
        'ajustes.reglas',
        'ajustes.actualizar',
      ]),
    )
    const tarjetas = await screen.findByRole('region', { name: 'Tarjetas de configuración' })
    for (const titulo of [
      'Mi cuenta',
      'Empresa',
      'Usuarios',
      'Roles y permisos',
      'IPs de confianza',
      'Feeds y reputación',
      'DNS resolutores',
      'Telegram',
      'Dominios para tu DNS',
      'MikroTik',
      'Reglas de Suricata',
      'Actualizar el panel',
      'Ventana',
    ]) {
      expect(within(tarjetas).getByText(titulo)).toBeInTheDocument()
    }
  })

  it('una sub-ruta sin su permiso no consulta la API', async () => {
    const fetchSpy = montar('/ajustes/mikrotik', sesion('operador', ['ajustes.confianza']))
    await waitFor(() => {
      expect(screen.getByText('Sin permiso para este apartado')).toBeInTheDocument()
    })
    expect(fetchSpy.mock.calls.some(([url]) => String(url).startsWith('/api/v1/ajustes/mikrotik'))).toBe(
      false,
    )
  })

  it('Usuarios: lista las cuentas y borra con confirmación', async () => {
    const fetchSpy = montar(
      '/ajustes/usuarios',
      sesion('admin', ['usuarios.ver', 'usuarios.editar', 'usuarios.borrar']),
      (url, init) => {
        if (url === '/api/v1/usuarios/lectura1' && init?.method === 'DELETE') {
          return crearRespuesta({ ok: true, mensaje: 'Usuario lectura1 eliminado.' })
        }
        if (url === '/api/v1/usuarios') return crearRespuesta(usuarios)
        return undefined
      },
    )

    await waitFor(() => {
      expect(screen.getByText('Lucía Lectura')).toBeInTheDocument()
    })
    // a sí mismo no se borra
    expect(screen.queryByRole('button', { name: 'Eliminar: admin' })).not.toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Eliminar: lectura1' }))
    const dialogo = await screen.findByRole('dialog')
    expect(within(dialogo).getByText(/lectura1 dejará de poder entrar/)).toBeInTheDocument()
    fireEvent.click(within(dialogo).getByRole('button', { name: 'Eliminar' }))

    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledWith(
        '/api/v1/usuarios/lectura1',
        expect.objectContaining({ method: 'DELETE' }),
      )
    })
  })

  it('IPs de confianza: lista redes y bloqueos y desbloquea una IP', async () => {
    const fetchSpy = montar('/ajustes/confianza', sesion('admin', ['ajustes.confianza']), (url, init) => {
      if (url === '/api/v1/ajustes/confianza/desbloquear' && init?.method === 'POST') {
        return crearRespuesta({ ok: true, mensaje: 'Desbloqueada 203.0.113.77.' })
      }
      if (url === '/api/v1/ajustes/confianza') return crearRespuesta(confianza)
      return undefined
    })

    await waitFor(() => {
      expect(screen.getAllByText('192.0.2.0/24').length).toBeGreaterThan(0)
    })
    expect(screen.getAllByText('203.0.113.77').length).toBeGreaterThan(0)

    fireEvent.click(screen.getByRole('button', { name: /Desbloquear/ }))
    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledWith(
        '/api/v1/ajustes/confianza/desbloquear',
        expect.objectContaining({ method: 'POST', body: JSON.stringify({ ip: '203.0.113.77' }) }),
      )
    })
  })
})
