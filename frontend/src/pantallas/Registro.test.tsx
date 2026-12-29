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

function sesion(permisos: string[]) {
  return {
    usuario: 'admin',
    nombre: 'Ana Administradora',
    rol: 'admin',
    permisos,
    puntos: [{ id: 'p001', nombre: 'Punto Norte' }],
    puede_todos: true,
    nodo_inicial: 'p001',
    sin_puntos: false,
    inicio: '/',
    empresa: { nombre: 'Empresa Ejemplo', tiene_logo: false },
    version: '0.1.19',
  }
}

function fila(ts: string, tipo: string, usuario: string, ip: string, que: string, detalle: string, fallo: boolean) {
  return {
    ts,
    fecha: `${ts.replace(' ', 'T')}-05:00`,
    tipo,
    origen: tipo === 'accesos' ? 'accesos' : 'auditoria',
    usuario,
    ip,
    que,
    detalle,
    fallo,
  }
}

const pagina1 = {
  ok: true,
  filas: [
    fila('2026-12-23 10:42:11', 'accesos', 'admin', '192.0.2.10', 'ENTRÓ', '', false),
    fila('2026-12-23 10:40:02', 'accesos', 'desconocido', '203.0.113.77', 'CLAVE INCORRECTA', '', true),
    fila('2026-12-23 10:12:05', 'configuracion', 'admin', '192.0.2.10', 'MIKROTIK-AJUSTES', 'Acción de botnet: solo-web', false),
  ],
  siguiente: 'Mw==',
}

const pagina2 = {
  ok: true,
  filas: [fila('2026-12-22 18:02:41', 'usuarios', 'admin', '198.51.100.20', 'USUARIO-CREADO', 'lectura1', false)],
  siguiente: null,
}

function montar(ruta: string, permisos: string[]) {
  const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
    const url = typeof input === 'string' ? input : input.toString()
    if (url.startsWith('/api/v1/sesion')) return Promise.resolve(crearRespuesta(sesion(permisos)))
    if (url.startsWith('/api/v1/registro') && url.includes('cursor=')) {
      return Promise.resolve(crearRespuesta(pagina2))
    }
    if (url.startsWith('/api/v1/registro')) return Promise.resolve(crearRespuesta(pagina1))
    return Promise.resolve(crearRespuesta({ ok: false }, 404))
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

describe('Registro', () => {
  it('lista accesos y auditoría, marca los fallos y filtra por categoría', async () => {
    const fetchSpy = montar('/registro', ['ajustes.bitacora'])

    await waitFor(() => {
      expect(screen.getByText('CLAVE INCORRECTA')).toBeInTheDocument()
    })
    expect(fetchSpy).toHaveBeenCalledWith('/api/v1/registro?tipo=log&limite=50', expect.anything())
    expect(screen.getByText('MIKROTIK-AJUSTES')).toBeInTheDocument()

    const filaFallo = screen.getByText('CLAVE INCORRECTA').closest('tr')
    expect(filaFallo).toHaveAttribute('data-fallo', '1')

    const categorias = within(screen.getByRole('group', { name: 'Filtrar por categoría' }))
    fireEvent.click(categorias.getByRole('button', { name: 'Fallos' }))
    expect(screen.queryByText('MIKROTIK-AJUSTES')).not.toBeInTheDocument()
    expect(screen.getByText('CLAVE INCORRECTA')).toBeInTheDocument()

    fireEvent.click(categorias.getByRole('button', { name: 'Configuración' }))
    expect(screen.getByText('MIKROTIK-AJUSTES')).toBeInTheDocument()
    expect(screen.queryByText('CLAVE INCORRECTA')).not.toBeInTheDocument()
  })

  it('pide la fuente elegida y pagina con el cursor de la respuesta', async () => {
    const fetchSpy = montar('/registro', ['ajustes.bitacora'])
    await waitFor(() => {
      expect(screen.getByText('CLAVE INCORRECTA')).toBeInTheDocument()
    })

    fireEvent.click(screen.getByRole('button', { name: 'Siguiente' }))
    await waitFor(() => {
      expect(screen.getByText('USUARIO-CREADO')).toBeInTheDocument()
    })
    expect(fetchSpy).toHaveBeenCalledWith(
      '/api/v1/registro?tipo=log&cursor=Mw%3D%3D&limite=50',
      expect.anything(),
    )
    expect(screen.getByRole('button', { name: 'Siguiente' })).toBeDisabled()

    fireEvent.click(
      within(screen.getByRole('group', { name: 'Fuente del registro' })).getByRole('button', { name: 'Accesos' }),
    )
    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledWith('/api/v1/registro?tipo=accesos&limite=50', expect.anything())
    })
  })

  it('sin el permiso no consulta el registro', async () => {
    const fetchSpy = montar('/registro', ['resumen.ver'])
    await waitFor(() => {
      expect(screen.getByText('Sin permiso para ver el registro')).toBeInTheDocument()
    })
    expect(fetchSpy.mock.calls.some(([url]) => String(url).startsWith('/api/v1/registro'))).toBe(false)
  })
})

describe('Registro: direcciones de las pantallas antiguas', () => {
  it('/log abre el Registro con el filtro Accesos', async () => {
    const fetchSpy = montar('/log', ['ajustes.bitacora'])
    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledWith('/api/v1/registro?tipo=accesos&limite=50', expect.anything())
    })
  })

  it('/bitacora abre el Registro con todo', async () => {
    const fetchSpy = montar('/bitacora', ['ajustes.bitacora'])
    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledWith('/api/v1/registro?tipo=log&limite=50', expect.anything())
    })
  })
})

describe('Registro: falla la consulta', () => {
  it('dice que falló, no que no hay nada registrado', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = String(input)
      if (url.startsWith('/api/v1/sesion')) return Promise.resolve(crearRespuesta(sesion(['ajustes.bitacora'])))
      return Promise.resolve(crearRespuesta({ ok: false, codigo: 'ERROR', mensaje: 'Disco lleno.' }, 500))
    })
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/registro']}>
          <RutasAplicacion />
        </MemoryRouter>
      </QueryClientProvider>,
    )
    expect(await screen.findByText('No se pudo consultar el registro')).toBeInTheDocument()
    expect(screen.queryByText('Todavía no hay nada registrado')).not.toBeInTheDocument()
  })
})
