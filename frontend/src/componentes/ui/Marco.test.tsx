import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { consultarApi } from '../../api/cliente'
import { RutasAplicacion } from '../../rutas/Router'

function crearRespuesta(datos: unknown, status = 200) {
  return new Response(JSON.stringify(datos), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

const sesionEjemplo = {
  usuario: 'operador1',
  nombre: 'Ana Ejemplo',
  rol: 'operador',
  permisos: ['resumen.ver', 'puntos.ver', 'ajustes.ventana'],
  puntos: [
    { id: 'p001', nombre: 'Punto Norte' },
    { id: 'p002', nombre: 'Punto Sur' },
  ],
  puede_todos: true,
  nodo_inicial: '_todos',
  sin_puntos: false,
  inicio: '/',
  empresa: { nombre: 'Empresa Ejemplo S.A.', tiene_logo: false },
  version: '2.0.0',
}

describe('Marco y barra de navegación', () => {
  beforeEach(() => {
    localStorage.clear()
  })

  it('filtra secciones por permiso, cambia punto activo y alterna tema', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = typeof input === 'string' ? input : input.toString()
      if (url.startsWith('/api/v1/sesion')) return Promise.resolve(crearRespuesta(sesionEjemplo))
      if (url.startsWith('/api/v1/resumen/estado')) {
        return Promise.resolve(crearRespuesta({ ok: true, pendiente: false, v: 'v1' }))
      }
      if (url.startsWith('/api/v1/resumen') || url.startsWith('/api/v1/top')) {
        return Promise.resolve(crearRespuesta({ ok: true, pendiente: true }))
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
      expect(screen.getByText('Empresa Ejemplo S.A.')).toBeInTheDocument()
    })

    expect(screen.getByRole('link', { name: 'En vivo' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Puntos' })).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Cuarentena' })).not.toBeInTheDocument()

    const selectorPunto = screen.getByLabelText('Seleccionar punto')
    fireEvent.change(selectorPunto, { target: { value: 'p002' } })
    expect(localStorage.getItem('ids-nodo')).toBe('p002')

    // el menú va por grupos y solo salen los que tienen alguna sección permitida
    expect(screen.getByRole('group', { name: 'Vigilancia' })).toBeInTheDocument()
    expect(screen.queryByRole('group', { name: 'Respuesta' })).not.toBeInTheDocument()

    // de entrada se esconde solo al quitar el cursor; quien quiera lo deja abierto
    fireEvent.click(screen.getByRole('button', { name: 'Dejar el menú abierto' }))
    expect(localStorage.getItem('ids-menu-fijo')).toBe('1')
    fireEvent.click(screen.getByRole('button', { name: 'Contraer el menú' }))
    expect(localStorage.getItem('ids-menu-fijo')).toBe('0')
    expect(screen.getByRole('button', { name: 'Dejar el menú abierto' })).toHaveAttribute('aria-pressed', 'false')

    // cajón del teléfono: abre, enfoca su botón de cerrar y Escape lo cierra
    const abrir = screen.getByRole('button', { name: 'Abrir el menú' })
    fireEvent.click(abrir)
    expect(abrir).toHaveAttribute('aria-expanded', 'true')
    expect(screen.getByRole('button', { name: 'Cerrar el menú' })).toHaveFocus()
    fireEvent.keyDown(document, { key: 'Escape' })
    expect(abrir).toHaveAttribute('aria-expanded', 'false')

    const btnTema = screen.getByRole('button', { name: /Cambiar a tema/i })
    fireEvent.click(btnTema)
    expect(localStorage.getItem('ids-theme')).toBe('dark')
  })
})

describe('Menú de usuario', () => {
  beforeEach(() => {
    localStorage.clear()
  })

  function montar(sesion: unknown, actualizacion: unknown) {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = typeof input === 'string' ? input : input.toString()
      if (url.startsWith('/api/v1/sesion')) return Promise.resolve(crearRespuesta(sesion))
      if (url.startsWith('/api/v1/actualizacion')) return Promise.resolve(crearRespuesta(actualizacion))
      if (url.startsWith('/api/v1/resumen') || url.startsWith('/api/v1/top')) {
        return Promise.resolve(crearRespuesta({ ok: true, pendiente: true }))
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
    return fetchSpy
  }

  it('enseña el usuario además del nombre y no pregunta por actualizaciones si no es administrador', async () => {
    const fetchSpy = montar(sesionEjemplo, {})
    fireEvent.keyDown(await screen.findByRole('button', { name: 'Menú de usuario' }), { key: 'Enter' })
    expect(await screen.findByText('operador1')).toBeInTheDocument()
    expect(screen.queryByText('Actualización disponible')).not.toBeInTheDocument()
    expect(fetchSpy.mock.calls.some(([u]) => String(u).startsWith('/api/v1/actualizacion'))).toBe(false)
  })

  it('al administrador le avisa de la versión nueva: punto sobre la foto y opción en el menú', async () => {
    montar(
      { ...sesionEjemplo, rol: 'admin', permisos: [...sesionEjemplo.permisos, 'ajustes.actualizar'] },
      { ok: true, avance: {}, busqueda: { disponible: true, objetivo: 'a'.repeat(40), n: 3 } },
    )
    expect(await screen.findByText('Actualización disponible')).toBeInTheDocument()
    fireEvent.keyDown(screen.getByRole('button', { name: 'Menú de usuario' }), { key: 'Enter' })
    expect(await screen.findByRole('menuitem', { name: /Actualización disponible/ })).toHaveTextContent(
      '3 cambio(s) nuevo(s): pulsa para ver las mejoras.',
    )
  })
})

describe('Sesión caducada', () => {
  it('vacía lo cacheado para que no lo vea quien entre después', async () => {
    localStorage.clear()
    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = String(input)
      if (url.startsWith('/api/v1/sesion')) return Promise.resolve(crearRespuesta(sesionEjemplo))
      if (url === '/api/v1/puntos') return Promise.resolve(crearRespuesta({ ok: false }, 401))
      return Promise.resolve(crearRespuesta({ ok: true, pendiente: true }))
    })
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/']}>
          <RutasAplicacion />
        </MemoryRouter>
      </QueryClientProvider>,
    )
    await screen.findByText('Empresa Ejemplo S.A.')
    qc.setQueryData(['datos-del-anterior'], { secreto: true })
    await expect(consultarApi('/api/v1/puntos')).rejects.toThrow()
    await waitFor(() => expect(qc.getQueryData(['datos-del-anterior'])).toBeUndefined())
  })
})
