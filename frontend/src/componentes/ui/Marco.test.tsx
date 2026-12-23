import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { beforeEach, describe, expect, it, vi } from 'vitest'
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

    const btnTema = screen.getByRole('button', { name: /Cambiar a tema/i })
    fireEvent.click(btnTema)
    expect(localStorage.getItem('ids-theme')).toBe('dark')
  })
})
