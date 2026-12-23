import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { describe, expect, it, vi } from 'vitest'
import { RutasAplicacion } from '../../rutas/Router'

function crearRespuesta(datos: unknown, status = 200) {
  return new Response(JSON.stringify(datos), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

describe('Login', () => {
  it('muestra error de la API en la tarjeta y permite iniciar sesión', async () => {
    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(
        crearRespuesta({ ok: false, codigo: 'NO_SESION', mensaje: 'Usuario o contraseña incorrectos' }, 401),
      )
      .mockResolvedValueOnce(
        crearRespuesta({
          usuario: 'admin',
          nombre: 'Administrador',
          rol: 'admin',
          permisos: ['resumen.ver'],
          puntos: [{ id: 'p001', nombre: 'Punto Norte' }],
          puede_todos: true,
          nodo_inicial: '_todos',
          sin_puntos: false,
          inicio: '/',
          empresa: { nombre: 'Empresa Ejemplo', tiene_logo: false },
          version: '2.0.0',
        }),
      )
      .mockResolvedValue(crearRespuesta({ ok: true, pendiente: true }))

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/login']}>
          <RutasAplicacion />
        </MemoryRouter>
      </QueryClientProvider>,
    )

    fireEvent.change(screen.getByLabelText('Usuario'), { target: { value: 'admin' } })
    fireEvent.change(screen.getByLabelText('Clave'), { target: { value: 'mala' } })
    fireEvent.click(screen.getByRole('button', { name: 'Entrar' }))

    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent('Usuario o contraseña incorrectos')
    })

    fireEvent.change(screen.getByLabelText('Clave'), { target: { value: 'correcta' } })
    fireEvent.click(screen.getByRole('button', { name: 'Entrar' }))

    await waitFor(() => {
      expect(screen.getByText('EN VIVO')).toBeInTheDocument()
    })
    expect(fetchSpy).toHaveBeenCalled()
  })
})
