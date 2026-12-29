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
  permisos: ['ajustes.exclusiones'],
  puntos: [{ id: 'p001', nombre: 'Punto Norte' }],
  puede_todos: true,
  nodo_inicial: 'p001',
  sin_puntos: false,
  inicio: '/',
  empresa: { nombre: 'Empresa Ejemplo', tiene_logo: false },
  version: '2.0.0',
}

const exclusionesEjemplo = {
  ok: true,
  exclusiones: [
    {
      id: 'exc001',
      tipo: 'dst',
      ip: '203.0.113.53',
      puertos: [53],
      sid: '',
      hasta: 0,
      motivo: 'DNS interno',
      autor: 'admin',
      nodo: '',
    },
  ],
}

describe('Exclusiones', () => {
  it('lista, crea y elimina exclusiones', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = typeof input === 'string' ? input : input.toString()
      if (url.startsWith('/api/v1/sesion')) return Promise.resolve(crearRespuesta(sesionEjemplo))
      if (url === '/api/v1/exclusiones/nunca' && init?.method === 'PUT') {
        return Promise.resolve(
          crearRespuesta({
            ok: true,
            mensaje: '«Nunca bloquear» guardado con 1 entrada(s); 1 línea(s) descartada(s) por no ser una IP o red válida.',
            advertencia: true,
            texto: '192.0.2.10',
          }),
        )
      }
      if (url === '/api/v1/exclusiones/nunca') {
        return Promise.resolve(crearRespuesta({ ok: true, texto: '192.0.2.10\n# servidor dns' }))
      }
      if (url.startsWith('/api/v1/exclusiones/exc001') && init?.method === 'DELETE') {
        return Promise.resolve(crearRespuesta({ ok: true, mensaje: 'Exclusión eliminada: 203.0.113.53.' }))
      }
      if (url === '/api/v1/exclusiones' && init?.method === 'POST') {
        return Promise.resolve(crearRespuesta({ ok: true, mensaje: 'Exclusión agregada: 198.51.100.12.' }, 201))
      }
      if (url.startsWith('/api/v1/exclusiones')) {
        return Promise.resolve(crearRespuesta(exclusionesEjemplo))
      }
      return Promise.resolve(crearRespuesta({ ok: false }, 404))
    })

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/exclusiones']}>
          <RutasAplicacion />
        </MemoryRouter>
      </QueryClientProvider>,
    )

    await waitFor(() => {
      expect(screen.getByText('203.0.113.53')).toBeInTheDocument()
    })

    // Crear exclusión
    fireEvent.click(screen.getByRole('button', { name: 'Agregar exclusión' }))
    fireEvent.change(screen.getByPlaceholderText('192.0.2.10'), {
      target: { value: '198.51.100.12' },
    })
    fireEvent.click(screen.getByRole('button', { name: 'Agregar' }))

    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledWith(
        '/api/v1/exclusiones',
        expect.objectContaining({ method: 'POST' }),
      )
    })

    // Cerrar aviso y probar eliminar
    await waitFor(() => {
      expect(screen.getByRole('button', { name: 'Entendido' })).toBeInTheDocument()
    })
    fireEvent.click(screen.getByRole('button', { name: 'Entendido' }))

    fireEvent.click(screen.getByRole('button', { name: /Eliminar exclusión: 203\.0\.113\.53/i }))
    await waitFor(() => {
      expect(screen.getByText('Eliminar exclusión')).toBeInTheDocument()
    })
    fireEvent.click(screen.getByRole('button', { name: 'Eliminar' }))

    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledWith(
        '/api/v1/exclusiones/exc001',
        expect.objectContaining({ method: 'DELETE' }),
      )
    })

    // Cerrar aviso y probar «Nunca bloquear»
    await waitFor(() => {
      expect(screen.getByRole('button', { name: 'Entendido' })).toBeInTheDocument()
    })
    fireEvent.click(screen.getByRole('button', { name: 'Entendido' }))

    const areaNunca = screen.getByLabelText('Lista de IPs o redes que nunca se bloquean')
    expect(areaNunca).toHaveValue('192.0.2.10\n# servidor dns')
    fireEvent.change(areaNunca, { target: { value: '192.0.2.10\nno-es-ip' } })
    fireEvent.click(screen.getByRole('button', { name: 'Guardar' }))

    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledWith(
        '/api/v1/exclusiones/nunca',
        expect.objectContaining({ method: 'PUT' }),
      )
    })
    await waitFor(() => {
      expect(screen.getByText('Guardado con líneas descartadas')).toBeInTheDocument()
    })
  })
})

describe('Exclusiones: «Nunca bloquear» sin cargar', () => {
  it('no deja guardar (borraría la lista)', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = String(input)
      if (url.startsWith('/api/v1/sesion')) return Promise.resolve(crearRespuesta(sesionEjemplo))
      if (url === '/api/v1/exclusiones/nunca') return Promise.resolve(crearRespuesta({ ok: false, codigo: 'ERROR' }, 500))
      return Promise.resolve(crearRespuesta(exclusionesEjemplo))
    })
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/exclusiones']}>
          <RutasAplicacion />
        </MemoryRouter>
      </QueryClientProvider>,
    )
    expect(await screen.findByText(/No se pudo cargar la lista guardada/)).toBeInTheDocument()
    expect(screen.getByLabelText('Lista de IPs o redes que nunca se bloquean')).toBeDisabled()
    expect(screen.getByRole('button', { name: 'Guardar' })).toBeDisabled()
  })
})
