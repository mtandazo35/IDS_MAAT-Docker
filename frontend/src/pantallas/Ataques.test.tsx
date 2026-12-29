import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { RutasAplicacion } from '../rutas/Router'
import ataques from '../../e2e/datos/ataques.json'
import ficha from '../../e2e/datos/ataques-ficha.json'

const json = (datos: unknown, status = 200) =>
  new Response(JSON.stringify(datos), { status, headers: { 'Content-Type': 'application/json' } })

const sesion = {
  usuario: 'operador',
  nombre: 'Carlos Operador',
  rol: 'admin',
  permisos: ['resumen.ver', 'resumen.eventos', 'puntos.atacantes'],
  puntos: [
    { id: 'p001', nombre: 'Punto Norte' },
    { id: 'p002', nombre: 'Punto Sur' },
  ],
  puede_todos: true,
  nodo_inicial: 'p001',
  sin_puntos: false,
  inicio: '/',
  empresa: { nombre: 'Empresa Ejemplo', tiene_logo: false },
  version: '2.0.0',
}

function montar(ruta = '/ataques', { datos = ataques as unknown, permisos = sesion.permisos, fichaDe = () => json(ficha) } = {}) {
  const pedidas: string[] = []
  vi.spyOn(globalThis, 'fetch').mockImplementation((entrada) => {
    const url = String(entrada)
    pedidas.push(url)
    if (url.startsWith('/api/v1/sesion')) return Promise.resolve(json({ ...sesion, permisos }))
    if (url.startsWith('/api/v1/ataques/')) return Promise.resolve(fichaDe())
    if (url.startsWith('/api/v1/ataques')) return Promise.resolve(json(datos))
    return Promise.resolve(json({ ok: false }, 404))
  })
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <MemoryRouter initialEntries={[ruta]}>
        <RutasAplicacion />
      </MemoryRouter>
    </QueryClientProvider>,
  )
  return pedidas
}

afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
  localStorage.clear()
})

describe('Ataques', () => {
  it('enseña quién ataca, desde dónde, lo nuevo y cómo está la lista negra', async () => {
    montar()
    expect(await screen.findByText('Quién te ataca')).toBeInTheDocument()
    expect(document.title).toBe('Ataques · IDS MAAT')
    expect(screen.getByText('Ciudad Ejemplo, Alemania')).toBeInTheDocument()
    expect(screen.getByText('Alto · 78')).toBeInTheDocument()
    expect(screen.getByText(/Automática en 1 de 2 puntos/)).toBeInTheDocument()
    expect(screen.getByText('Llegan de internet')).toBeInTheDocument()
    expect(screen.getByText('Puerto 5555/tcp (Depuración de Android)')).toBeInTheDocument()
    expect(screen.getByText(/120 hoy, 30 un día normal \(4 veces más\)/)).toBeInTheDocument()
  })

  it('sin historia suficiente dice que está aprendiendo, no que no haya nada nuevo', async () => {
    montar('/ataques', {
      datos: { ...ataques, novedades: { aprendiendo: [{ pid: 'p001', dias: 2 }], entrantes: [], salientes: [], suben: [] } },
    })
    expect(await screen.findByText(/está aprendiendo qué es normal en Punto Norte/)).toHaveTextContent('en 2 días')
    expect(screen.queryByText('Nada nuevo')).not.toBeInTheDocument()
  })

  it('filtra por ciudad, país o puerto', async () => {
    montar()
    fireEvent.change(await screen.findByLabelText('Buscar un atacante'), { target: { value: 'alemania' } })
    expect(screen.getByText('192.0.2.10')).toBeInTheDocument()
    expect(screen.queryByText('192.0.2.20')).not.toBeInTheDocument()
    fireEvent.change(screen.getByLabelText('Buscar un atacante'), { target: { value: 'nada de esto' } })
    expect(screen.getByText('Nada coincide con la búsqueda')).toBeInTheDocument()
  })

  it('abre la ficha con la explicación, la huella, el lugar y el aviso de equipos propios', async () => {
    const pedidas = montar()
    fireEvent.click(await screen.findByRole('button', { name: '192.0.2.10' }))
    const v = within(await screen.findByRole('dialog'))
    expect(await v.findByText('Fuerza bruta de contraseñas.')).toBeInTheDocument()
    expect(v.getByText('Equipos de tu red han contactado con esta dirección.')).toBeInTheDocument()
    expect(v.getByText('Ciudad Ejemplo, Región Ejemplo, Alemania')).toBeInTheDocument()
    expect(v.getByText('A1B2C3D4E5F6')).toBeInTheDocument()
    expect(v.getByText('libssh')).toBeInTheDocument()
    expect(v.getByText('Cortada en el router')).toBeInTheDocument()
    fireEvent.click(v.getByRole('button', { name: '7 días' }))
    await waitFor(() => expect(pedidas.some((u) => u.includes('/ataques/192.0.2.10?horas=168'))).toBe(true))
  })

  it('si la dirección es de la red propia, dice por qué no la analiza', async () => {
    montar('/ataques?ip=192.0.2.99', {
      fichaDe: () => json({ ok: false, codigo: 'DATOS_INVALIDOS', mensaje: 'Esa dirección es de tu red, no de un atacante.' }, 422),
    })
    expect(await screen.findByText('Esa dirección es de tu red, no de un atacante.')).toBeInTheDocument()
  })

  it('sin permiso para ver eventos no ofrece la ficha', async () => {
    const pedidas = montar('/ataques?ip=192.0.2.10', { permisos: ['resumen.ver'] })
    expect(await screen.findByText('192.0.2.10')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: '192.0.2.10' })).not.toBeInTheDocument()
    expect(pedidas.some((u) => u.includes('/ataques/'))).toBe(false)
  })
})
