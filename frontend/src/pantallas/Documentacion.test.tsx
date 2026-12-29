import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { describe, expect, it, vi } from 'vitest'
import { CATEGORIAS_DOCUMENTACION, SECCIONES_DOCUMENTACION } from '../documentacion/indice'
import { RutasAplicacion } from '../rutas/Router'

const sesion = {
  usuario: 'lectura1',
  nombre: 'Lucía Lectura',
  rol: 'lectura',
  permisos: ['resumen.ver'],
  puntos: [{ id: 'p001', nombre: 'Punto Norte' }],
  puede_todos: true,
  nodo_inicial: 'p001',
  sin_puntos: false,
  inicio: '/',
  empresa: { nombre: 'Empresa Ejemplo', tiene_logo: false },
  version: '0.1.19',
}

function montar(ruta: string) {
  const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
    const url = typeof input === 'string' ? input : input.toString()
    if (url.startsWith('/api/v1/sesion')) {
      return Promise.resolve(
        new Response(JSON.stringify(sesion), { status: 200, headers: { 'Content-Type': 'application/json' } }),
      )
    }
    return Promise.resolve(new Response('{"ok":false}', { status: 404 }))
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

describe('Documentación', () => {
  it('tiene el índice de la vieja más «Cómo moverse por el panel» , «HTTPS propio» y «Suscripción»: 39 temas en 7 categorías', () => {
    expect(SECCIONES_DOCUMENTACION).toHaveLength(40)
    expect(SECCIONES_DOCUMENTACION[0]).toMatchObject({
      slug: 'como-moverse-por-el-panel',
      categoria: 'Primeros pasos',
    })
    expect(CATEGORIAS_DOCUMENTACION).toEqual([
      'Primeros pasos',
      'Detección',
      'Pantallas',
      'Cuarentena y MikroTik',
      'Puntos y VPN',
      'Ajustes',
      'Mantenimiento',
    ])
    expect(new Set(SECCIONES_DOCUMENTACION.map((s) => s.slug)).size).toBe(40)
    for (const s of SECCIONES_DOCUMENTACION) {
      expect(s.html.length).toBeGreaterThan(0)
      expect(s.html).not.toContain('<script')
    }
  })

  it('abre el primer tema, navega por el índice y no llama a ninguna API propia', async () => {
    const fetchSpy = montar('/documentacion')
    expect(await screen.findByRole('heading', { level: 2, name: 'Cómo moverse por el panel' })).toBeInTheDocument()

    const indice = screen.getByRole('navigation', { name: 'Índice de la documentación' })
    fireEvent.click(within(indice).getByRole('button', { name: 'Avisos por Telegram' }))
    expect(await screen.findByRole('heading', { level: 2, name: 'Avisos por Telegram' })).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: /Siguiente/ }))
    expect(
      await screen.findByRole('heading', { level: 2, name: 'Versión, actualizaciones y recuperación' }),
    ).toBeInTheDocument()

    const urls = fetchSpy.mock.calls.map(([url]) => String(url))
    expect(urls.every((u) => u.startsWith('/api/v1/sesion'))).toBe(true)
  })

  it('respeta los alias viejos (?p=reglas) y la guía completa', async () => {
    montar('/documentacion?p=reglas')
    expect(
      await screen.findByRole('heading', {
        level: 2,
        name: 'De dónde saca Suricata para confirmar (reglas) y cómo se actualiza',
      }),
    ).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Ver la guía completa' }))
    await waitFor(() => {
      expect(screen.getByRole('heading', { level: 2, name: 'Guía completa' })).toBeInTheDocument()
    })
    expect(screen.getByRole('heading', { level: 3, name: /Archivos y comandos útiles/ })).toBeInTheDocument()
  })

  it('los enlaces al tema del menú (slug y alias viejos) abren «Las secciones del menú»', async () => {
    montar('/documentacion?p=las-pesta-as-del-menu')
    expect(await screen.findByRole('heading', { level: 2, name: 'Las secciones del menú' })).toBeInTheDocument()
  })

  it('ningún tema habla de pestañas del panel ni de tarjetas viejas de Ajustes', () => {
    for (const s of SECCIONES_DOCUMENTACION) {
      expect(s.texto).not.toMatch(/la pestaña [A-ZÉ]|pestañas de datos/)
      expect(s.texto).not.toMatch(/Ajustes → (Reputación|Versión|DNS)(?! resolutores| del IDS)/)
    }
  })

  it('el buscador filtra el índice sin distinguir tildes', async () => {
    montar('/documentacion')
    await screen.findByRole('heading', { level: 2, name: 'Cómo moverse por el panel' })
    const buscador = screen.getByRole('searchbox', { name: 'Buscar en la documentación' })

    fireEvent.change(buscador, { target: { value: 'xyzzy-nada' } })
    expect(screen.getByText(/Ningún tema coincide/)).toBeInTheDocument()

    fireEvent.change(buscador, { target: { value: 'actualizaciones y recuperacion' } })
    const indice = screen.getByRole('navigation', { name: 'Índice de la documentación' })
    expect(within(indice).getByRole('button', { name: 'Versión, actualizaciones y recuperación' })).toBeInTheDocument()
  })
})
