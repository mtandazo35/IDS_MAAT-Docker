import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { desenrollar, MapaDestinos } from './MapaDestinos'

const topologia = {
  type: 'Topology',
  objects: { countries: { type: 'GeometryCollection', geometries: [] } },
  arcs: [],
}

const mapa = { paises: { US: 4 }, total: 4, detalle: {}, origen: [-78.1, -1.8] as [number, number] }

function anchoVista(): number {
  const vb = screen.getByRole('img', { name: 'Mapa de destinos por país' }).getAttribute('viewBox') || ''
  return Number(vb.split(' ')[2])
}

describe('Mapa de destinos', () => {
  beforeEach(() => {
    sessionStorage.clear()
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(JSON.stringify(topologia), { status: 200, headers: { 'Content-Type': 'application/json' } }),
    )
  })

  it('repone la vista guardada en la pestaña y guarda la nueva', async () => {
    sessionStorage.setItem('mapa-destinos:vista', JSON.stringify({ v: { x: 100, y: 50, w: 500, h: 196 }, s: '' }))
    render(<MapaDestinos mapa={mapa} />)
    expect(screen.getByRole('img', { name: 'Mapa de destinos por país' })).toHaveAttribute(
      'viewBox',
      '100.0 50.0 500.0 196.0',
    )
    fireEvent.click(screen.getByRole('button', { name: 'Acercar mapa' }))
    expect(anchoVista()).toBeCloseTo(350, 0)
    await waitFor(() => {
      const guardada = JSON.parse(sessionStorage.getItem('mapa-destinos:vista') || '{}') as { v?: { w: number } }
      expect(guardada.v?.w).toBeCloseTo(350, 0)
    })
  })

  it('Ctrl + rueda hace zoom; la rueda sola no', () => {
    render(<MapaDestinos mapa={mapa} />)
    const svg = screen.getByRole('img', { name: 'Mapa de destinos por país' })
    expect(anchoVista()).toBe(1000)
    fireEvent.wheel(svg, { deltaY: -100 })
    expect(anchoVista()).toBe(1000)
    fireEvent.wheel(svg, { deltaY: -100, ctrlKey: true })
    expect(anchoVista()).toBeCloseTo(820, 0)
    fireEvent.wheel(svg, { deltaY: 100, ctrlKey: true })
    expect(anchoVista()).toBe(1000)
  })

  it('una vista guardada que no vale se ignora', () => {
    sessionStorage.setItem('mapa-destinos:vista', '{"v":{"x":"a"}}')
    render(<MapaDestinos mapa={mapa} />)
    expect(anchoVista()).toBe(1000)
  })

  it('los arcos llevan destello, se pueden parar y se quedan quietos si el equipo no quiere animaciones', async () => {
    const cuadrado = [[[0, 0], [1, 0], [1, 1], [0, 0]]]
    const conPais = () =>
      new Response(
        JSON.stringify({
          type: 'Topology',
          objects: { countries: { type: 'GeometryCollection', geometries: [{ type: 'Polygon', id: 840, arcs: [[0]] }] } },
          arcs: cuadrado,
        }),
      )
    vi.spyOn(globalThis, 'fetch').mockImplementation(() => Promise.resolve(conPais()))
    vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue(null)
    vi.stubGlobal('matchMedia', () => ({ matches: true, addEventListener: () => {}, removeEventListener: () => {} }))
    const { container, unmount } = render(<MapaDestinos mapa={mapa} />)
    await waitFor(() => expect(container.querySelector('[data-prueba="mapa-movimiento"]')).toBeInTheDocument())
    fireEvent.click(screen.getByRole('button', { name: 'Parar la animación del mapa' }))
    expect(container.querySelector('[data-prueba="mapa-movimiento"]')).not.toBeInTheDocument()
    expect(container.querySelector('[data-arco="US"]')).toBeInTheDocument()
    unmount()
    localStorage.clear()

    vi.stubGlobal('matchMedia', () => ({ matches: false, addEventListener: () => {}, removeEventListener: () => {} }))
    const quieto = render(<MapaDestinos mapa={mapa} />)
    await waitFor(() => expect(quieto.container.querySelector('[data-arco="US"]')).toBeInTheDocument())
    expect(quieto.container.querySelector('[data-prueba="mapa-movimiento"]')).not.toBeInTheDocument()
    vi.unstubAllGlobals()
  })

  it('la leyenda dice desde cuántas alertas es rojo, naranja o verde y cuántos países hay en cada uno', () => {
    render(<MapaDestinos mapa={{ ...mapa, paises: { US: 999, DE: 120, NL: 20, JP: 2 }, total: 1141 }} />)
    const leyenda = screen.getByRole('list', { name: 'Colores del mapa' })
    expect(leyenda).toHaveTextContent('Muchos ataques99 o más alertas · 2 países')
    expect(leyenda).toHaveTextContent('Medios9 a 98 alertas · 1 país')
    expect(leyenda).toHaveTextContent('Pocos1 a 8 alertas · 1 país')
  })

  it('los DNS anycast salen aparte, sin país físico, y sus alertas cuentan (issue #17)', () => {
    const conAnycast = {
      ...mapa,
      paises: { US: 4 },
      total: 1091,
      anycast: {
        categoria: 'Infraestructura global (anycast)',
        total: 1087,
        servicios: [
          { ip: '1.1.1.2', proveedor: 'Cloudflare', servicio: 'DNS que bloquea malware', geoip: 'AU',
            ubicacion: 'no verificada', alertas: 1073, ports: [['53/UDP', 1073]] as [string, number][],
            srcs: [], npt: 1, nsr: 3 },
          { ip: '2606:4700:4700::1112', proveedor: 'Cloudflare', servicio: 'DNS que bloquea malware', geoip: '',
            ubicacion: 'no verificada', alertas: 14, ports: [], srcs: [], npt: 0, nsr: 1 },
        ],
      },
    }
    render(<MapaDestinos mapa={conAnycast} />)
    const bloque = document.querySelector('[data-prueba="mapa-anycast"]') as HTMLElement
    expect(bloque).toHaveTextContent('Infraestructura global (anycast)')
    expect(bloque).toHaveTextContent(/1\.?087 alertas · ubicación física no verificada/)
    expect(bloque).toHaveTextContent('1.1.1.2 · Cloudflare · DNS que bloquea malware')
    expect(bloque).toHaveTextContent('GeoIP: Australia (no es la ubicación física)')
    expect(bloque).toHaveTextContent('GeoIP: sin dato (no es la ubicación física)')
    expect(bloque).toHaveTextContent('Ubicación física: no verificada')
    // el ranking de países solo cuenta lo que tiene país: 4 alertas en 1 país
    expect(screen.getByText(/^4 alertas · 1 país$/)).toBeInTheDocument()
  })

  it('sin anycast no aparece la categoría', () => {
    render(<MapaDestinos mapa={mapa} />)
    expect(document.querySelector('[data-prueba="mapa-anycast"]')).toBeNull()
  })

  it('un país que cruza el antimeridiano no deja una franja de lado a lado', () => {
    const rusia = [[170, 60], [179, 65], [-175, 66], [-170, 62], [178, 60], [170, 60]]
    const lon = desenrollar(rusia).map((p) => p[0])
    expect(lon).toEqual([170, 179, 185, 190, 178, 170])
    const antartida = [[170, -80], [-170, -89], [170, -80]]
    expect(desenrollar(antartida)).toBe(antartida)
  })
})
