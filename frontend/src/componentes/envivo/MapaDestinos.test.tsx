import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { MapaDestinos } from './MapaDestinos'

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
})
