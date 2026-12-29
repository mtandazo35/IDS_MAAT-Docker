import { fireEvent, render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { GraficaPaneles } from './GraficaPaneles'
import { MapaCalor } from './MapaCalor'

describe('GraficaPaneles', () => {
  const pintar = () =>
    render(
      <GraficaPaneles
        etiqueta="Prueba"
        eje={['01/12', '02/12', '03/12']}
        marcas={new Set([1])}
        paneles={[
          { titulo: 'Ataques', valores: [10, 0, 40], color: 'blue', tipo: 'barras', alto: 120, promedio: 25, pico: true },
          { titulo: 'Abonados', valores: [1, 0, 4], color: 'blue', tipo: 'linea', alto: 50 },
        ]}
        detalle={(i) => `detalle ${i}`}
      />,
    )

  it('dibuja barras, promedio, pico y las marcas de los días', () => {
    const { container } = pintar()
    expect(container.querySelectorAll('.tl-bar')).toHaveLength(2)
    expect(container.querySelectorAll('[data-promedio]')).toHaveLength(1)
    expect(container.querySelectorAll('[data-marca]')).toHaveLength(1)
    expect(screen.getByText('40 · 03/12')).toBeInTheDocument()
  })

  it('un momento sin medir corta la línea en vez de bajarla a cero', () => {
    const { container } = render(
      <GraficaPaneles
        etiqueta="Hueco"
        eje={['a', 'b', 'c', 'd', 'e']}
        paneles={[{ titulo: 'x', valores: [3, 4, 0, 5, 6], color: 'blue', tipo: 'linea', alto: 50 }]}
        sinDatos={(i) => i === 2}
        detalle={() => null}
      />,
    )
    expect(container.querySelectorAll('polyline')).toHaveLength(2)
    expect(container.querySelectorAll('[data-sin-datos]')).toHaveLength(1)
  })

  it('el detalle se recorre también con el teclado', () => {
    pintar()
    const g = screen.getByRole('img', { name: 'Prueba' })
    fireEvent.keyDown(g, { key: 'ArrowLeft' })
    expect(screen.getByText('detalle 2')).toBeInTheDocument()
    fireEvent.keyDown(g, { key: 'ArrowLeft' })
    expect(screen.getByText('detalle 1')).toBeInTheDocument()
    fireEvent.keyDown(g, { key: 'Escape' })
    expect(screen.queryByText(/detalle/)).not.toBeInTheDocument()
  })
})

describe('MapaCalor', () => {
  it('pinta lo bajo en verde, lo medio en naranja y lo alto en rojo', () => {
    render(
      <MapaCalor
        etiqueta="Niveles"
        filas={[{ nombre: 'Spam', valores: [20, 500, 1000] }]}
        columnas={['a', 'b', 'c'].map((x) => ({ corto: x, largo: x }))}
      />,
    )
    const colores = screen.getAllByRole('cell').map((c) => c.style.backgroundColor)
    expect(colores).toEqual(['rgb(27, 175, 122)', 'rgb(235, 104, 52)', 'rgb(227, 73, 72)'])
  })
  it('enseña la cifra de la casilla', () => {
    render(
      <MapaCalor
        etiqueta="Tipos"
        filas={[{ nombre: 'Spam', valores: [0, 12] }]}
        columnas={[
          { corto: '01/12', largo: '01/12' },
          { corto: '02/12', largo: '02/12' },
        ]}
      />,
    )
    fireEvent.mouseEnter(screen.getByRole('cell', { name: '02/12: 12' }))
    expect(document.querySelector('[data-prueba="detalle-calor"]')).toHaveTextContent('Spam · 02/12: 12 alertas')
  })
})
