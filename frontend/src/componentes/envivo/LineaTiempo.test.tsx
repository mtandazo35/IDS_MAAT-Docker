import { fireEvent, render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { LineaTiempo } from './LineaTiempo'

const base = {
  intervaloS: 1800,
  ventanaMin: 120,
  cobertura: 'últimas 2 horas',
  intervalos: [[999000, 10], [999001, 30], [999003, 8]] as [number, number][],
}

describe('Línea de tiempo', () => {
  it('resume total, promedio y pico, sin contar en el promedio el intervalo en curso', () => {
    const generado = new Date((999003 * 1800 + 600) * 1000).toISOString()
    const { container } = render(<LineaTiempo {...base} generado={generado} />)
    const grafica = screen.getByRole('img', { name: /48 en total, pico de 30/ })
    // 10, 30 y 0 cerrados: promedio 13; el 8 del intervalo en curso queda fuera
    expect(screen.getByText('Promedio', { selector: 'dt' }).parentElement).toHaveTextContent('13')
    expect(screen.getByText(/intervalo en curso/)).toBeInTheDocument()
    const barras = container.querySelectorAll('.tl-bar')
    expect(barras).toHaveLength(3)
    expect(barras[2]).toHaveAttribute('fill-opacity', '0.45')
    // con tres intervalos no hay con qué comparar: ninguno se marca
    expect(barras[1]).toHaveAttribute('fill', 'var(--ids-brand)')

    fireEvent.mouseMove(grafica, { clientX: 1000 })
    expect(container.querySelector('[data-prueba="detalle-barra"]')).toHaveTextContent('8 alertas')
    fireEvent.mouseLeave(grafica)
    expect(container.querySelector('[data-prueba="detalle-barra"]')).toBeNull()
  })

  it('con el último intervalo ya cerrado no atenúa nada', () => {
    const generado = new Date(999004 * 1800 * 1000).toISOString()
    render(<LineaTiempo {...base} generado={generado} />)
    expect(screen.queryByText(/intervalo en curso/)).not.toBeInTheDocument()
  })

  it('solo pinta en rojo lo que se sale de lo normal', () => {
    const ver = (intervalos: [number, number][]) => {
      const { container, unmount } = render(<LineaTiempo {...base} ventanaMin={150} intervalos={intervalos} />)
      const colores = [...container.querySelectorAll('.tl-bar')].map((b) => b.getAttribute('fill'))
      unmount()
      return colores
    }
    const azul = 'var(--ids-brand)'
    expect(ver([[999000, 100], [999001, 105], [999002, 98], [999003, 110], [999004, 102]])).toEqual(Array(5).fill(azul))
    expect(ver([[999000, 100], [999001, 105], [999002, 98], [999003, 400], [999004, 102]])[3]).toBe('#e34948')
  })

  it('sin alertas se dibuja vacía', () => {
    const { container } = render(<LineaTiempo {...base} intervalos={[]} />)
    expect(container.querySelectorAll('.tl-bar')).toHaveLength(0)
  })
})
