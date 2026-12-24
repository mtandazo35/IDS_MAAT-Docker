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
    expect(barras[1]).toHaveAttribute('fill', '#e34948')

    fireEvent.pointerMove(grafica, { clientX: 1000 })
    expect(container.querySelector('[data-prueba="detalle-barra"]')).toHaveTextContent('8 alertas')
    fireEvent.pointerLeave(grafica)
    expect(container.querySelector('[data-prueba="detalle-barra"]')).toBeNull()
  })

  it('con el último intervalo ya cerrado no atenúa nada', () => {
    const generado = new Date(999004 * 1800 * 1000).toISOString()
    render(<LineaTiempo {...base} generado={generado} />)
    expect(screen.queryByText(/intervalo en curso/)).not.toBeInTheDocument()
  })

  it('sin alertas se dibuja vacía', () => {
    const { container } = render(<LineaTiempo {...base} intervalos={[]} />)
    expect(container.querySelectorAll('.tl-bar')).toHaveLength(0)
  })
})
