import { fireEvent, render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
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

  it('cada color es un nivel respecto al pico: verde bajo, naranja medio y rojo alto', () => {
    const { container } = render(<LineaTiempo {...base} intervalos={[[999000, 10], [999001, 40], [999002, 100]]} />)
    const colores = [...container.querySelectorAll('.tl-bar')].map((b) => b.getAttribute('fill'))
    expect(colores).toEqual(['#1baf7a', '#eb6834', '#e34948'])
  })

  it('pulsar una barra la deja fija con el enlace a sus eventos, y volver a pulsarla la suelta', () => {
    render(
      <MemoryRouter>
        <LineaTiempo {...base} enlaceEventos={(desde, hasta) => `/eventos?desde=${desde}&hasta=${hasta}`} />
      </MemoryRouter>,
    )
    const grafica = screen.getByRole('img')
    fireEvent.click(grafica, { clientX: 1000 })
    const enlace = screen.getByRole('link', { name: /Ver esos eventos/ })
    expect(enlace).toHaveAttribute('href', `/eventos?desde=${999003 * 1800}&hasta=${999004 * 1800}`)
    fireEvent.click(grafica, { clientX: 1000 })
    expect(screen.queryByRole('link')).not.toBeInTheDocument()
  })

  it('pulsar un color de la leyenda atenúa los demás niveles', () => {
    const { container } = render(<LineaTiempo {...base} intervalos={[[999000, 10], [999001, 40], [999002, 100]]} />)
    const opacidades = () => [...container.querySelectorAll('.tl-bar')].map((b) => b.getAttribute('fill-opacity'))
    fireEvent.click(screen.getByRole('button', { name: /^Alto/ }))
    expect(opacidades()).toEqual(['0.35', '0.35', '1'])
    fireEvent.click(screen.getByRole('button', { name: /^Alto/ }))
    expect(opacidades()).toEqual(['1', '1', '1'])
  })

  it('sin alertas se dibuja vacía', () => {
    const { container } = render(<LineaTiempo {...base} intervalos={[]} />)
    expect(container.querySelectorAll('.tl-bar')).toHaveLength(0)
  })
})
