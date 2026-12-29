import { act, render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { ponerAnimaciones } from '../../lib/movimiento'
import { NumeroAnimado } from './NumeroAnimado'

function permitirMovimiento() {
  vi.stubGlobal('matchMedia', () => ({ matches: true, addEventListener: () => {}, removeEventListener: () => {} }))
}

describe('NumeroAnimado', () => {
  afterEach(() => {
    vi.useRealTimers()
    vi.unstubAllGlobals()
    localStorage.clear()
    document.documentElement.removeAttribute('data-quieto')
  })

  it('cuenta hasta el valor y acaba exactamente en él, también al cambiar', () => {
    vi.useFakeTimers()
    permitirMovimiento()
    const { container, rerender } = render(<NumeroAnimado valor="21.591" />)
    act(() => void vi.advanceTimersByTime(100))
    expect(container.textContent).not.toBe('21.591')
    act(() => void vi.advanceTimersByTime(1000))
    expect(container.textContent).toBe('21.591')
    rerender(<NumeroAnimado valor="1.433+" />)
    act(() => void vi.advanceTimersByTime(1000))
    expect(container.textContent).toBe('1.433+')
  })

  it('lo que no es un entero no se toca', () => {
    permitirMovimiento()
    const { container, rerender } = render(<NumeroAnimado valor="—" />)
    expect(container.textContent).toBe('—')
    rerender(<NumeroAnimado valor="3,5 %" />)
    expect(container.textContent).toBe('3,5 %')
  })

  it('con las animaciones quitadas sale el valor de una vez y el documento queda marcado', () => {
    permitirMovimiento()
    ponerAnimaciones(false)
    render(<NumeroAnimado valor="834" />)
    expect(screen.getByText('834')).toBeInTheDocument()
    expect(document.documentElement).toHaveAttribute('data-quieto')
    ponerAnimaciones(true)
    expect(document.documentElement).not.toHaveAttribute('data-quieto')
  })
})
