import { cleanup, render, screen } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'
import { ErrorPantalla } from './ErrorPantalla'

afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
})

function Rota(): never {
  throw new Error('dato inesperado')
}

it('una pantalla rota se avisa y no se arrastra a la siguiente', () => {
  vi.spyOn(console, 'error').mockImplementation(() => {})
  const { rerender } = render(<ErrorPantalla clave="/a"><Rota /></ErrorPantalla>)
  expect(screen.getByRole('alert')).toHaveTextContent('dato inesperado')
  rerender(<ErrorPantalla clave="/b"><p>otra pantalla</p></ErrorPantalla>)
  expect(screen.getByText('otra pantalla')).toBeInTheDocument()
})
