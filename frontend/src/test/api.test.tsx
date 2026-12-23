import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { consultarApi, estadoApi } from '../api/cliente'
import { ModalApiCaida } from '../componentes/ModalApiCaida'
import { Inicio } from '../rutas/Inicio'

function envolver(elemento: React.ReactNode) {
  return render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>{elemento}</QueryClientProvider>)
}
describe('API', () => {
  it('marca una caída de red y la recuperación', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockRejectedValueOnce(new TypeError('red')).mockResolvedValueOnce(new Response('{}'))
    await expect(consultarApi('/api/v1/version')).rejects.toMatchObject({ noDisponible: true })
    expect(estadoApi()).toBe(true)
    await consultarApi('/api/v1/salud')
    expect(estadoApi()).toBe(false)
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/version',
      expect.objectContaining({ credentials: 'same-origin' }),
    )
  })
  it('muestra el modal durante la caída y lo oculta al volver', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(new Response('', { status: 503 })).mockResolvedValue(new Response('{}'))
    await expect(consultarApi('/api/v1/version')).rejects.toThrow('API no disponible')
    envolver(<ModalApiCaida />)
    expect(screen.getByRole('alertdialog')).toBeInTheDocument()
    await waitFor(() => expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument())
  })
  it('muestra la versión del backend', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response(JSON.stringify({ api: 1, api_min: 1, version: 'prueba' })))
    envolver(<Inicio />)
    expect(await screen.findByText('Versión del backend: prueba')).toBeInTheDocument()
  })
})
