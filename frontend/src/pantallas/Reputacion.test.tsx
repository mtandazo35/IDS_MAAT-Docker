import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { describe, expect, it, vi } from 'vitest'
import { RutasAplicacion } from '../rutas/Router'

function crearRespuesta(datos: unknown, status = 200) {
  return new Response(JSON.stringify(datos), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

const sesionEjemplo = {
  usuario: 'admin',
  nombre: 'Administrador',
  rol: 'admin',
  permisos: ['reputacion.ver', 'reputacion.consultar', 'reputacion.denunciar', 'ajustes.publicas'],
  puntos: [{ id: 'p001', nombre: 'Punto Norte' }],
  puede_todos: true,
  nodo_inicial: 'p001',
  sin_puntos: false,
  inicio: '/',
  empresa: { nombre: 'Empresa Ejemplo', tiene_logo: false },
  version: '2.0.0',
}

const inicioEjemplo = {
  ok: true,
  resultados: [],
  aviso: '',
  configurada: true,
  restantes: 950,
  restantes_red: 98,
  publicas: { p001: ['198.51.100.10'] },
  historial: { '198.51.100.10': { ultimo_score: 25, ultimo_ts: 1734960000 } },
  dnsbl: { '198.51.100.10': { ts: 1734960000, n_listadas: 0 } },
  cache: {},
  dias_sin_abuso: 5,
}

const busquedaEjemplo = {
  ok: true,
  aviso: '',
  resultados: [
    {
      ip: '203.0.113.44',
      origen: 'api',
      error: '',
      datos: {
        ip: '203.0.113.44',
        score: 85,
        pais: 'US',
        isp: 'Ejemplo Transit',
        dominio: 'ejemplo.com',
        uso: 'Data Center',
        tor: false,
        blanca: false,
        reportes: 19,
        denunciantes: 7,
        ultimo: '2026-12-23T14:00:00+00:00',
        cats: [[14, 10], [22, 9]],
        ejemplos: ['SSH brute force'],
        ts: 1734960000,
      },
    },
  ],
}

describe('Reputacion', () => {
  it('muestra IPs públicas y permite consultar una IP y denunciarla', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = typeof input === 'string' ? input : input.toString()
      if (url.startsWith('/api/v1/sesion')) return Promise.resolve(crearRespuesta(sesionEjemplo))
      if (url.startsWith('/api/v1/redes-publicas/estado')) {
        return Promise.resolve(crearRespuesta({ ok: true, revisando: [] }))
      }
      if (url.startsWith('/api/v1/redes-publicas')) {
        return Promise.resolve(crearRespuesta({ ok: true, redes: { p001: ['198.51.100.10'] }, origen: { p001: { '198.51.100.10': 'manual' } } }))
      }
      if (url.startsWith('/api/v1/reputacion/denuncias') && init?.method === 'POST') {
        return Promise.resolve(crearRespuesta({ ok: true, mensaje: 'Denuncia enviada a AbuseIPDB.' }))
      }
      if (url.includes('ips=203.0.113.44')) {
        return Promise.resolve(crearRespuesta(busquedaEjemplo))
      }
      if (url.startsWith('/api/v1/reputacion')) {
        return Promise.resolve(crearRespuesta(inicioEjemplo))
      }
      return Promise.resolve(crearRespuesta({ ok: false }, 404))
    })

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/reputacion']}>
          <RutasAplicacion />
        </MemoryRouter>
      </QueryClientProvider>,
    )

    await waitFor(() => {
      expect(screen.getByText('Tus IPs públicas')).toBeInTheDocument()
    })
    expect(screen.getAllByText('198.51.100.10').length).toBeGreaterThan(0)

    fireEvent.change(screen.getByLabelText('Buscar IP o red CIDR'), {
      target: { value: '203.0.113.44' },
    })
    fireEvent.click(screen.getByRole('button', { name: 'Buscar' }))

    await waitFor(() => {
      expect(screen.getByText('Confianza de abuso 85%')).toBeInTheDocument()
    })

    fireEvent.click(screen.getByRole('button', { name: 'Denunciar a AbuseIPDB' }))
    await waitFor(() => {
      expect(screen.getByText(/Denunciar 203\.0\.113\.44/i)).toBeInTheDocument()
    })
    fireEvent.click(screen.getByRole('button', { name: 'Denunciar' }))

    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledWith(
        '/api/v1/reputacion/denuncias',
        expect.objectContaining({ method: 'POST' }),
      )
    })
  })
})
