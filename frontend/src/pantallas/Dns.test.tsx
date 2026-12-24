import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { describe, expect, it, vi } from 'vitest'
import { RutasAplicacion } from '../rutas/Router'

function crearRespuesta(datos: unknown, status = 200) {
  return new Response(JSON.stringify(datos), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

const sesionBase = {
  usuario: 'operador',
  nombre: 'Carlos Operador',
  rol: 'operador',
  permisos: ['resumen.ver', 'dns.ver', 'ajustes.dnsids'],
  puntos: [{ id: 'p001', nombre: 'Punto Norte' }],
  puede_todos: true,
  nodo_inicial: '_todos',
  sin_puntos: false,
  inicio: '/',
  empresa: { nombre: 'Empresa Ejemplo', tiene_logo: false },
  version: '2.0.0',
}

const estadoDns = {
  ok: true,
  activo: true,
  generado: 1798042200,
  puntos: [
    {
      pid: 'p001',
      nombre: 'Punto Norte',
      ip: '100.64.1.1',
      estado: 'encendido',
      uptime_s: 7200,
      qps: 1420.5,
      qps_max_24h: 1580.0,
      peticiones_24h: 4120500,
      peticiones_total: 18450200,
      bloqueadas_24h: 14820,
      nxdomain_24h: 89140,
      cache_pct: 64.2,
      tiempo_medio_ms: 18.4,
      descartadas_24h: 42,
      ataque: {
        activo: true,
        desde: 1798041600,
        motivo: 'Consultas por segundo elevadas',
      },
      tipos: [
        ['A', 2410200],
        ['AAAA', 1120400],
      ],
      serie: [
        [1798041000, 1120.4, 12.8, 95.4, 65.5],
        [1798041600, 1420.5, 18.4, 130.2, 64.2],
      ],
    },
  ],
}

describe('Dns', () => {
  it('muestra KPIs, tarjeta por punto, aviso de posible ataque y gráfica 24 h', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = typeof input === 'string' ? input : input.toString()
      if (url.startsWith('/api/v1/sesion')) return Promise.resolve(crearRespuesta(sesionBase))
      if (url.startsWith('/api/v1/dns/estado')) return Promise.resolve(crearRespuesta(estadoDns))
      return Promise.resolve(crearRespuesta({ ok: true }))
    })

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/dns']}>
          <RutasAplicacion />
        </MemoryRouter>
      </QueryClientProvider>,
    )

    expect(await screen.findByText('Punto Norte')).toBeInTheDocument()
    expect(screen.getByText('Peticiones / s ahora')).toBeInTheDocument()
    expect(screen.getByText('Puntos con posible ataque')).toBeInTheDocument()
    expect(screen.getByText(/Posible ataque desde/)).toBeInTheDocument()
    expect(screen.getByText('Consultas por segundo elevadas')).toBeInTheDocument()
    expect(screen.getByText(/1\.421 peticiones\/s/)).toBeInTheDocument()
    expect(screen.queryByText(/QPS|>=/)).not.toBeInTheDocument()
    expect(screen.getByRole('img', { name: /Tráfico DNS de 24 h en Punto Norte/ })).toBeInTheDocument()
    expect(screen.getByText(/A: 2\.410\.200/)).toBeInTheDocument()
  })

  it('con activo null dice que no se pudo saber el estado (no «apagado») y pondera el % caché', async () => {
    const dosPuntos = {
      ...estadoDns,
      activo: null,
      puntos: [
        { ...estadoDns.puntos[0], peticiones_24h: 9000, cache_pct: 80, ataque: { activo: false, desde: null, motivo: '' } },
        { ...estadoDns.puntos[0], pid: 'p002', nombre: 'Punto Sur', peticiones_24h: 1000, cache_pct: 20, ataque: { activo: false, desde: null, motivo: '' } },
      ],
    }
    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = typeof input === 'string' ? input : input.toString()
      if (url.startsWith('/api/v1/sesion')) return Promise.resolve(crearRespuesta(sesionBase))
      if (url.startsWith('/api/v1/dns/estado')) return Promise.resolve(crearRespuesta(dosPuntos))
      return Promise.resolve(crearRespuesta({ ok: true }))
    })

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/dns']}>
          <RutasAplicacion />
        </MemoryRouter>
      </QueryClientProvider>,
    )

    expect(await screen.findByText(/No se pudo saber el estado del DNS/)).toBeInTheDocument()
    expect(screen.queryByText('El DNS del IDS está apagado')).not.toBeInTheDocument()
    // (80 × 9000 + 20 × 1000) / 10000 = 74 % (la media simple daría 50 %)
    expect(screen.getByText('74 %')).toBeInTheDocument()
  })

  it('muestra estado vacío con enlace cuando el DNS del IDS está apagado', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = typeof input === 'string' ? input : input.toString()
      if (url.startsWith('/api/v1/sesion')) return Promise.resolve(crearRespuesta(sesionBase))
      if (url.startsWith('/api/v1/dns/estado')) {
        return Promise.resolve(crearRespuesta({ ok: true, activo: false, generado: 1798042200, puntos: [] }))
      }
      return Promise.resolve(crearRespuesta({ ok: true }))
    })

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/dns']}>
          <RutasAplicacion />
        </MemoryRouter>
      </QueryClientProvider>,
    )

    expect(await screen.findByText('El DNS del IDS está apagado')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: /Enciéndelo en Ajustes → DNS del IDS/ })).toHaveAttribute(
      'href',
      '/ajustes/dns-ids',
    )
  })

  it('bloquea la pantalla sin permiso dns.ver', async () => {
    const sesionSinPermiso = { ...sesionBase, permisos: ['resumen.ver'] }
    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = typeof input === 'string' ? input : input.toString()
      if (url.startsWith('/api/v1/sesion')) return Promise.resolve(crearRespuesta(sesionSinPermiso))
      return Promise.resolve(crearRespuesta({ ok: true }))
    })

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/dns']}>
          <RutasAplicacion />
        </MemoryRouter>
      </QueryClientProvider>,
    )

    await waitFor(() => {
      expect(screen.getByText('Sin permiso')).toBeInTheDocument()
    })
  })
})
