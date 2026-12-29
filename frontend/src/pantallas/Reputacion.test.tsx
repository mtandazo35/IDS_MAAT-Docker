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

describe('Reputacion: Tus IPs públicas como en la página anterior', () => {
  it('candidatos con Cuarentena, qué toca hacer ahora e historial de listas negras', async () => {
    const conAnalisis = {
      ...inicioEjemplo,
      dnsbl: {
        '198.51.100.10': {
          ts: 1734960000,
          n_listadas: 1,
          ips: { '198.51.100.10': { listas: ['Lista de ejemplo'] } },
          eventos: [
            { ts: 1734900000, ip: '198.51.100.10', ev: 'entra', lista: 'Lista de ejemplo' },
            { ts: 1734950000, ip: '198.51.100.11', ev: 'sale', lista: 'Otra lista', estuvo: 7200 },
          ],
        },
      },
      analisis: {
        '198.51.100.10': {
          con_categorias: true,
          causantes: [
            { clave: 'p001|10.0.0.5', ip: '10.0.0.5', motivos: ['3 alertas por 25/tcp'], riesgo: 7, en_cuarentena: false },
            { clave: 'p001|10.0.0.6', ip: '10.0.0.6', motivos: ['1 de spam'], riesgo: 2, en_cuarentena: true },
          ],
          listado: { solo_infra: false, por_que: 'correo saliente', culpables: [] },
          salida: {
            estado: 'espera',
            titulo: 'Todavía no conviene pedir la salida',
            detalle: 'Lleva 2 día(s) sin abuso saliente y hacen falta 7.',
            tendencia: { pico: 4, hoy: 1, desde_pico: 3 },
            listas: [{ nombre: 'Lista de ejemplo', politica: 'hay que pedirla', url: 'https://example.org/', nota: 'pide pruebas' }],
            expediente: '',
            plan: null,
          },
        },
      },
    }
    const sesion = { ...sesionEjemplo, permisos: [...sesionEjemplo.permisos, 'cuarentena.enviar'] }
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = typeof input === 'string' ? input : input.toString()
      if (url.startsWith('/api/v1/sesion')) return Promise.resolve(crearRespuesta(sesion))
      if (url.startsWith('/api/v1/redes-publicas/estado')) {
        return Promise.resolve(crearRespuesta({ ok: true, revisando: [] }))
      }
      if (url.startsWith('/api/v1/redes-publicas')) {
        return Promise.resolve(crearRespuesta({ ok: true, redes: {}, origen: {} }))
      }
      if (url === '/api/v1/cuarentena/ips' && init?.method === 'POST') {
        return Promise.resolve(crearRespuesta({ ok: true, mensaje: '10.0.0.5 enviado.' }))
      }
      if (url.startsWith('/api/v1/reputacion')) return Promise.resolve(crearRespuesta(conAnalisis))
      return Promise.resolve(crearRespuesta({ ok: true }))
    })
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/reputacion']}>
          <RutasAplicacion />
        </MemoryRouter>
      </QueryClientProvider>,
    )
    expect(await screen.findByText(/Quién lo está causando \(2\)/)).toBeInTheDocument()
    expect(screen.getByText('✓ ya en cuarentena')).toBeInTheDocument()
    expect(screen.getByText(/Qué toca hacer ahora: Todavía no conviene pedir la salida/)).toBeInTheDocument()
    expect(screen.getByText(/ningún CPE de este nodo aparece haciendo eso/)).toBeInTheDocument()
    expect(screen.getByText(/Historial de listas negras \(2 movimiento/)).toBeInTheDocument()
    const historial = screen.getByRole('table', { name: 'Historial de listas negras', hidden: true })
    expect(historial).toHaveTextContent('SALIÓ')
    expect(historial).toHaveTextContent('estuvo 2 h')
    fireEvent.click(screen.getByRole('button', { name: 'Cuarentena' }))
    fireEvent.click(await screen.findByRole('button', { name: 'Enviar' }))
    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledWith('/api/v1/cuarentena/ips', expect.objectContaining({ method: 'POST' }))
    })
    const envio = fetchSpy.mock.calls.find(([u, i]) => u === '/api/v1/cuarentena/ips' && i?.method === 'POST')
    expect(JSON.parse(String(envio?.[1]?.body))).toMatchObject({ ip: 'p001|10.0.0.5', score: 7, lista: 'normal' })
  })
})

describe('Reputacion: edición comercial (issue #23)', () => {
  it('sin listas negras que consultar no dice que la red esté limpia', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = typeof input === 'string' ? input : input.toString()
      if (url.startsWith('/api/v1/sesion')) return Promise.resolve(crearRespuesta(sesionEjemplo))
      if (url.startsWith('/api/v1/redes-publicas/estado')) {
        return Promise.resolve(crearRespuesta({ ok: true, revisando: [] }))
      }
      if (url.startsWith('/api/v1/redes-publicas')) {
        return Promise.resolve(crearRespuesta({ ok: true, redes: {}, origen: {} }))
      }
      if (url.startsWith('/api/v1/reputacion')) {
        return Promise.resolve(
          crearRespuesta({
            ...inicioEjemplo,
            dnsbl: { '198.51.100.10': { ts: 1734960000, n_listadas: 0, omitidas: ['Lista X'], sin_consultar: true } },
          }),
        )
      }
      return Promise.resolve(crearRespuesta({ ok: true }))
    })
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/reputacion']}>
          <RutasAplicacion />
        </MemoryRouter>
      </QueryClientProvider>,
    )
    expect(await screen.findByText(/Sin consultar por licencia.*Lista X/)).toBeInTheDocument()
    expect(screen.queryByText(/Ninguna dirección en listas de bloqueo/)).not.toBeInTheDocument()
  })
})

describe('Reputacion: Hallazgos en mi red (Shadowserver, issue #22)', () => {
  function montar(hallazgos: unknown) {
    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = typeof input === 'string' ? input : input.toString()
      if (url.startsWith('/api/v1/sesion')) return Promise.resolve(crearRespuesta(sesionEjemplo))
      if (url.startsWith('/api/v1/redes-publicas/estado')) {
        return Promise.resolve(crearRespuesta({ ok: true, revisando: [] }))
      }
      if (url.startsWith('/api/v1/redes-publicas')) {
        return Promise.resolve(crearRespuesta({ ok: true, redes: {}, origen: {} }))
      }
      if (url.startsWith('/api/v1/hallazgos-red')) return Promise.resolve(crearRespuesta(hallazgos))
      if (url.startsWith('/api/v1/reputacion')) return Promise.resolve(crearRespuesta(inicioEjemplo))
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
  }

  it('sin clave explica cómo pedir el alta con el enlace oficial', async () => {
    montar({ ok: true, configurada: false, estado: 'sin-clave', reintento: null, actualizado: null,
             alta: 'https://www.shadowserver.org/what-we-do/network-reporting/get-reports/', hallazgos: [] })
    const enlace = await screen.findByRole('link', { name: /Cómo pedir el alta en Shadowserver/ })
    expect(enlace).toHaveAttribute('href', 'https://www.shadowserver.org/what-we-do/network-reporting/get-reports/')
    expect(screen.getByText(/solo tus propios rangos/)).toBeInTheDocument()
  })

  it('tabla por punto y tipo, con filtros', async () => {
    const base = { informe: 'scan_ssh', nombre: 'Servicio expuesto: SSH', puerto: '22', protocolo: 'tcp',
                   detalle: 'ssh', primera: '2026-12-25T10:00:00-05:00', ultima: '2026-12-25T10:00:00-05:00', veces: 1 }
    montar({ ok: true, configurada: true, estado: 'valido', reintento: null, actualizado: '2026-12-26T01:00:00-05:00',
             alta: 'https://www.shadowserver.org/', hallazgos: [
               { ...base, ip: '192.0.2.10', pid: 'p001', punto: 'Punto Norte' },
               { ...base, ip: '192.0.2.20', pid: 'p002', punto: 'Punto Sur', informe: 'sinkhole-events',
                 nombre: 'Equipo infectado (sinkhole)', puerto: '51234', detalle: 'andromeda' },
             ] })
    expect(await screen.findByText('192.0.2.10')).toBeInTheDocument()
    expect(screen.getByText('192.0.2.20')).toBeInTheDocument()
    expect(screen.getByText('al día')).toBeInTheDocument()
    expect(screen.getByText(/uso interno/)).toBeInTheDocument()

    fireEvent.change(screen.getByLabelText('Filtrar por punto'), { target: { value: 'p002' } })
    await waitFor(() => expect(screen.queryByText('192.0.2.10')).not.toBeInTheDocument())
    expect(screen.getByText('192.0.2.20')).toBeInTheDocument()

    fireEvent.change(screen.getByLabelText('Filtrar por punto'), { target: { value: '' } })
    fireEvent.change(screen.getByLabelText('Filtrar por tipo'), { target: { value: 'Servicio expuesto: SSH' } })
    await waitFor(() => expect(screen.queryByText('192.0.2.20')).not.toBeInTheDocument())
    expect(screen.getByText('192.0.2.10')).toBeInTheDocument()
  })
})
