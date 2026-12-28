import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { RutasAplicacion } from '../rutas/Router'

function crearRespuesta(datos: unknown, status = 200) {
  return new Response(JSON.stringify(datos), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

const sesionEjemplo = {
  usuario: 'operador',
  nombre: 'Carlos Operador',
  rol: 'admin',
  permisos: ['resumen.conducta', 'resumen.conducta_generar', 'resumen.informe'],
  puntos: [{ id: 'p001', nombre: 'Punto Norte' }],
  puede_todos: true,
  nodo_inicial: 'p001',
  sin_puntos: false,
  inicio: '/',
  empresa: { nombre: 'Empresa Ejemplo', tiene_logo: false },
  version: '2.0.0',
}

const conductaEjemplo = {
  ok: true,
  pendiente: false,
  reporte: { dias: 7, generado: 1766518000, lineas: 12000 },
  q: '',
  filas: [
    {
      ip: '192.0.2.40',
      nodo: 'p001',
      alertas: 85,
      dias: 3,
      ultima: 1766518000,
      destinos_n: 12,
      firmas: [['Botnet CnC', 85]],
      puertos: [['23', 85]],
      malos: [['malo.example.com', 10]],
      dominios: [['malo.example.com', 10]],
      destinos: [['198.51.100.10', 85]],
      _cat: 'botnet',
    },
  ],
  categorias: ['botnet'],
  por_categoria: { botnet: 1 },
  alertas: 85,
  graves: 1,
  firmas_ruidosas: [],
  actividad: [
    {
      ip: '192.0.2.40',
      nodo: 'p001',
      alertas: 85,
      dias: 3,
      ultima: 1766518000,
      destinos_n: 12,
      malos: [['malo.example.com', 10]],
      dominios: [['malo.example.com', 10]],
      _cat: 'botnet',
    },
  ],
  total: 1,
  pagina: 1,
  paginas: 1,
  por_pagina: 10,
}

describe('Conducta', () => {
  afterEach(() => {
    vi.restoreAllMocks()
  })

  it('muestra categorías, detalle en modal y permite regenerar el reporte', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = typeof input === 'string' ? input : input.toString()
      if (url.startsWith('/api/v1/sesion')) return Promise.resolve(crearRespuesta(sesionEjemplo))
      if (url.startsWith('/api/v1/conducta/regenerar') && init?.method === 'POST') {
        return Promise.resolve(crearRespuesta({ ok: true }))
      }
      if (url.startsWith('/api/v1/conducta')) return Promise.resolve(crearRespuesta(conductaEjemplo))
      return Promise.resolve(crearRespuesta({ ok: true }))
    })

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/conducta']}>
          <RutasAplicacion />
        </MemoryRouter>
      </QueryClientProvider>,
    )

    await waitFor(() => {
      expect(screen.getAllByText('192.0.2.40').length).toBeGreaterThanOrEqual(1)
    })

    expect(screen.getByText('Descargar CSV')).toBeInTheDocument()
    expect(screen.getByText('Generar informe PDF')).toBeInTheDocument()

    // «Ver detalle» sale en la tabla de actividad (arriba, alineada con las de categoría) y en la de su categoría
    const detalles = screen.getAllByRole('button', { name: /Ver detalle/i })
    expect(detalles).toHaveLength(2)
    fireEvent.click(detalles[0])
    await waitFor(() => {
      expect(screen.getByRole('dialog')).toBeInTheDocument()
      expect(screen.getByText('Conducta de 192.0.2.40')).toBeInTheDocument()
    })
    // Dominios más consultados: lista ordenada (no texto con comas) y marca «sospechoso» si también es malo
    const dialogo = screen.getByRole('dialog')
    expect(within(dialogo).getByText('Dominios más consultados')).toBeInTheDocument()
    expect(within(dialogo).getByText('sospechoso')).toBeInTheDocument()
    expect(within(dialogo).queryByText(/malo\.example\.com \(10\)/)).not.toBeInTheDocument()

    fireEvent.click(screen.getAllByRole('button', { name: 'Cerrar' })[0])
    fireEvent.click(screen.getByRole('button', { name: /Generar ahora/i }))

    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledWith(
        expect.stringContaining('/api/v1/conducta/regenerar'),
        expect.objectContaining({ method: 'POST' }),
      )
    })

    // Sin el campo victimas_phishing (panel viejo) muestra sección vacía
    expect(screen.getByText('Sin víctimas de phishing en la ventana del reporte')).toBeInTheDocument()
  })

  it('muestra la tabla de víctimas de phishing cuando el reporte incluye victimas_phishing', async () => {
    const conVictimas = {
      ...conductaEjemplo,
      victimas_phishing: [
        {
          pid: 'p001',
          ip: '192.0.2.77',
          cliente: 'Cliente Ejemplo',
          dominios: [
            ['ejemplo-phish.test', 3],
            ['otro-phish.test', 1],
          ],
          visitas: 4,
          primera: 1766510000,
          ultima: 1766518000,
          origen: ['firma', 'dns'],
        },
      ],
    }

    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = typeof input === 'string' ? input : input.toString()
      if (url.startsWith('/api/v1/sesion')) return Promise.resolve(crearRespuesta(sesionEjemplo))
      if (url.startsWith('/api/v1/conducta')) return Promise.resolve(crearRespuesta(conVictimas))
      return Promise.resolve(crearRespuesta({ ok: true }))
    })

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/conducta']}>
          <RutasAplicacion />
        </MemoryRouter>
      </QueryClientProvider>,
    )

    expect(await screen.findByText('Víctimas de phishing')).toBeInTheDocument()
    expect(screen.getByText('192.0.2.77')).toBeInTheDocument()
    expect(screen.getByText('Cliente Ejemplo')).toBeInTheDocument()
    expect(screen.getByText('ejemplo-phish.test')).toBeInTheDocument()
    expect(screen.getByText('+1')).toBeInTheDocument()
    expect(screen.getByText('Firma')).toBeInTheDocument()
    expect(screen.getByText('DNS')).toBeInTheDocument()
  })

  it('muestra la columna IA en víctimas de phishing y permite agregar a nunca bloquear con permiso ajustes.dnsids', async () => {
    const sesionConDnsIds = {
      ...sesionEjemplo,
      permisos: [...sesionEjemplo.permisos, 'ajustes.dnsids'],
    }
    const conIa = {
      ...conductaEjemplo,
      victimas_phishing: [
        {
          pid: 'p001',
          ip: '192.0.2.77',
          cliente: 'Cliente Ejemplo',
          dominios: [['telemetria.example.com', 3]],
          visitas: 3,
          primera: 1766510000,
          ultima: 1766518000,
          origen: ['dns'],
          ia: {
            'telemetria.example.com': {
              veredicto: 'legitimo',
              motivo: 'Telemetría oficial de Smart TV.',
              revisado: 1766518000,
              modelo: 'llama-3.3-70b-versatile',
            },
          },
        },
        {
          pid: 'p001',
          ip: '192.0.2.88',
          cliente: 'Otro Cliente',
          dominios: [['phish-real.test', 2]],
          visitas: 2,
          primera: 1766510000,
          ultima: 1766518000,
          origen: ['firma'],
          ia: {
            'phish-real.test': {
              veredicto: 'malicioso',
              motivo: 'Suplanta portal bancario.',
              revisado: 1766518000,
              modelo: 'llama-3.3-70b-versatile',
            },
          },
        },
      ],
    }

    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = typeof input === 'string' ? input : input.toString()
      if (url.startsWith('/api/v1/sesion')) return Promise.resolve(crearRespuesta(sesionConDnsIds))
      if (url.startsWith('/api/v1/conducta')) return Promise.resolve(crearRespuesta(conIa))
      if (url === '/api/v1/ajustes/dns-ids/nunca' && init?.method === 'POST') {
        return Promise.resolve(crearRespuesta({ ok: true }))
      }
      return Promise.resolve(crearRespuesta({ ok: true }))
    })

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/conducta']}>
          <RutasAplicacion />
        </MemoryRouter>
      </QueryClientProvider>,
    )

    expect(await screen.findByText('Parece legítimo')).toBeInTheDocument()
    expect(screen.getByText('Malicioso')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Agregar a nunca bloquear: telemetria.example.com' }))
    expect(await screen.findByRole('dialog')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Agregar a nunca bloquear' }))

    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledWith(
        '/api/v1/ajustes/dns-ids/nunca',
        expect.objectContaining({
          method: 'POST',
          body: JSON.stringify({
            dominio: 'telemetria.example.com',
            nota: 'IA: Telemetría oficial de Smart TV.',
          }),
        }),
      )
    })
    expect(await screen.findByText('Dominio agregado a nunca bloquear')).toBeInTheDocument()
  })

  it('muestra la sección DNS con las consultas a dominios bloqueados por fuente, dominio y abonado', async () => {
    const conDns = {
      ...conductaEjemplo,
      reporte: {
        ...conductaEjemplo.reporte,
        dns: {
          hay_datos: true,
          total: 12,
          abonados_n: 2,
          por_fuente: [
            { fuente: 'phishing', nombre: 'Phishing', consultas: 10 },
            { fuente: 'malware', nombre: 'Malware y C2 (feeds)', consultas: 2 },
          ],
          top: [
            {
              dominio: 'banco-falso.example.net',
              fuente: 'phishing',
              nombre: 'Phishing',
              consultas: 9,
              abonados: 2,
              primera: '2026-12-23',
              ultima: '2026-12-26',
            },
          ],
          abonados: [
            {
              ip: '192.0.2.41',
              nodo: 'p001',
              consultas: 9,
              fuentes: ['phishing', 'malware'],
              dominio: 'banco-falso.example.net',
              primera: '2026-12-24',
              ultima: '2026-12-26',
            },
          ],
        },
      },
    }
    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = typeof input === 'string' ? input : input.toString()
      if (url.startsWith('/api/v1/sesion')) return Promise.resolve(crearRespuesta(sesionEjemplo))
      if (url.startsWith('/api/v1/conducta')) return Promise.resolve(crearRespuesta(conDns))
      return Promise.resolve(crearRespuesta({ ok: true }))
    })
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/conducta']}>
          <RutasAplicacion />
        </MemoryRouter>
      </QueryClientProvider>,
    )

    const tarjeta = await screen.findByText('DNS: consultas a dominios bloqueados')
    const seccion = tarjeta.closest('#conducta-dns') as HTMLElement
    expect(seccion).not.toBeNull()
    expect(within(seccion).getByText('Phishing: 10')).toBeInTheDocument()
    expect(within(seccion).getByText('Malware y C2 (feeds): 2')).toBeInTheDocument()
    expect(within(seccion).getAllByText('banco-falso.example.net').length).toBe(2)
    expect(within(seccion).getByText('192.0.2.41')).toBeInTheDocument()
    expect(within(seccion).getByText('23/12/2026')).toBeInTheDocument()
    expect(within(seccion).queryByText('Sin datos de DNS para este periodo')).not.toBeInTheDocument()
  })

  it('sin datos de DNS lo dice, sin inventar ceros en una tabla', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = typeof input === 'string' ? input : input.toString()
      if (url.startsWith('/api/v1/sesion')) return Promise.resolve(crearRespuesta(sesionEjemplo))
      if (url.startsWith('/api/v1/conducta'))
        return Promise.resolve(
          crearRespuesta({ ...conductaEjemplo, reporte: { ...conductaEjemplo.reporte, dns: { hay_datos: false } } }),
        )
      return Promise.resolve(crearRespuesta({ ok: true }))
    })
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/conducta']}>
          <RutasAplicacion />
        </MemoryRouter>
      </QueryClientProvider>,
    )

    const tarjeta = await screen.findByText('DNS: consultas a dominios bloqueados')
    const seccion = tarjeta.closest('#conducta-dns') as HTMLElement
    expect(within(seccion).getByText('Sin datos de DNS para este periodo')).toBeInTheDocument()
    expect(within(seccion).queryByRole('table')).not.toBeInTheDocument()
  })

  it('genera el informe PDF avisando mientras tarda y muestra el motivo si falla', async () => {
    let responder: (r: Response) => void = () => {}
    const pedidas: string[] = []
    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = typeof input === 'string' ? input : input.toString()
      if (url.startsWith('/api/v1/sesion')) return Promise.resolve(crearRespuesta(sesionEjemplo))
      if (url.startsWith('/api/v1/informe.pdf')) {
        pedidas.push(url)
        return new Promise<Response>((resolver) => {
          responder = resolver
        })
      }
      if (url.startsWith('/api/v1/conducta')) return Promise.resolve(crearRespuesta(conductaEjemplo))
      return Promise.resolve(crearRespuesta({ ok: true }))
    })

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/conducta']}>
          <RutasAplicacion />
        </MemoryRouter>
      </QueryClientProvider>,
    )

    fireEvent.click(await screen.findByRole('button', { name: /Generar informe PDF/ }))
    expect(await screen.findByRole('button', { name: /Generando informe/ })).toBeDisabled()

    responder(new Response('<html></html>', { status: 503 }))
    expect(await screen.findByText('No se pudo generar el informe')).toBeInTheDocument()
    expect(screen.getByText(/Prueba con un solo punto o con menos días/)).toBeInTheDocument()
    expect(pedidas[0]).toContain('tipo=ejecutivo')

    fireEvent.change(screen.getByLabelText('Tipo de informe PDF'), { target: { value: 'detallado' } })
    fireEvent.click(screen.getByRole('button', { name: /Generar informe PDF/, hidden: true }))
    await vi.waitFor(() => expect(pedidas[1]).toContain('tipo=detallado'))
  })
})
