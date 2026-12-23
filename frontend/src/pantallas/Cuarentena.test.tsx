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
  permisos: [
    'cuarentena.ver',
    'cuarentena.enviar',
    'cuarentena.dns',
    'cuarentena.graduada',
    'cuarentena.masivo',
    'cuarentena.destinos',
    'cuarentena.confianza',
  ],
  puntos: [{ id: 'p001', nombre: 'Punto Norte' }],
  puede_todos: true,
  nodo_inicial: 'p001',
  sin_puntos: false,
  inicio: '/',
  empresa: { nombre: 'Empresa Ejemplo', tiene_logo: false },
  version: '2.0.0',
}

const cuarentenaEjemplo = {
  ok: true,
  datos: {
    generado: Math.floor(Date.now() / 1000) - 120,
    ventana_min: 1440,
    umbral_dns: 3,
    candidatos: [
      {
        ip: '192.0.2.15',
        router: 'p001',
        riesgo: 88,
        banda: 'ALTO',
        confianza: 'alta',
        n_evidencias: 3,
        evidencias: ['2 firmas CnC', 'destino en Feodo'],
        firma: 'ET MALWARE Mirai Botnet CnC',
        destinos: 2,
        puertos: 1,
        total_alertas: 42,
      },
    ],
    dns_candidatos: [],
  },
  listos: ['p001'],
  enviados: {
    'p001|192.0.2.99': {
      cuando: 1734960000,
      por: 'operador',
      lista: 'suricata-botnet',
      motivo: { firma: 'ET TROJAN Generic CnC', tipo: 'infeccion' },
    },
  },
  enviados_dns: {},
  enviados_graduada: {},
  destinos: [
    {
      ip: '198.51.100.77',
      pais: 'DE',
      categoria: 'Botnet C2',
      fuente: 'feodo',
      cpes: 2,
      alertas: 15,
      enviado: false,
    },
  ],
  destinos_confianza: ['203.0.113.53'],
}

const fichaEjemplo = {
  ok: true,
  ip: 'p001|192.0.2.15',
  pid: 'p001',
  categoria: 'Infección CnC',
  candidato: {
    ip: '192.0.2.15',
    router: 'p001',
    riesgo: 88,
    banda: 'ALTO',
    confianza: 'alta',
    n_evidencias: 2,
    evidencias: ['2 firmas CnC', 'destino en Feodo'],
    total_alertas: 42,
    firmas_cnc: 2,
    destinos: 2,
    puertos: 1,
    pruebas: [
      {
        sid: 2027865,
        rev: 1,
        sig: 'ET MALWARE Mirai Botnet CnC',
        ts: 1734960000,
        dst: '198.51.100.77',
        dport: 4444,
      },
    ],
    reputacion: [
      {
        ip: '198.51.100.77',
        fuente: 'feodo',
        categoria: 'C2',
        vigente: true,
        fetched_valid: 1734950000,
        expira: 1735040000,
      },
    ],
  },
  enviado: null,
}

describe('Cuarentena', () => {
  it('muestra candidatos, enviados, destinos y abre ficha de evidencia', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = typeof input === 'string' ? input : input.toString()
      if (url.startsWith('/api/v1/sesion')) return Promise.resolve(crearRespuesta(sesionEjemplo))
      if (url.startsWith('/api/v1/cuarentena/ficha')) {
        return Promise.resolve(crearRespuesta(fichaEjemplo))
      }
      if (url.startsWith('/api/v1/cuarentena/ips') && init?.method === 'POST') {
        return Promise.resolve(crearRespuesta({ ok: true, mensaje: '192.0.2.15 enviado a suricata-botnet.' }))
      }
      if (url.startsWith('/api/v1/cuarentena')) {
        return Promise.resolve(crearRespuesta(cuarentenaEjemplo))
      }
      return Promise.resolve(crearRespuesta({ ok: false }, 404))
    })

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/cuarentena']}>
          <RutasAplicacion />
        </MemoryRouter>
      </QueryClientProvider>,
    )

    await waitFor(() => {
      expect(screen.getByText('192.0.2.15')).toBeInTheDocument()
    })

    expect(screen.getByText('Cuarentena y control de CPEs')).toBeInTheDocument()
    expect(screen.getByText('192.0.2.99')).toBeInTheDocument()
    expect(screen.getByText('198.51.100.77')).toBeInTheDocument()
    expect(screen.getByText('203.0.113.53')).toBeInTheDocument()

    // Abrir ficha de evidencia
    fireEvent.click(screen.getByRole('button', { name: /Ver evidencia: 192\.0\.2\.15/i }))
    await waitFor(() => {
      expect(screen.getByText('Ficha de evidencia')).toBeInTheDocument()
    })
    expect(await screen.findByText(/Investigar \/ poner en cuarentena/i)).toBeInTheDocument()

    // Cerrar modal de ficha y probar enviar IP
    fireEvent.click(screen.getByRole('button', { name: 'Cerrar' }))
    fireEvent.click(screen.getByRole('button', { name: 'Enviar' }))
    await waitFor(() => {
      expect(screen.getByText('Enviar al MikroTik')).toBeInTheDocument()
    })
    const dialogBtns = screen.getAllByRole('button', { name: 'Enviar' })
    fireEvent.click(dialogBtns[dialogBtns.length - 1])

    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledWith(
        '/api/v1/cuarentena/ips',
        expect.objectContaining({ method: 'POST' }),
      )
    })
  })
})
