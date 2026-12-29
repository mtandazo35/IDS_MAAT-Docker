import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { describe, expect, it, vi } from 'vitest'
import { ModalBajaPunto } from '../componentes/puntos/ModalBajaPunto'
import { Copiar } from '../componentes/ui/Copiar'
import { RutasAplicacion } from '../rutas/Router'

function crearRespuesta(datos: unknown, status = 200) {
  return new Response(JSON.stringify(datos), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

const sesionAdmin = {
  usuario: 'admin',
  nombre: 'Administrador',
  rol: 'admin',
  permisos: [
    'resumen.ver',
    'puntos.ver',
    'puntos.crear',
    'puntos.borrar',
    'puntos.arrancar',
  ],
  puntos: [
    { id: 'p001', nombre: 'norte' },
    { id: 'p002', nombre: 'sur' },
  ],
  puede_todos: true,
  nodo_inicial: '_todos',
  sin_puntos: false,
  inicio: '/',
  empresa: { nombre: 'Empresa Ejemplo', tiene_logo: false },
  version: '2.0.0',
}

const listaPuntos = {
  ok: true,
  disco: {
    srv_ids_libre_pct: 40.0,
    total: 214748364800,
    usado: 128849018880,
    libre: 85899345920,
  },
  puntos: [
    {
      id: 'p001',
      nombre: 'norte',
      estado: 'activo',
      avisos: [],
      salud: {
        estado: 'operativa',
        etapas: [
          { id: 'vpn', nombre: 'VPN conectada', estado: 'ok', detalle: '' },
          { id: 'tzsp', nombre: 'TZSP recibido', estado: 'ok', detalle: '140 paq/s' },
        ],
        nota: '',
      },
      vpn: { clave: 'conectada', texto: 'conectado', motivo: 'MikroTik conectado desde 198.51.100.10' },
      espejo_pps: 140,
      espejo_ultimo: new Date().toISOString(),
      retencion: {
        desde: 1796101200,
        objetivo_dias: 45,
        dias: 22.1,
        anticipado: true,
        ultimo_anticipado: 1798038000,
        fuente: 'orquestador',
        bytes: 4509715660,
        disco_total: 214748364800,
        disco_libre: 85899345920,
        pct_disco: 2.1,
      },
      suricata: 'sano',
      alertas_24h: 32,
    },
    {
      id: 'p002',
      nombre: 'sur',
      estado: 'parado',
      avisos: ['SIN-ESPEJO'],
      salud: { estado: 'deshabilitada', etapas: [], nota: 'Punto parado' },
      vpn: { clave: 'parada', texto: 'parada', motivo: 'punto parado' },
      espejo_pps: null,
      espejo_ultimo: null,
      retencion: {
        desde: null,
        dias: null,
        anticipado: false,
        ultimo_anticipado: null,
        fuente: '',
        bytes: null,
        disco_total: 214748364800,
        disco_libre: 85899345920,
        pct_disco: null,
      },
      suricata: 'exited',
      alertas_24h: 0,
    },
  ],
  cola: { en_curso: null, pendientes: 0 },
  estado_actualizado: new Date().toISOString(),
  totales: { puntos: 2, operativos: 1, vpn_conectadas: 1, alertas_24h: 32 },
  capacidad: { reducido: 6 },
}

const opTerminada = {
  orden: 'punto.crear',
  titulo: 'Crear punto',
  pid: 'p003',
  terminada: true,
  ok: true,
  mensaje: 'Punto creado correctamente.',
  pasos: [{ nombre: 'Crear contenedores', estado: 'ok', dur_s: 3.2 }],
}

describe('Puntos (lista)', () => {
  it('muestra KPIs, cola, tabla y permite dar de alta y de baja un punto', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = typeof input === 'string' ? input : input.toString()
      const method = init?.method ?? 'GET'
      if (url.startsWith('/api/v1/sesion')) return Promise.resolve(crearRespuesta(sesionAdmin))
      if (url === '/api/v1/puntos' && method === 'GET') {
        return Promise.resolve(crearRespuesta(listaPuntos))
      }
      if (url === '/api/v1/puntos' && method === 'POST') {
        return Promise.resolve(crearRespuesta({ ok: true, op_id: '11111111-1111-4111-8111-111111111111' }, 202))
      }
      if (url === '/api/v1/puntos/p001' && method === 'DELETE') {
        return Promise.resolve(
          crearRespuesta(
            { ok: true, op_id: '22222222-2222-4222-8222-222222222222', orden: 'panel.baja', nota: '' },
            202,
          ),
        )
      }
      if (url.startsWith('/api/v1/operaciones/')) {
        return Promise.resolve(crearRespuesta(opTerminada))
      }
      return Promise.resolve(crearRespuesta({ ok: true }))
    })

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/puntos']}>
          <RutasAplicacion />
        </MemoryRouter>
      </QueryClientProvider>,
    )

    await waitFor(() => {
      expect(screen.getByText('norte')).toBeInTheDocument()
    })

    expect(screen.getByText('Puntos registrados')).toBeInTheDocument()
    expect(screen.getByText(/Disco del IDS: 120 GB de 200 GB usados \(40 % libre\)/)).toBeInTheDocument()
    expect(screen.getByText('4,2 GB')).toBeInTheDocument()
    // Uso y Retención van en columnas aparte; la retención dice los días de su máximo (el del punto)
    expect(screen.getByText('2,1 %')).toBeInTheDocument()
    expect(screen.getByRole('columnheader', { name: /Uso/ })).toBeInTheDocument()
    expect(screen.getByRole('columnheader', { name: /Retención/ })).toBeInTheDocument()
    expect(screen.getByText('22 de 45 días')).toBeInTheDocument()
    expect(screen.getByText('Máx. 30 días')).toBeInTheDocument()
    // el aviso de borrado anticipado por disco ya no se muestra (el dueño, 2026-12-24)
    expect(screen.queryByLabelText(/Hubo borrado anticipado por disco/)).not.toBeInTheDocument()
    // la barra es relativa al punto que más ocupa: norte (el único medido) la llena, en verde (40 % libre)
    const barra = document.querySelector('[data-barra-disco] > span') as HTMLElement
    expect(barra.style.width).toBe('100%')
    expect(barra.className).toContain('bg-ok')
    expect(screen.queryByText('Borrado anticipado')).not.toBeInTheDocument()
    expect(screen.getByText(/Cola del orquestador: libre/)).toBeInTheDocument()
    expect(screen.getByText('sur')).toBeInTheDocument()

    // Alta de punto
    fireEvent.click(screen.getByRole('button', { name: 'Agregar punto' }))
    const inputNombre = screen.getByLabelText(/Nombre del punto/i)
    fireEvent.change(inputNombre, { target: { value: 'oeste' } })
    fireEvent.click(screen.getByRole('button', { name: 'Crear punto' }))

    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledWith(
        '/api/v1/puntos',
        expect.objectContaining({ method: 'POST' }),
      )
    })

    await waitFor(() => {
      expect(screen.getByText('Punto creado correctamente.')).toBeInTheDocument()
    })
    expect(screen.getByRole('button', { name: 'Ver comandos en la ficha' })).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Entendido' }))

    // Baja de punto (requiere escribir el nombre exacto)
    fireEvent.click(screen.getByRole('button', { name: 'Eliminar: norte' }))
    const btnEliminar = screen.getByRole('button', { name: 'Eliminar' })
    expect(btnEliminar).toBeDisabled()

    const inputConfirmar = screen.getByLabelText(/Para confirmar, escribe el nombre del punto/i)
    fireEvent.change(inputConfirmar, { target: { value: 'norte' } })
    expect(btnEliminar).not.toBeDisabled()
    fireEvent.click(btnEliminar)

    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledWith(
        '/api/v1/puntos/p001',
        expect.objectContaining({
          method: 'DELETE',
          body: JSON.stringify({ confirmar: 'norte', limpiar_router: true }),
        }),
      )
    })
  })

  it('oculta acciones sin permiso cuando el usuario solo tiene puntos.ver', async () => {
    const sesionSoloVer = { ...sesionAdmin, rol: 'lectura', permisos: ['puntos.ver'] }
    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = typeof input === 'string' ? input : input.toString()
      if (url.startsWith('/api/v1/sesion')) return Promise.resolve(crearRespuesta(sesionSoloVer))
      if (url === '/api/v1/puntos') return Promise.resolve(crearRespuesta(listaPuntos))
      return Promise.resolve(crearRespuesta({ ok: true }))
    })

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/puntos']}>
          <RutasAplicacion />
        </MemoryRouter>
      </QueryClientProvider>,
    )

    await waitFor(() => {
      expect(screen.getByText('norte')).toBeInTheDocument()
    })

    expect(screen.queryByRole('button', { name: 'Agregar punto' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Eliminar: norte' })).not.toBeInTheDocument()
  })
})

describe('Modal de baja', () => {
  it('no borra lo escrito cuando el padre vuelve a pintar con el mismo punto', () => {
    const qc = new QueryClient()
    const modal = () => (
      <QueryClientProvider client={qc}>
        <ModalBajaPunto punto={{ id: 'p001', nombre: 'norte' }} onCerrar={() => {}} onEncolada={() => {}} />
      </QueryClientProvider>
    )
    const { rerender } = render(modal())
    fireEvent.change(screen.getByLabelText(/Para confirmar/), { target: { value: 'nor' } })
    rerender(modal())
    expect(screen.getByLabelText(/Para confirmar/)).toHaveValue('nor')
  })
})

describe('Copiar sin navigator.clipboard (panel por HTTP)', () => {
  it('usa el respaldo del navegador', async () => {
    const execCommand = vi.fn(() => true)
    Object.defineProperty(document, 'execCommand', { configurable: true, value: execCommand })
    expect(navigator.clipboard).toBeUndefined()
    render(<Copiar texto="192.0.2.10" />)
    fireEvent.click(screen.getByRole('button', { name: 'Copiar 192.0.2.10' }))
    expect(await screen.findByRole('button', { name: 'Copiado' })).toBeInTheDocument()
    expect(execCommand).toHaveBeenCalledWith('copy')
    expect(document.querySelector('textarea')).toBeNull()
    Reflect.deleteProperty(document, 'execCommand')
  })
})
