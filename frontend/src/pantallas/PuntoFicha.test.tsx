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

const sesionCompleta = {
  usuario: 'admin',
  nombre: 'Administrador',
  rol: 'admin',
  permisos: [
    'puntos.ver',
    'puntos.arrancar',
    'puntos.vpn_ver',
    'puntos.vpn_regenerar',
    'puntos.desbanear',
    'puntos.api',
    'puntos.prefijos',
    'puntos.telegram',
    'puntos.atacantes',
    'puntos.logs',
    'puntos.borrar',
  ],
  puntos: [{ id: 'p001', nombre: 'norte' }],
  puede_todos: true,
  nodo_inicial: 'p001',
  sin_puntos: false,
  inicio: '/',
  empresa: { nombre: 'Empresa Ejemplo', tiene_logo: false },
  version: '2.0.0',
}

const fichaEjemplo = {
  ok: true,
  punto: {
    id: 'p001',
    nombre: 'norte',
    resumen: {
      estado: 'activo',
      avisos: [],
      salud: {
        estado: 'operativa',
        etapas: [
          { id: 'vpn', nombre: 'VPN conectada', estado: 'ok', detalle: '198.51.100.10' },
          { id: 'tzsp', nombre: 'TZSP recibido', estado: 'ok', detalle: '210 paq/s' },
        ],
        nota: '',
      },
      espejo_pps: 210,
      espejo_ultimo: new Date().toISOString(),
      suricata: {
        estado: 'sano',
        paquetes: 150000,
        descartados: 12,
        descarte_pct: 2.4,
        descarte_ventana_pct: 2.1,
        descarte_nivel: 'aviso',
        descarte_tzsp_pct: 0.4,
        descarte_tzsp_ventana_pct: 0.35,
        descarte_tzsp_nivel: 'ok',
        stats_edad_s: 25,
        reglas_fecha: '2026-12-26T03:00:00-05:00',
      },
      alertas_24h: 18,
      retencion: { desde: '2026-12-01T00:00:00-05:00', anticipado: false, fuente: 'orquestador' },
      perfil: 'reducido',
      ros_version: 6,
    },
    vpn: {
      situacion: { clave: 'conectada', texto: 'conectado', motivo: 'MikroTik conectado desde 198.51.100.10' },
      directo: false,
      contenedor: 'sano',
      ip_real: '198.51.100.10',
      puerto: 11941,
      red_tunel: '10.99.1.0/24',
      sensor: null,
      tzsp_puerto: null,
      mk_ip: null,
    },
    api: {
      usuario: 'ids-api',
      puerto: 8729,
      tls: true,
      enviar: true,
      clave_guardada: true,
      huella_fijada: false,
    },
    prefijos: {
      redes: ['203.0.113.0/24'],
      cobertura: {
        muestra: 500,
        dentro: 300,
        pct_fuera: 40,
        fuera: [['192.0.2.0/24', 200]],
        sugeridas: ['192.0.2.0/24'],
      },
    },
    logs: { disponible: true },
    baja: { disponible: true },
    telegram: { chat: '-1001234567890', bot_configurado: true },
    atacantes: { modo: 'manual' },
  },
}

const huellaEjemplo = {
  ok: true,
  texto: 'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90',
}

const comandosEjemplo = {
  ok: true,
  directo: false,
  comandos: '/interface ovpn-client add name=ids-vpn connect-to=198.51.100.50 port=11941 user=p001-norte password=clave-ejemplo-vpn-01',
  clave_puesta: true,
  usuario: 'p001-norte',
  clave: 'clave-ejemplo-vpn-01',
  ros_version: 6,
}

describe('PuntoFicha', () => {
  it('muestra todos los apartados y permite probar API, enviar atacantes y cambiar logs', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = typeof input === 'string' ? input : input.toString()
      const method = init?.method ?? 'GET'
      if (url.startsWith('/api/v1/sesion')) return Promise.resolve(crearRespuesta(sesionCompleta))
      if (url === '/api/v1/puntos/p001' && method === 'GET') {
        return Promise.resolve(crearRespuesta(fichaEjemplo))
      }
      if (url === '/api/v1/puntos/p001/huella') {
        return Promise.resolve(crearRespuesta(huellaEjemplo))
      }
      if (url === '/api/v1/puntos/p001/comandos') {
        return Promise.resolve(crearRespuesta(comandosEjemplo))
      }
      if (url.startsWith('/api/v1/puntos/p001/logs?parte=vpn')) {
        return Promise.resolve(crearRespuesta({ ok: true, parte: 'vpn', lineas: ['vpn linea 1', 'vpn linea 2'] }))
      }
      if (url.startsWith('/api/v1/puntos/p001/logs?parte=suricata')) {
        return Promise.resolve(
          crearRespuesta({ ok: true, parte: 'suricata', lineas: ['suricata activo ok'] }),
        )
      }
      if (url === '/api/v1/puntos/p001/api' && method === 'POST') {
        return Promise.resolve(
          crearRespuesta({
            ok: true,
            mensaje: 'Conexión OK',
            prueba: {
              ok: true,
              titulo: 'Conexión correcta',
              router: 'MK-Norte',
              modelo: 'CCR1009',
              version: '7.16',
              conexion: 'API-SSL (con certificado)',
              ssl: true,
              puerto: 8729,
              via: 'el túnel VPN del punto',
              certificado: { huella: 'a1b2c3d4e5f60718', fijada: false, creado: '', texto: 'a1b2c3d4e5f60718…' },
              usuario: 'ids-api',
              enviar: true,
              que_hacer: '',
              ordenes: '',
              detalle: '',
            },
          }),
        )
      }
      if (url === '/api/v1/puntos/p001/atacantes' && method === 'PUT') {
        return Promise.resolve(crearRespuesta({ ok: true, mensaje: 'Se enviaron 5 IPs al MikroTik.' }))
      }
      return Promise.resolve(crearRespuesta({ ok: true }))
    })

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/puntos/p001']}>
          <RutasAplicacion />
        </MemoryRouter>
      </QueryClientProvider>,
    )

    await waitFor(() => {
      expect(screen.getByText('norte')).toBeInTheDocument()
    })

    expect(screen.getByText('API del MikroTik')).toBeInTheDocument()
    // issue #12: descarte real de la ventana, edad del último stats y fecha de las reglas
    const descarte = document.querySelector('[data-prueba="ficha-descarte"]')
    expect(descarte).toHaveTextContent('Descarte 2,10 %')
    expect(descarte).toHaveTextContent('stats hace 25 s')
    expect(descarte).toHaveTextContent('reglas del 26/12/2026')
    // lo que se pierde antes de la captura (receptor TZSP), con su propio nivel
    const tzsp = document.querySelector('[data-prueba="ficha-descarte-tzsp"]')
    expect(tzsp).toHaveTextContent('antes de la captura 0,35 %')
    expect(tzsp).not.toHaveClass('text-warn')
    expect(screen.getByText('Cortar atacantes de internet')).toBeInTheDocument()
    expect(screen.getByText('Avisos por Telegram')).toBeInTheDocument()
    expect(screen.getByText('Logs del punto')).toBeInTheDocument()

    // Comandos VPN y credenciales visibles
    await waitFor(() => {
      expect(screen.getByText('p001-norte')).toBeInTheDocument()
    })
    expect(screen.getByText('clave-ejemplo-vpn-01')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Copiar comandos' })).toBeInTheDocument()

    // Logs: carga VPN y permite cambiar a Suricata
    await waitFor(() => {
      expect(screen.getByText(/vpn linea 1/)).toBeInTheDocument()
    })
    fireEvent.click(screen.getByRole('tab', { name: 'Suricata' }))
    await waitFor(() => {
      expect(screen.getByText(/suricata activo ok/)).toBeInTheDocument()
    })

    // Botón de cobertura añade prefijo sugerido al textarea
    fireEvent.click(screen.getByRole('button', { name: 'Añadir estas redes a los prefijos' }))
    const textarea = screen.getByLabelText(/Prefijos adicionales/i) as HTMLTextAreaElement
    expect(textarea.value).toContain('192.0.2.0/24')

    // Probar conexión API abre modal con resultado estructurado
    fireEvent.click(screen.getByRole('button', { name: 'Probar la conexión' }))
    await waitFor(() => {
      expect(screen.getByText('Conexión verificada correctamente')).toBeInTheDocument()
    })
    expect(screen.getByText(/MK-Norte/)).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Entendido' }))

    // Enviar atacantes ahora
    fireEvent.click(screen.getByRole('button', { name: 'Enviar ahora' }))
    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledWith(
        '/api/v1/puntos/p001/atacantes',
        expect.objectContaining({ method: 'PUT' }),
      )
    })
    await waitFor(() => {
      expect(screen.getByText('Se enviaron 5 IPs al MikroTik.')).toBeInTheDocument()
    })
  })

  it('muestra aviso y botón de regenerar cuando el panel no tiene la clave vigente', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = typeof input === 'string' ? input : input.toString()
      if (url.startsWith('/api/v1/sesion')) return Promise.resolve(crearRespuesta(sesionCompleta))
      if (url === '/api/v1/puntos/p001') return Promise.resolve(crearRespuesta(fichaEjemplo))
      if (url === '/api/v1/puntos/p001/huella') return Promise.resolve(crearRespuesta(huellaEjemplo))
      if (url === '/api/v1/puntos/p001/comandos') {
        return Promise.resolve(
          crearRespuesta({
            ok: true,
            directo: false,
            comandos: '/interface ovpn-client add name=ids-vpn user=p001-norte password=<CLAVE-VPN>',
            clave_puesta: false,
            usuario: null,
            clave: null,
            ros_version: 6,
          }),
        )
      }
      if (url.startsWith('/api/v1/puntos/p001/logs')) {
        return Promise.resolve(crearRespuesta({ ok: true, parte: 'vpn', lineas: [] }))
      }
      return Promise.resolve(crearRespuesta({ ok: true }))
    })

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/puntos/p001']}>
          <RutasAplicacion />
        </MemoryRouter>
      </QueryClientProvider>,
    )

    await waitFor(() => {
      expect(screen.getByText(/El panel no tiene la clave vigente de la VPN/)).toBeInTheDocument()
    })
    expect(screen.getAllByRole('button', { name: 'Regenerar la clave VPN' }).length).toBeGreaterThanOrEqual(2)
  })
})

describe('PuntoFicha: lo que traía la ficha anterior', () => {
  function montar(ficha: unknown, comandos: unknown, huella: unknown = huellaEjemplo, sesion: unknown = sesionCompleta) {
    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = typeof input === 'string' ? input : input.toString()
      if (url.startsWith('/api/v1/sesion')) return Promise.resolve(crearRespuesta(sesion))
      if (url === '/api/v1/puntos/p001') return Promise.resolve(crearRespuesta(ficha))
      if (url === '/api/v1/puntos/p001/huella') return Promise.resolve(crearRespuesta(huella))
      if (url === '/api/v1/puntos/p001/comandos') return Promise.resolve(crearRespuesta(comandos))
      return Promise.resolve(crearRespuesta({ ok: true, parte: 'vpn', lineas: [] }))
    })
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/puntos/p001']}>
          <RutasAplicacion />
        </MemoryRouter>
      </QueryClientProvider>,
    )
  }

  it('«Recomendaciones antes de pegar», avisos del script, origen de la VPN y «Revisar la huella»', async () => {
    const fijada = huellaEjemplo.texto
    const ficha = {
      ...fichaEjemplo,
      punto: {
        ...fichaEjemplo.punto,
        vpn: {
          ...fichaEjemplo.punto.vpn,
          origen: { fijo: null, orden: 'ids-orq punto ajustar p001 --origen-ip 198.51.100.10' },
        },
        api: {
          ...fichaEjemplo.punto.api,
          huella_fijada: true,
          huella: { estado: 'automatica', fijada, quien: null, cuando: null },
        },
      },
    }
    const comandos = {
      ...comandosEjemplo,
      recomendaciones: ['Punto p001: VPN al puerto 11941/tcp', 'Comprueba el reloj del router'],
      avisos: ['el certificado del servidor cambió'],
    }
    montar(ficha, comandos)
    expect(await screen.findByText('Recomendaciones antes de pegar')).toBeInTheDocument()
    expect(screen.getByText('Comprueba el reloj del router')).toBeInTheDocument()
    expect(screen.getByText(/el certificado del servidor cambió/)).toBeInTheDocument()
    expect(screen.getByText('Origen de la VPN')).toBeInTheDocument()
    expect(screen.getByText('ids-orq punto ajustar p001 --origen-ip 198.51.100.10')).toBeInTheDocument()
    expect(screen.getByText('Fijada automáticamente')).toBeInTheDocument()
    expect(screen.getByText('Revisar la huella')).toBeInTheDocument()
  })

  it('huella distinta de la confirmada: aviso rojo', async () => {
    const ficha = {
      ...fichaEjemplo,
      punto: {
        ...fichaEjemplo.punto,
        vpn: { ...fichaEjemplo.punto.vpn, origen: { fijo: '198.51.100.10', orden: null } },
        api: {
          ...fichaEjemplo.punto.api,
          huella_fijada: true,
          huella: { estado: 'confirmada', fijada: 'f'.repeat(64), quien: 'admin', cuando: '2026-12-01T10:00:00-05:00' },
        },
      },
    }
    montar(ficha, comandosEjemplo)
    expect(await screen.findByText(/presenta un certificado distinto del confirmado/)).toBeInTheDocument()
    expect(screen.getByText(/solo desde/)).toHaveTextContent('solo desde 198.51.100.10 (origen fijo)')
  })
})
