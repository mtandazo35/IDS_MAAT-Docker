import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { describe, expect, it, vi } from 'vitest'
import { RutasAplicacion } from '../rutas/Router'

function crearRespuesta(datos: unknown, status = 200) {
  return new Response(JSON.stringify(datos), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

function sesion(rol: string, permisos: string[]) {
  return {
    usuario: 'admin',
    nombre: 'Ana Administradora',
    rol,
    permisos,
    puntos: [
      { id: 'p001', nombre: 'Punto Norte' },
      { id: 'p002', nombre: 'Punto Sur' },
    ],
    puede_todos: true,
    nodo_inicial: 'p001',
    sin_puntos: false,
    inicio: '/',
    empresa: { nombre: 'Empresa Ejemplo', tiene_logo: false },
    version: '0.1.19',
  }
}

const usuarios = {
  ok: true,
  usuarios: [
    { user: 'admin', nombre: 'Ana Administradora', correo: 'admin@example.com', role: 'admin', activo: true },
    { user: 'lectura1', nombre: 'Lucía Lectura', correo: '', role: 'lectura', activo: true, puntos: ['p001'] },
  ],
}

const confianza = {
  ok: true,
  redes: [{ red: '192.0.2.0/24', nota: 'Oficina central' }],
  bloqueos: [{ ip: '203.0.113.77', segundos: 842, intentos: 5 }],
}

type Manejador = (url: string, init?: RequestInit) => Response | undefined

function montar(ruta: string, datosSesion: ReturnType<typeof sesion> & { ip?: string }, manejar: Manejador = () => undefined) {
  const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
    const url = typeof input === 'string' ? input : input.toString()
    if (url.startsWith('/api/v1/sesion')) return Promise.resolve(crearRespuesta(datosSesion))
    const propia = manejar(url, init)
    if (propia) return Promise.resolve(propia)
    return Promise.resolve(crearRespuesta({ ok: false, codigo: 'NO_EXISTE' }, 404))
  })
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[ruta]}>
        <RutasAplicacion />
      </MemoryRouter>
    </QueryClientProvider>,
  )
  return fetchSpy
}

describe('Ajustes', () => {
  it('el índice solo enseña las tarjetas de los permisos de la cuenta', async () => {
    montar('/ajustes', sesion('operador', ['ajustes.confianza', 'usuarios.editar']))

    const tarjetas = await screen.findByRole('region', { name: 'Tarjetas de configuración' })
    expect(within(tarjetas).getByText('Mi cuenta')).toBeInTheDocument()
    expect(within(tarjetas).getByText('IPs de confianza')).toBeInTheDocument()
    expect(within(tarjetas).getByText('Usuarios')).toBeInTheDocument()
    expect(within(tarjetas).queryByText('Empresa')).not.toBeInTheDocument()
    expect(within(tarjetas).queryByText('MikroTik')).not.toBeInTheDocument()
    // Roles y permisos: solo administrador que ve todos los puntos
    expect(within(tarjetas).queryByText('Roles y permisos')).not.toBeInTheDocument()
  })

  it('el administrador ve todas las tarjetas, Roles incluida', async () => {
    montar(
      '/ajustes',
      sesion('admin', [
        'usuarios.ver',
        'ajustes.empresa',
        'ajustes.mikrotik',
        'ajustes.feeds',
        'ajustes.telegram',
        'ajustes.dns',
        'ajustes.dnsids',
        'ajustes.confianza',
        'ajustes.ventana',
        'ajustes.reglas',
        'ajustes.actualizar',
      ]),
    )
    const tarjetas = await screen.findByRole('region', { name: 'Tarjetas de configuración' })
    for (const titulo of [
      'Mi cuenta',
      'Empresa',
      'Usuarios',
      'Roles y permisos',
      'IPs de confianza',
      'Feeds y reputación',
      'DNS resolutores',
      'Telegram',
      'Dominios para tu DNS',
      'MikroTik',
      'Reglas de Suricata',
      'Actualizar el panel',
      'Ventana',
    ]) {
      expect(within(tarjetas).getByText(titulo)).toBeInTheDocument()
    }
  })

  it('una sub-ruta sin su permiso no consulta la API', async () => {
    const fetchSpy = montar('/ajustes/mikrotik', sesion('operador', ['ajustes.confianza']))
    await waitFor(() => {
      expect(screen.getByText('Sin permiso para este apartado')).toBeInTheDocument()
    })
    expect(fetchSpy.mock.calls.some(([url]) => String(url).startsWith('/api/v1/ajustes/mikrotik'))).toBe(
      false,
    )
  })

  it('DNS resolutores: tabla con proveedor, alta y baja conservando los comentarios', async () => {
    let lista = '# de serie\n1.1.1.1\n8.8.8.8\n'
    const guardados: string[] = []
    montar('/ajustes/dns', sesion('admin', ['ajustes.dns']), (url, init) => {
      if (!url.startsWith('/api/v1/ajustes/dns')) return undefined
      if (init?.method === 'PUT') {
        lista = (JSON.parse(String(init.body)) as { resolutores: string }).resolutores
        guardados.push(lista)
        return crearRespuesta({ ok: true, cantidad: lista.split('\n').filter((l) => l && !l.startsWith('#')).length })
      }
      return crearRespuesta({ ok: true, resolutores: lista })
    })
    const tabla = await screen.findByRole('table', { name: 'Resolutores conocidos' })
    expect(tabla).toHaveTextContent('Cloudflare')
    expect(tabla).toHaveTextContent('Google')

    const campo = screen.getByLabelText('IP o rango del servidor DNS')
    fireEvent.change(campo, { target: { value: '203.0.113.300' } })
    fireEvent.click(screen.getByRole('button', { name: 'Agregar' }))
    expect(await screen.findByText('IP o rango no válido')).toBeInTheDocument()
    expect(guardados).toEqual([])
    fireEvent.click(screen.getByRole('button', { name: 'Entendido' }))

    fireEvent.change(campo, { target: { value: '203.0.113.53, 192.0.2.0/24' } })
    fireEvent.click(screen.getByRole('button', { name: 'Agregar' }))
    await waitFor(() => expect(guardados).toEqual(['# de serie\n1.1.1.1\n8.8.8.8\n203.0.113.53\n192.0.2.0/24']))
    expect(await screen.findByText('2 servidores añadidos')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Entendido' }))
    expect(screen.getByRole('table', { name: 'Resolutores conocidos' })).toHaveTextContent('Rango')

    fireEvent.click(screen.getByRole('button', { name: 'Quitar: 8.8.8.8' }))
    fireEvent.click(await screen.findByRole('button', { name: 'Quitar' }))
    await waitFor(() => expect(guardados.at(-1)).toBe('# de serie\n1.1.1.1\n203.0.113.53\n192.0.2.0/24'))
  })

  it('Dominios para tu DNS: explica los propuestos, avisa si todo está apagado y aprueba', async () => {
    const info = { estado: 'propuesto', primera: '', ultima: '2026-12-23T21:15:00-05:00', por: 'firma: ET DNS Query', sid: '2014169', puntos: ['p001', 'p002'], cpes: 2, consultas: 6 }
    const fetchSpy = montar('/ajustes/dns-ids', sesion('admin', ['ajustes.dnsids']), (url, init) => {
      if (!url.startsWith('/api/v1/ajustes/dns-ids')) return undefined
      if (init?.method && init.method !== 'GET') return crearRespuesta({ ok: true, mensaje: 'Aprobado.' })
      return crearRespuesta({
        ok: true, activo: false, propio: false, propio_real: false, tiene_token: false,
        puntos: [{ pid: 'p001', nombre: 'Punto Norte', sensor: '100.64.1.1', dns: false, cambio: '', fallo: '' }],
        dominios: { propuesto: [['malo.example.top', info]], aprobado: [], rechazado: [] },
      })
    })
    expect(await screen.findByText(/esperan tu decisión \(1\)/)).toBeInTheDocument()
    expect(screen.getByText(/lo que apruebes no bloqueará nada/)).toBeInTheDocument()
    expect(screen.getAllByText('Punto Norte')).toHaveLength(2)
    expect(screen.getByText('+1')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Aprobar' }))
    expect(await screen.findByText('Aprobado.')).toBeInTheDocument()
    expect(fetchSpy.mock.calls.some(([u, i]) => String(u).startsWith('/api/v1/ajustes/dns-ids') && String(i?.body).includes('malo.example.top'))).toBe(true)
  })

  it('Dominios para tu DNS: decide varios de una vez y enciende el DNS de un solo cliente', async () => {
    const info = { estado: 'propuesto', primera: '', ultima: '2026-12-23T21:15:00-05:00', por: 'firma: ET DNS Query', sid: '2014169', puntos: ['p001'], cpes: 2, consultas: 6 }
    const enviados: [string, unknown][] = []
    montar('/ajustes/dns-ids', sesion('admin', ['ajustes.dnsids']), (url, init) => {
      if (!url.startsWith('/api/v1/ajustes/dns-ids')) return undefined
      if (init?.method && init.method !== 'GET') {
        enviados.push([url.replace('/api/v1/ajustes/dns-ids', ''), JSON.parse(String(init.body))])
        return crearRespuesta({ ok: true, mensaje: 'Hecho.' })
      }
      return crearRespuesta({
        ok: true, activo: true, propio: false, propio_real: true, tiene_token: true,
        puntos: [
          { pid: 'p001', nombre: 'Punto Norte', sensor: '100.64.1.1', dns: true, cambio: '', fallo: '' },
          { pid: 'p002', nombre: 'Punto Sur', sensor: '100.64.2.1', dns: false, cambio: '', fallo: '' },
        ],
        dominios: {
          propuesto: [['uno.example', info], ['dos.example', info], ['tres.example', info]],
          aprobado: [['malo.example', { ...info, estado: 'aprobado', quien: 'lista de amenazas', lista: 'malo.example' }]],
          rechazado: [],
        },
      })
    })
    fireEvent.click(await screen.findByRole('checkbox', { name: 'Seleccionar los 3 dominios' }))
    expect(screen.getByText('3 seleccionados')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('checkbox', { name: 'Seleccionar dos.example' }))
    fireEvent.click(screen.getByRole('button', { name: 'Aprobar selección' }))
    // varios de golpe se confirman antes de enviar nada
    expect(enviados).toHaveLength(0)
    fireEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Aprobar' }))
    await waitFor(() =>
      expect(enviados).toEqual([['/decidir', { dominio: ['uno.example', 'tres.example'], accion: 'aprobar' }]]),
    )
    fireEvent.click(await screen.findByRole('button', { name: 'Entendido' }))
    expect(screen.getByText('Lista de amenazas')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Encender el DNS de Punto Sur' }))
    fireEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Encender' }))
    await waitFor(() => expect(enviados.at(-1)).toEqual(['/propio', { activo: true, pid: 'p002' }]))
  })

  it('Usuarios: lista las cuentas y borra con confirmación', async () => {
    const fetchSpy = montar(
      '/ajustes/usuarios',
      sesion('admin', ['usuarios.ver', 'usuarios.editar', 'usuarios.borrar']),
      (url, init) => {
        if (url === '/api/v1/usuarios/lectura1' && init?.method === 'DELETE') {
          return crearRespuesta({ ok: true, mensaje: 'Usuario lectura1 eliminado.' })
        }
        if (url === '/api/v1/usuarios') return crearRespuesta(usuarios)
        return undefined
      },
    )

    await waitFor(() => {
      expect(screen.getByText('Lucía Lectura')).toBeInTheDocument()
    })
    // a sí mismo no se borra
    expect(screen.queryByRole('button', { name: 'Eliminar: admin' })).not.toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Eliminar: lectura1' }))
    const dialogo = await screen.findByRole('dialog')
    expect(within(dialogo).getByText(/lectura1 dejará de poder entrar/)).toBeInTheDocument()
    fireEvent.click(within(dialogo).getByRole('button', { name: 'Eliminar' }))

    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledWith(
        '/api/v1/usuarios/lectura1',
        expect.objectContaining({ method: 'DELETE' }),
      )
    })
  })

  it('IPs de confianza: lista redes y bloqueos y desbloquea una IP', async () => {
    const fetchSpy = montar('/ajustes/confianza', sesion('admin', ['ajustes.confianza']), (url, init) => {
      if (url === '/api/v1/ajustes/confianza/desbloquear' && init?.method === 'POST') {
        return crearRespuesta({ ok: true, mensaje: 'Desbloqueada 203.0.113.77.' })
      }
      if (url === '/api/v1/ajustes/confianza') return crearRespuesta(confianza)
      return undefined
    })

    await waitFor(() => {
      expect(screen.getAllByText('192.0.2.0/24').length).toBeGreaterThan(0)
    })
    expect(screen.getAllByText('203.0.113.77').length).toBeGreaterThan(0)

    fireEvent.click(screen.getByRole('button', { name: /Desbloquear/ }))
    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledWith(
        '/api/v1/ajustes/confianza/desbloquear',
        expect.objectContaining({ method: 'POST', body: JSON.stringify({ ip: '203.0.113.77' }) }),
      )
    })
  })
})

describe('Ajustes: lo que traía la página anterior', () => {
  it('IPs de confianza: «Tu IP ahora» y «Usar mi IP» rellena el alta', async () => {
    montar('/ajustes/confianza', { ...sesion('admin', ['ajustes.confianza']), ip: '198.51.100.25' }, (url) =>
      url === '/api/v1/ajustes/confianza' ? crearRespuesta(confianza) : undefined,
    )
    expect(await screen.findByText('no está en la lista')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Usar mi IP' }))
    expect(screen.getByLabelText('IP o rango de confianza')).toHaveValue('198.51.100.25')
    expect(screen.getByLabelText('Nota de la IP de confianza')).toHaveValue('Equipo de Ana Administradora')
  })

  it('IPs de confianza: si ya entras por un rango de la lista lo marca y no ofrece «Usar mi IP»', async () => {
    montar('/ajustes/confianza', { ...sesion('admin', ['ajustes.confianza']), ip: '192.0.2.40' }, (url) =>
      url === '/api/v1/ajustes/confianza' ? crearRespuesta(confianza) : undefined,
    )
    expect(await screen.findByText('entra por 192.0.2.0/24')).toBeInTheDocument()
    expect(screen.getByText('tu IP')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Usar mi IP' })).not.toBeInTheDocument()
  })

  it('MikroTik: atacantes de internet por punto y blocklist.rsc del punto elegido a la vista', async () => {
    const mk = {
      ok: true,
      configuracion: {},
      categorias: [],
      doble: true,
      atacantes_lista: 'suricata-atacantes',
      atacantes_puntos: [
        { id: 'p001', nombre: 'Punto Norte', modo: 'auto', api: 'lista', en_router: 12 },
        { id: 'p002', nombre: 'Punto Sur', modo: '', api: 'falta_clave', en_router: 0 },
      ],
    }
    const fetchSpy = montar(
      '/ajustes/mikrotik',
      sesion('admin', ['ajustes.mikrotik', 'puntos.atacantes']),
      (url, init) => {
        if (url.startsWith('/api/v1/puntos/p001/atacantes') && init?.method === 'PUT') {
          return crearRespuesta({ ok: true, mensaje: 'Mandadas 12 IPs al MikroTik.' })
        }
        if (url.startsWith('/api/v1/ajustes/mikrotik/reglas/estado')) return crearRespuesta({ ok: true, texto: '{}', estado: {} })
        if (url === '/api/v1/ajustes/mikrotik') return crearRespuesta(mk)
        return undefined
      },
    )
    expect(await screen.findByText('Atacantes de internet por punto')).toBeInTheDocument()
    expect(screen.getByText('12 IP(s)')).toBeInTheDocument()
    expect(screen.getByText('falta usuario o clave')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Enviar ahora' }))
    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledWith(
        '/api/v1/puntos/p001/atacantes',
        expect.objectContaining({ method: 'PUT' }),
      )
    })
    expect(await screen.findByText('Mandadas 12 IPs al MikroTik.')).toBeInTheDocument()
    // con el aviso abierto, Radix oculta el resto de la página a la accesibilidad: se cierra antes
    fireEvent.click(screen.getByRole('button', { name: 'Entendido' }))
    await waitFor(() => expect(screen.queryByText('Mandadas 12 IPs al MikroTik.')).not.toBeInTheDocument())

    const selector = screen.getByLabelText('Punto de blocklist.rsc')
    fireEvent.change(selector, { target: { value: 'p002' } })
    expect(screen.getByRole('link', { name: /Descargar blocklist\.rsc/ })).toHaveAttribute(
      'href',
      '/api/v1/mikrotik/blocklist.rsc?nodo=p002',
    )
  })
})
