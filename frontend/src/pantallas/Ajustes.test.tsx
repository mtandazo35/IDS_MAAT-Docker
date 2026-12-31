import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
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
      'IA',
      'DNS resolutores',
      'Telegram',
      'DNS del IDS',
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

  it('DNS resolutores: tabla con detalle, nota editable, alta y baja conservando comentarios', async () => {
    let lista = '# de serie\n1.1.1.1\n8.8.8.8\n'
    const guardados: { resolutores: string; notas?: Record<string, string> }[] = []
    montar('/ajustes/dns', sesion('admin', ['ajustes.dns']), (url, init) => {
      if (!url.startsWith('/api/v1/ajustes/dns')) return undefined
      if (init?.method === 'PUT') {
        const cuerpo = JSON.parse(String(init.body)) as { resolutores: string; notas?: Record<string, string> }
        lista = cuerpo.resolutores
        guardados.push(cuerpo)
        return crearRespuesta({ ok: true, cantidad: lista.split('\n').filter((l) => l && !l.startsWith('#')).length })
      }
      return crearRespuesta({
        ok: true,
        resolutores: lista,
        detalle: [
          { red: '1.1.1.1', proveedor: 'Cloudflare', tipo: 'IP', origen: 'serie', agregado: null, por: '', nota: '', consultas_24h: 15 },
          { red: '8.8.8.8', proveedor: 'Google', tipo: 'IP', origen: 'serie', agregado: null, por: '', nota: '', consultas_24h: 4 },
          { red: '192.0.2.53', proveedor: '', tipo: 'IP', origen: 'manual', agregado: 1797955200, por: 'admin', nota: 'DNS interno', consultas_24h: 2 },
        ],
      })
    })
    const tabla = await screen.findByRole('table', { name: 'Resolutores conocidos' })
    expect(tabla).toHaveTextContent('Cloudflare')
    expect(tabla).toHaveTextContent('Google')
    expect(tabla).toHaveTextContent('De serie')
    expect(tabla).toHaveTextContent('15')

    // Editar nota: solo en las manuales (las de serie no llevan nota)
    expect(screen.queryByRole('button', { name: 'Editar nota: 1.1.1.1' })).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Editar nota: 192.0.2.53' }))
    const inputNota = await screen.findByLabelText('Nota')
    fireEvent.change(inputNota, { target: { value: 'Principal de respaldo' } })
    fireEvent.click(screen.getByRole('button', { name: 'Guardar' }))
    await waitFor(() => expect(guardados.at(-1)?.notas).toEqual({ '192.0.2.53': 'Principal de respaldo' }))
    fireEvent.click(await screen.findByRole('button', { name: 'Entendido' }))

    // Vaciar la nota manda la clave con '' (no la omite)
    fireEvent.click(screen.getByRole('button', { name: 'Editar nota: 192.0.2.53' }))
    fireEvent.change(await screen.findByLabelText('Nota'), { target: { value: '   ' } })
    fireEvent.click(screen.getByRole('button', { name: 'Guardar' }))
    await waitFor(() => expect(guardados.at(-1)?.notas).toEqual({ '192.0.2.53': '' }))
    fireEvent.click(await screen.findByRole('button', { name: 'Entendido' }))

    const campo = screen.getByLabelText('IP o rango del servidor DNS')
    fireEvent.change(campo, { target: { value: '203.0.113.300' } })
    fireEvent.click(screen.getByRole('button', { name: 'Agregar' }))
    expect(await screen.findByText('IP o rango no válido')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Entendido' }))

    fireEvent.change(campo, { target: { value: '203.0.113.53, 192.0.2.0/24' } })
    fireEvent.click(screen.getByRole('button', { name: 'Agregar' }))
    await waitFor(() =>
      expect(guardados.at(-1)?.resolutores).toBe('# de serie\n1.1.1.1\n8.8.8.8\n203.0.113.53\n192.0.2.0/24'),
    )
    expect(await screen.findByText('2 servidores añadidos')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Entendido' }))

    fireEvent.click(screen.getByRole('button', { name: 'Quitar: 8.8.8.8' }))
    fireEvent.click(await screen.findByRole('button', { name: 'Quitar' }))
    await waitFor(() =>
      expect(guardados.at(-1)?.resolutores).toBe('# de serie\n1.1.1.1\n203.0.113.53\n192.0.2.0/24'),
    )
  })

  function simularDnsIds(enviados: [string, unknown][]): Manejador {
    return (url, init) => {
      if (!url.startsWith('/api/v1/ajustes/dns-ids')) return undefined
      if (init?.method && init.method !== 'GET') {
        const body = init.body ? JSON.parse(String(init.body)) : {}
        enviados.push([`${init.method} ${url.replace('/api/v1/ajustes/dns-ids', '')}`, body])
        return crearRespuesta({ ok: true, mensaje: 'Hecho.' })
      }
      return crearRespuesta({
        ok: true,
        activo: true,
        zona: { dominios: 148320, generada: 1798041600, recortada: false },
        fuentes: [
          {
            id: 'feeds',
            tipo: 'feeds',
            nombre: 'Feeds de dominios (URLhaus, ThreatFox)',
            detalle: 'urlhaus, threatfox',
            activa: true,
            dominios: 42150,
            actualizada: 1798041000,
            estado: 'ok',
            error: '',
          },
          {
            id: 'phishing',
            tipo: 'feeds',
            nombre: 'Feeds de phishing',
            detalle: 'openphish, phishing-army',
            activa: true,
            dominios: 12500,
            actualizada: 1798041000,
            estado: 'ok',
            error: '',
          },
          {
            id: 'hagezi-tif-medium',
            tipo: 'lista',
            nombre: 'HaGeZi Threat Intelligence (medium)',
            url: 'https://lists.example.com/hagezi.txt',
            activa: true,
            dominios: 106170,
            invalidos: 0,
            actualizada: 1798040400,
            estado: 'ok',
            error: '',
            de_serie: true,
            agregada_por: '',
            agregada: null,
          },
          {
            id: 'propia-1',
            tipo: 'lista',
            nombre: 'Mi lista RPZ',
            url: 'https://lists.example.com/propia.txt',
            activa: true,
            dominios: 500,
            invalidos: 0,
            actualizada: 1798040400,
            estado: 'ok',
            error: '',
            de_serie: false,
            agregada_por: 'admin',
            agregada: 1797955200,
          },
          {
            id: 'ia',
            tipo: 'ia',
            nombre: 'Bloqueados por la IA',
            detalle: 'revisión automática con la IA',
            activa: true,
            dominios: 2,
            actualizada: 1798041500,
            estado: 'ok',
            error: '',
          },
        ],
        bloqueados_ia: [
          {
            dominio: 'c2-falso.example.net',
            motivo: 'Dominio de mando y control de una botnet',
            firma: 'ET MALWARE consulta DNS a dominio de botnet',
            punto: 'p001',
            agregado: 1798041500,
            modelo: 'modelo-ejemplo',
          },
          {
            dominio: 'descarga-mala.example.net',
            motivo: 'Distribuye un troyano',
            firma: 'ET TROJAN consulta DNS a dominio de descarga',
            punto: 'p009',
            agregado: 1798041000,
            modelo: 'modelo-ejemplo',
          },
        ],
        puntos: [
          { pid: 'p001', nombre: 'Punto Norte', sensor: '100.64.1.1', dns: true, cambio: '', fallo: '' },
          { pid: 'p002', nombre: 'Punto Sur', sensor: '100.64.2.1', dns: false, cambio: '', fallo: '' },
        ],
        nunca: [
          { dominio: 'lgtvsdp.com', de_serie: true, agregado: null, por: '', nota: 'Smart TV' },
          {
            dominio: 'cliente-tv.example.com',
            de_serie: false,
            agregado: 1797955200,
            por: 'admin',
            nota: 'App del cliente',
          },
        ],
      })
    }
  }

  it('DNS del IDS: listas RPZ, agregar lista, interruptor, quitar y encender cliente', async () => {
    localStorage.removeItem('ids-tarjeta-abierta:ajustes-dnsids-listas')
    localStorage.removeItem('ids-tarjeta-abierta:ajustes-dnsids-nunca')
    localStorage.removeItem('ids-tarjeta-abierta:ajustes-dnsids-ia')
    const enviados: [string, unknown][] = []
    montar('/ajustes/dns-ids', sesion('admin', ['ajustes.dnsids']), simularDnsIds(enviados))

    expect(await screen.findByText(/148\.320 dominios bloqueados/)).toBeInTheDocument()
    // Las dos listas vienen cerradas; el título las despliega y el navegador recuerda cómo quedaron
    const tituloListas = screen.getByRole('button', { name: 'Listas que bloquea el DNS' })
    const tituloNunca = screen.getByRole('button', { name: 'Dominios que nunca se bloquean' })
    expect(tituloListas).toHaveAttribute('aria-expanded', 'false')
    expect(screen.queryByText('HaGeZi Threat Intelligence (medium)')).not.toBeInTheDocument()
    expect(screen.queryByText('lgtvsdp.com')).not.toBeInTheDocument()
    expect(screen.getByText('2 en lista')).toBeInTheDocument()
    expect(screen.getByText('5 en lista')).toBeInTheDocument()
    fireEvent.click(tituloListas)
    fireEvent.click(tituloNunca)
    expect(tituloListas).toHaveAttribute('aria-expanded', 'true')
    expect(localStorage.getItem('ids-tarjeta-abierta:ajustes-dnsids-nunca')).toBe('1')
    expect(screen.getByText('HaGeZi Threat Intelligence (medium)')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Quitar: HaGeZi Threat Intelligence (medium)' })).not.toBeInTheDocument()

    // Agregar lista RPZ
    fireEvent.click(screen.getByRole('button', { name: 'Agregar lista RPZ' }))
    fireEvent.change(await screen.findByLabelText('Nombre'), { target: { value: 'Phishing' } })
    fireEvent.change(screen.getByLabelText('URL de la lista'), { target: { value: 'https://lists.example.com/phishing.txt' } })
    fireEvent.click(screen.getByRole('button', { name: 'Agregar' }))
    await waitFor(() =>
      expect(enviados).toContainEqual([
        'POST /listas',
        { nombre: 'Phishing', url: 'https://lists.example.com/phishing.txt' },
      ]),
    )
    fireEvent.click(await screen.findByRole('button', { name: 'Entendido' }))

    // Interruptor de lista
    fireEvent.click(screen.getByRole('switch', { name: 'Desactivar Mi lista RPZ' }))
    await waitFor(() =>
      expect(enviados).toContainEqual(['PUT /listas/propia-1', { activa: false }]),
    )

    // Quitar lista no de serie
    fireEvent.click(screen.getByRole('button', { name: 'Quitar: Mi lista RPZ' }))
    fireEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Quitar' }))
    await waitFor(() => expect(enviados).toContainEqual(['DELETE /listas/propia-1', {}]))
    fireEvent.click(await screen.findByRole('button', { name: 'Entendido' }))

    // Encender DNS de un cliente
    fireEvent.click(screen.getByRole('button', { name: 'Encender el DNS de Punto Sur' }))
    fireEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Encender' }))
    await waitFor(() => expect(enviados.at(-1)).toEqual(['PUT /propio', { activo: true, pid: 'p002' }]))

    // Feeds de phishing: sin botón quitar, con interruptor
    expect(screen.getByText('Feeds de phishing')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Quitar: Feeds de phishing' })).not.toBeInTheDocument()

    // Dominios que nunca se bloquean: de serie sin quitar, propio con quitar y alta en modal
    expect(screen.getByText('lgtvsdp.com')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Quitar: lgtvsdp.com' })).not.toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Agregar dominio' }))
    fireEvent.change(await screen.findByLabelText('Dominio'), { target: { value: 'nuevo.example.com' } })
    fireEvent.change(screen.getByLabelText(/Nota/), { target: { value: 'Falso positivo' } })
    fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Agregar' }))
    await waitFor(() =>
      expect(enviados).toContainEqual(['POST /nunca', { dominio: 'nuevo.example.com', nota: 'Falso positivo' }]),
    )
    fireEvent.click(await screen.findByRole('button', { name: 'Entendido' }))

    fireEvent.click(screen.getByRole('button', { name: 'Quitar: cliente-tv.example.com' }))
    fireEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Quitar' }))
    await waitFor(() => expect(enviados).toContainEqual(['DELETE /nunca/cliente-tv.example.com', {}]))
    fireEvent.click(await screen.findByRole('button', { name: 'Entendido' }))

    // Fuente «Bloqueados por la IA»: con interruptor y sin quitar
    expect(screen.queryByRole('button', { name: 'Quitar: Bloqueados por la IA' })).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole('switch', { name: 'Desactivar Bloqueados por la IA' }))
    await waitFor(() => expect(enviados).toContainEqual(['PUT /listas/ia', { activa: false }]))

    // la tarjeta «Bloqueados por la IA» ya no está aquí: vive en Ajustes → IA
    expect(screen.queryByRole('button', { name: 'Bloqueados por la IA' })).not.toBeInTheDocument()
  })

  it('IA: los bloqueados por la IA se despliegan y «Quitar» pide confirmación', async () => {
    localStorage.removeItem('ids-tarjeta-abierta:ajustes-dnsids-ia')
    const enviados: [string, unknown][] = []
    montar('/ajustes/ia', sesion('admin', ['ajustes.dnsids']), simularDnsIds(enviados))
    expect(await screen.findByText('2 bloqueados')).toBeInTheDocument()

    // Tarjeta «Bloqueados por la IA»: cerrada, con el contador siempre visible
    const tituloIa = screen.getByRole('button', { name: 'Bloqueados por la IA' })
    expect(tituloIa).toHaveAttribute('aria-expanded', 'false')
    expect(screen.queryByText('c2-falso.example.net')).not.toBeInTheDocument()
    fireEvent.click(tituloIa)
    expect(tituloIa).toHaveAttribute('aria-expanded', 'true')
    expect(localStorage.getItem('ids-tarjeta-abierta:ajustes-dnsids-ia')).toBe('1')
    const tablaIa = screen.getByRole('table', { name: 'Bloqueados por la IA' })
    expect(within(tablaIa).getByText('c2-falso.example.net')).toBeInTheDocument()
    expect(within(tablaIa).getByText('Dominio de mando y control de una botnet')).toBeInTheDocument()
    expect(within(tablaIa).getByText('Punto Norte')).toBeInTheDocument()
    expect(within(tablaIa).getByText('p009')).toBeInTheDocument()

    // «Quitar» pide confirmación en un modal y al confirmar llama al DELETE
    fireEvent.click(screen.getByRole('button', { name: 'Quitar: c2-falso.example.net' }))
    const modalIa = await screen.findByRole('dialog')
    expect(within(modalIa).getByText('Quitar dominio bloqueado por la IA')).toBeInTheDocument()
    expect(enviados).not.toContainEqual(['DELETE /ia/c2-falso.example.net', {}])
    fireEvent.click(within(modalIa).getByRole('button', { name: 'Quitar' }))
    await waitFor(() => expect(enviados).toContainEqual(['DELETE /ia/c2-falso.example.net', {}]))
    expect(await screen.findByText('Dominio quitado')).toBeInTheDocument()
  })

  it('Telegram: interruptor avisar víctimas de phishing encendido por defecto y guarda cambios', async () => {
    const enviados: unknown[] = []
    montar('/ajustes/telegram', sesion('admin', ['ajustes.telegram']), (url, init) => {
      if (url !== '/api/v1/ajustes/telegram') return undefined
      if (init?.method === 'PUT') {
        const body = init.body ? JSON.parse(String(init.body)) : {}
        enviados.push(body)
        return crearRespuesta({ ok: true, mensaje: 'Preferencia guardada.' })
      }
      return crearRespuesta({ ok: true, tiene_clave: true, chat: '-1001234567890' })
    })

    const sw = await screen.findByRole('switch', { name: 'Avisar víctimas de phishing' })
    expect(sw).toHaveAttribute('aria-checked', 'true')
    fireEvent.click(sw)

    await waitFor(() => expect(enviados).toContainEqual({ avisar_phishing: false }))
    expect(await screen.findByText('Avisos de phishing desactivados')).toBeInTheDocument()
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

  it('Usuarios: al editar salen los días que quedan y solo un número distinto mueve la fecha', async () => {
    // 04:30 UTC del día 11 todavía es el día 10 en Ecuador
    vi.useFakeTimers({ toFake: ['Date'] })
    vi.setSystemTime(new Date('2030-03-11T04:30:00Z'))
    const cuerpos: string[] = []
    montar('/ajustes/usuarios', sesion('admin', ['usuarios.ver', 'usuarios.editar']), (url, init) => {
      if (url === '/api/v1/usuarios/lectura1' && init?.method === 'PUT') {
        cuerpos.push(String(init.body))
        return crearRespuesta({ ok: true, mensaje: 'Guardado.' })
      }
      if (url === '/api/v1/usuarios')
        return crearRespuesta({ ok: true, usuarios: [usuarios.usuarios[0], { ...usuarios.usuarios[1], vence: '2030-03-24' }] })
      return undefined
    })
    const abrir = async () => {
      fireEvent.click(await screen.findByRole('button', { name: 'Editar: lectura1' }))
      return screen.findByRole('dialog')
    }
    const guardar = async (dialogo: HTMLElement, veces: number) => {
      fireEvent.click(within(dialogo).getByRole('button', { name: 'Guardar cambios' }))
      await waitFor(() => expect(cuerpos).toHaveLength(veces))
      await waitFor(() => expect(screen.queryByLabelText('Vigencia (días, contando hoy)')).not.toBeInTheDocument())
    }

    let dialogo = await abrir()
    const campo = () => within(dialogo).getByLabelText('Vigencia (días, contando hoy)')
    expect(campo()).toHaveValue(15)
    expect(within(dialogo).getByText(/Activo hasta el 24\/03\/2030/)).toBeInTheDocument()
    // pasa la medianoche con la ventana abierta: la fecha no se manda
    vi.setSystemTime(new Date('2030-03-11T05:30:00Z'))
    await guardar(dialogo, 1)
    expect(cuerpos[0]).not.toContain('vigencia')

    dialogo = await abrir()
    fireEvent.change(campo(), { target: { value: '' } })
    expect(within(dialogo).getByText(/dejarlo vacío no cambia nada/)).toBeInTheDocument()
    await guardar(dialogo, 2)
    expect(cuerpos[1]).not.toContain('vigencia')

    dialogo = await abrir()
    fireEvent.change(campo(), { target: { value: '30' } })
    await guardar(dialogo, 3)
    expect(cuerpos[2]).toContain('vigencia_dias')
    expect(cuerpos[2]).toContain('30')
    vi.useRealTimers()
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
  it('Feeds: la fila de Spamhaus enseña la atribución que pide su licencia (#19)', async () => {
    const fila = (nombre: string, atr = '') =>
      `<tr><td class=mono${atr ? ` data-atribucion='${atr}'` : ''}>${nombre}</td><td><span>valido</span></td>` +
      '<td>si</td><td class=num>1,769</td><td class=mono>26/12 03:20</td><td class=mono>03/01 03:20</td></tr>'
    montar('/ajustes/feeds', sesion('admin', ['ajustes.feeds']), (url) =>
      url === '/api/v1/ajustes/feeds'
        ? crearRespuesta({
            ok: true,
            tabla: fila('spamhaus-drop', 'The Spamhaus Project') + fila('feodo'),
            generado: '2026-12-26T03:20:00-05:00',
            generado_texto: '26/12 03:20',
            corriendo: false,
            abusech: { tiene_clave: false, estado: null, comprobada: null },
            aidb: { tiene_clave: false, reportar: false, estado: null, comprobada: null },
          })
        : undefined,
    )
    expect(await screen.findByText('Datos: The Spamhaus Project')).toBeInTheDocument()
    expect(screen.getAllByText(/^Datos: /)).toHaveLength(1)        // feodo no pide atribución
  })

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

  it('Feeds: la fila de CIRCL muestra la atribución que pide su licencia (issue #21)', async () => {
    const fila = (nombre: string, extra: string) =>
      `<tr><td class=mono${extra}>${nombre}</td><td><span>valido</span></td><td>si</td>` +
      `<td class=num>1,234</td><td class=mono>26/12 03:00</td><td class=mono>29/12 03:00</td></tr>`
    montar('/ajustes/feeds', sesion('admin', ['ajustes.feeds']), (url) => {
      if (url === '/api/v1/ajustes/feeds') {
        return crearRespuesta({
          ok: true,
          tabla:
            fila('circl-osint', " data-atribucion='CIRCL (CC-BY 4.0)' title='Datos: CIRCL (CC-BY 4.0)'") +
            fila('feodo', ''),
          generado: '2026-12-26T03:00:00-05:00',
          generado_texto: '26/12 03:00',
          corriendo: false,
          abusech: { tiene_clave: false, estado: null, comprobada: null },
          aidb: { tiene_clave: false, reportar: false, estado: null, comprobada: null },
        })
      }
      return undefined
    })
    expect(await screen.findByText('Datos: CIRCL (CC-BY 4.0)')).toBeInTheDocument()
    expect(screen.getAllByText(/^Datos:/)).toHaveLength(1)
  })

  it('Suscripción: avisa del vencimiento, enseña el código y guarda la licencia (issue #28)', async () => {
    const vencida = {
      ok: true, aplica: true, estado: 'vencida', instalacion: '0000-1111-2222-3333-4444', cliente: 'Empresa Ejemplo',
      plan: 'mensual', puntos: 3, puntos_usados: 2, vence: '2026-12-01', dias: 0,
    }
    const enviados: unknown[] = []
    const datosSesion = { ...sesion('admin', ['ajustes.actualizar']), suscripcion: { estado: 'vencida', dias: 0 } }
    montar('/ajustes/suscripcion', datosSesion, (url, init) => {
      if (url !== '/api/v1/ajustes/suscripcion') return undefined
      if (init?.method === 'PUT') {
        enviados.push(JSON.parse(String(init.body)))
        return crearRespuesta({ ...vencida, estado: 'activa', dias: 30, vence: '2027-01-28' })
      }
      return crearRespuesta(vencida)
    })
    expect(await screen.findByText('0000-1111-2222-3333-4444')).toBeInTheDocument()
    expect(screen.getByText('2 de 3')).toBeInTheDocument()
    expect(screen.getByRole('status')).toHaveTextContent('La protección sigue activa')
    fireEvent.change(screen.getByLabelText('Licencia'), { target: { value: 'IDSMAAT1.a.b' } })
    fireEvent.click(screen.getByRole('button', { name: 'Guardar licencia' }))
    expect(await screen.findByText('Licencia guardada')).toBeInTheDocument()
    expect(enviados).toEqual([{ licencia: 'IDSMAAT1.a.b' }])
    expect(screen.getByText('28/01/2027')).toBeInTheDocument()
  })

  it('Feeds: enseña la edición, la licencia de cada fuente y cuáles están bloqueadas (issue #23)', async () => {
    const ficha = { usos: ['panel'], licencia: 'X', atribucion: '', revisado: '2026-12-29', bloqueo: '', autorizada: false }
    montar('/ajustes/feeds', sesion('admin', ['ajustes.feeds']), (url) =>
      url === '/api/v1/ajustes/feeds'
        ? crearRespuesta({
            ok: true,
            tabla: '',
            generado: null,
            generado_texto: 'nunca',
            corriendo: false,
            abusech: { tiene_clave: false, estado: null, comprobada: null },
            aidb: { tiene_clave: false, reportar: false, estado: null, comprobada: null },
            licencias: {
              edicion: 'comercial',
              fuentes: [
                { ...ficha, id: 'feodo', nombre: 'Feodo Tracker', estado: 'aprobado', motivo: 'CC0', permitida: true },
                { ...ficha, id: 'openphish', nombre: 'OpenPhish', estado: 'prohibido', motivo: 'Veta el uso', permitida: false },
              ],
            },
          })
        : undefined,
    )
    expect(await screen.findByText('Edición comercial')).toBeInTheDocument()
    expect(screen.getByText('Veta el uso')).toBeInTheDocument()
    expect(screen.getAllByText('bloqueada')).toHaveLength(1)
  })

  it('IA: Groq muestra estado del modelo y permite comprobarlo en modal', async () => {
    const feedsBase = {
      ok: true,
      tabla: '',
      generado: '2026-12-23T09:30:00-05:00',
      generado_texto: '23/12 09:30',
      corriendo: false,
      abusech: { tiene_clave: false, estado: null, comprobada: null },
      aidb: { tiene_clave: false, reportar: false, estado: null, comprobada: null },
      groq: {
        tiene_clave: true,
        modelo: 'llama-3.3-70b-versatile',
        estado: 'valida',
        comprobada: '2026-12-23T09:30:00-05:00',
        modelo_estado: {
          ok: true,
          msg: 'El modelo responde en 640 ms',
          comprobado: '23/12 09:30',
        },
      },
    }

    const fetchSpy = montar('/ajustes/ia', sesion('admin', ['ajustes.feeds']), (url, init) => {
      if (url === '/api/v1/ajustes/feeds') return crearRespuesta(feedsBase)
      if (url === '/api/v1/ajustes/feeds/groq/comprobar-modelo' && init?.method === 'POST') {
        return crearRespuesta({ ok: true, msg: 'El modelo responde en 520 ms', ms: 520 })
      }
      return undefined
    })

    expect(await screen.findByText('Modelo operativo · 640 ms · comprobado 23/12 09:30')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Comprobar modelo' }))

    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledWith(
        '/api/v1/ajustes/feeds/groq/comprobar-modelo',
        expect.objectContaining({ method: 'POST' }),
      )
    })
    expect(await screen.findByText('Modelo operativo')).toBeInTheDocument()
    expect(screen.getByText('El modelo responde en 520 ms')).toBeInTheDocument()
  })

  it('IA: Groq muestra chip rojo cuando el modelo no responde', async () => {
    montar('/ajustes/ia', sesion('admin', ['ajustes.feeds']), (url) => {
      if (url !== '/api/v1/ajustes/feeds') return undefined
      return crearRespuesta({
        ok: true,
        tabla: '',
        generado: null,
        generado_texto: 'nunca',
        corriendo: false,
        abusech: { tiene_clave: false, estado: null, comprobada: null },
        aidb: { tiene_clave: false, reportar: false, estado: null, comprobada: null },
        groq: {
          tiene_clave: true,
          modelo: 'meta-llama/llama-prompt-guard-2-22m',
          estado: 'valida',
          comprobada: '2026-12-23T09:30:00-05:00',
          modelo_estado: {
            ok: false,
            msg: 'Ese modelo no es de chat',
            comprobado: '23/12 09:30',
          },
        },
      })
    })

    const chip = await screen.findByText(/No responde \(comprobado 23\/12 09:30\)/)
    expect(chip).toHaveTextContent('No responde (comprobado 23/12 09:30): Ese modelo no es de chat')
  })

  it('IA: el chip del modelo dice en hora de Ecuador cuándo se comprobó, también sin decidir', async () => {
    montar('/ajustes/ia', sesion('admin', ['ajustes.feeds']), (url) => {
      if (url !== '/api/v1/ajustes/feeds') return undefined
      return crearRespuesta({
        ok: true,
        tabla: '',
        generado: null,
        generado_texto: 'nunca',
        corriendo: false,
        abusech: { tiene_clave: false, estado: null, comprobada: null },
        aidb: { tiene_clave: false, reportar: false, estado: null, comprobada: null },
        groq: {
          tiene_clave: true,
          modelo: 'modelo-ejemplo',
          estado: 'valida',
          comprobada: null,
          modelo_estado: { ok: null, msg: 'Groq respondió HTTP 429: límite', comprobado: '2026-12-26T22:43:00+00:00' },
        },
      })
    })

    expect(await screen.findByText('Sin comprobar · último intento 26/12 17:43')).toBeInTheDocument()
    expect(screen.queryByText(/No responde/)).not.toBeInTheDocument()
  })

  // --- IA: reparto entre todas las IAs (el user, 2026-12-26) ---
  const proveedoresIa = [
    { id: 'groq', proveedor: 'groq', nombre: 'Groq', consola: 'https://console.groq.com/', claves: 'https://console.groq.com/keys', aviso: 'La cuenta gratuita da 100 peticiones al día con algunos modelos.', url_libre: false, preferible: true, cuota_defecto: 90 },
    { id: 'opencode', proveedor: 'opencode', nombre: 'OpenCode', consola: 'https://opencode.ai/console', claves: 'https://opencode.ai/console', aviso: 'Desde el panel solo sirven los modelos de pago por uso (saldo en opencode.ai): los gratis solo funcionan dentro de su aplicación y la suscripción Go solo sirve para agentes de programación.', url_libre: false, preferible: true, cuota_defecto: 45 },
    { id: 'openrouter', proveedor: 'openrouter', nombre: 'OpenRouter', consola: 'https://openrouter.ai/', claves: 'https://openrouter.ai/keys', aviso: 'Los modelos «:free» dan 50 peticiones al día.', url_libre: false, preferible: true, cuota_defecto: 45 },
    { id: 'ollama', proveedor: 'otro', nombre: 'Ollama (tu red)', consola: '', claves: '', aviso: 'Un Ollama de tu red: http://10.0.0.5:11434/v1 y cualquier palabra como clave.', url_libre: true, preferible: true, cuota_defecto: 1000 },
    { id: 'otro', proveedor: 'otro', nombre: 'Otro (compatible con OpenAI)', consola: '', claves: '', aviso: 'Cualquier servicio con la API de OpenAI.', url_libre: true, preferible: true, cuota_defecto: 90 },
  ]
  function fichaIa(id: string, extra: Record<string, unknown> = {}) {
    const p = proveedoresIa.find((x) => x.id === id)!
    return {
      id, proveedor: p.proveedor, nombre: p.nombre, url: '', tiene_clave: false, modelo: '', modelo_estado: null,
      estado: null, comprobada: null, cuota: p.cuota_defecto, gastadas: 0, atendidas: 0, activa: true,
      preferida: false, util: false, en_reparto: false, pausa_hasta: null, ...extra,
    }
  }
  const activaIa = { tiene_clave: true, modelo: 'modelo-ejemplo', estado: 'valida', util: true, en_reparto: true }
  function feedsConIa(ias: ReturnType<typeof fichaIa>[], orden: string[]) {
    return {
      ok: true,
      tabla: '',
      generado: null,
      generado_texto: 'nunca',
      corriendo: false,
      abusech: { tiene_clave: false, estado: null, comprobada: null },
      aidb: { tiene_clave: false, reportar: false, estado: null, comprobada: null },
      groq: { tiene_clave: true, modelo: 'modelo-ejemplo', estado: 'valida', comprobada: null, modelo_estado: null },
      ia: { proveedores: proveedoresIa, ias, orden },
    }
  }
  const fichaEn = (id: string) => document.querySelector(`[data-prueba="ia-soportada-${id}"]`) as HTMLElement

  it('IA: en la edición comercial, un modelo sin aprobar lo dice y enseña con qué se autoriza', async () => {
    const licencia = {
      edicion: 'comercial', estado: 'condicionado', uso_comercial: 'Permitido en un producto propio', entrenamiento: 'No',
      conservacion: 'No guarda', ubicacion: 'Estados Unidos', condiciones: 'https://ia.example.net/condiciones',
      motivo: 'Falta aceptar la transferencia.', revisado: '2026-12-29', permitida: false, bloqueo: 'bloqueada',
      clave: 'ia:ia.example.net:modelo-ejemplo',
    }
    const ia = { ...fichaIa('groq', { ...activaIa, en_reparto: false }), licencia }
    montar('/ajustes/ia', sesion('admin', ['ajustes.feeds']), (url) =>
      url === '/api/v1/ajustes/feeds' ? crearRespuesta(feedsConIa([ia], [])) : undefined,
    )
    expect(await screen.findByText('ia:ia.example.net:modelo-ejemplo')).toBeInTheDocument()
    expect(screen.getByText('uso comercial: condicionado')).toBeInTheDocument()
    expect(screen.getByText('Falta aceptar la transferencia.')).toBeInTheDocument()
  })

  it('IA: «IAs soportadas» enseña cada IA con su estado, el orden del reparto y el cupo recortado', async () => {
    const ias = [
      fichaIa('groq', {
        ...activaIa, cuota: 90, gastadas: 90, atendidas: 71, pausa_hasta: '2026-12-26T18:05:00-05:00',
        modelo_estado: { ok: true, msg: 'El modelo responde en 640 ms', comprobado: null },
      }),
      fichaIa('opencode', { tiene_clave: true, estado: 'valida' }),
      fichaIa('openrouter', { ...activaIa, gastadas: 3, atendidas: 3 }),
      fichaIa('ollama'),
      fichaIa('otro', { activa: false }),
    ]
    montar('/ajustes/ia', sesion('admin', ['ajustes.feeds']), (url) => {
      if (url === '/api/v1/ajustes/feeds') return crearRespuesta(feedsConIa(ias, ['openrouter', 'groq']))
      return undefined
    })
    const titulo = await screen.findByRole('heading', { name: 'IAs soportadas' })
    expect(titulo).toBeInTheDocument()
    expect(screen.queryByRole('heading', { name: 'Principal' })).not.toBeInTheDocument()
    expect(screen.getByText('Orden ahora: OpenRouter → Groq')).toBeInTheDocument()
    const groq = fichaEn('groq')
    expect(within(groq).getByText(/En el reparto · 2/)).toBeInTheDocument()
    expect(within(groq).getByText(/de 90 consultas hoy/)).toBeInTheDocument()
    expect(within(groq).getByText(/71 atendidas hoy/)).toBeInTheDocument()
    expect(within(groq).getByText(/En pausa \(429\) hasta las/)).toBeInTheDocument()
    expect(within(groq).getByText('Modelo operativo · 640 ms')).toBeInTheDocument()
    expect(within(groq).getByRole('link', { name: /Claves de API/ })).toHaveAttribute('href', 'https://console.groq.com/keys')
    const opencode = fichaEn('opencode')
    expect(within(opencode).getByText('Fuera del reparto')).toBeInTheDocument()
    expect(within(opencode).getByText('Falta elegir el modelo')).toBeInTheDocument()
    expect(within(opencode).getByRole('button', { name: /Elegir modelo/ })).toBeInTheDocument()
    // Ollama, sin configurar: URL, «Agregar clave» y el interruptor, sin pasos previos
    const ollama = fichaEn('ollama')
    expect(within(ollama).getByText('Falta la URL')).toBeInTheDocument()
    expect(within(ollama).getByLabelText('URL de Ollama (tu red)')).toHaveAttribute('placeholder', 'http://10.0.0.5:11434/v1')
    expect(within(ollama).getByText('Falta la clave')).toBeInTheDocument()
    expect(within(ollama).getByRole('button', { name: /Agregar clave/ })).toBeInTheDocument()
    expect(within(ollama).getByRole('button', { name: 'Marcar como preferida' })).toBeInTheDocument()
    expect(within(fichaEn('otro')).getByRole('switch', { name: 'En el reparto: Otro (compatible con OpenAI)' }))
      .toHaveAttribute('aria-checked', 'false')
    // cualquier IA se puede marcar como preferida (el user, 2026-12-27)
    expect(within(groq).getByRole('button', { name: 'Marcar como preferida' })).toBeInTheDocument()
    expect(within(opencode).getByRole('button', { name: 'Marcar como preferida' })).toBeInTheDocument()
  })

  it('IA: una IA con error de cuenta sale del reparto y dice el motivo y la hora del reintento', async () => {
    const ias = [
      fichaIa('groq', activaIa),
      fichaIa('opencode', {
        ...activaIa, en_reparto: false,
        averia: { motivo: 'OpenCode respondió HTTP 402: sin saldo', codigo: 402, hasta: '2026-12-26T23:40:00-05:00' },
      }),
      fichaIa('openrouter', { ...activaIa, en_reparto: false, averia: { motivo: 'OpenRouter respondió HTTP 401', codigo: 401, hasta: null } }),
      fichaIa('ollama'),
      fichaIa('otro'),
    ]
    montar('/ajustes/ia', sesion('admin', ['ajustes.feeds']), (url) => {
      if (url === '/api/v1/ajustes/feeds') return crearRespuesta(feedsConIa(ias, ['groq']))
      return undefined
    })
    await screen.findByRole('heading', { name: 'IAs soportadas' })
    const opencode = fichaEn('opencode')
    expect(within(opencode).getByText('Fuera del reparto por error')).toBeInTheDocument()
    const linea = within(opencode).getByText(/Fuera del reparto: OpenCode respondió HTTP 402: sin saldo/)
    expect(linea.textContent).toMatch(/se reintenta a las \d{2}:\d{2}/)
    // el interruptor sigue encendido: no es el usuario quien la apagó
    expect(within(opencode).getByRole('switch', { name: 'En el reparto: OpenCode' })).toHaveAttribute('aria-checked', 'true')
    const openrouter = fichaEn('openrouter')
    expect(within(openrouter).getByText(/Fuera del reparto: OpenRouter respondió HTTP 401/).textContent).not.toMatch(/se reintenta/)
    expect(within(fichaEn('groq')).getByText(/En el reparto · 1/)).toBeInTheDocument()
  })

  it('IA: con todas las encendidas fuera por error, la línea de arriba lo dice (no pide agregar una clave)', async () => {
    const ias = [
      fichaIa('groq', { ...activaIa, en_reparto: false, averia: { motivo: 'Groq respondió HTTP 401', codigo: 401, hasta: null } }),
      fichaIa('opencode', { ...activaIa, en_reparto: false, averia: { motivo: 'sin saldo', codigo: 402, hasta: null } }),
      fichaIa('openrouter'),
      fichaIa('ollama'),
      fichaIa('otro'),
    ]
    montar('/ajustes/ia', sesion('admin', ['ajustes.feeds']), (url) => {
      if (url === '/api/v1/ajustes/feeds') return crearRespuesta(feedsConIa(ias, []))
      return undefined
    })
    await screen.findByRole('heading', { name: 'IAs soportadas' })
    const linea = document.querySelector('[data-prueba="ia-orden"]') as HTMLElement
    expect(linea.textContent).toMatch(/Ninguna IA puede responder ahora: .*\(Groq, OpenCode\)/)
    expect(linea.textContent).toMatch(/Comprobar modelo/)
    expect(linea.textContent).not.toMatch(/agrega la clave/)
  })

  it('IA: con solo un modelo de decisión, la ficha y el orden dicen que solo revisa dominios', async () => {
    const ias = [fichaIa('groq'), fichaIa('opencode', { ...activaIa, modelo: 'jev-1.16', decision: true })]
    montar('/ajustes/ia', sesion('admin', ['ajustes.feeds']), (url) => {
      if (url === '/api/v1/ajustes/feeds') return crearRespuesta(feedsConIa(ias, ['opencode']))
      return undefined
    })
    expect(await screen.findByText(/Solo hay modelos de decisión/)).toBeInTheDocument()
    expect(within(fichaEn('opencode')).getByText('Solo revisa dominios')).toBeInTheDocument()
  })

  it('IA: todas en pausa por 429 o todas apagadas, la línea de arriba lo dice', async () => {
    const luego = new Date(Date.now() + 30 * 60 * 1000).toISOString()
    const pausadas = [
      fichaIa('groq', { ...activaIa, pausa_hasta: luego }),
      fichaIa('opencode', { ...activaIa, pausa_hasta: luego }),
      fichaIa('openrouter'),
      fichaIa('ollama'),
      fichaIa('otro'),
    ]
    montar('/ajustes/ia', sesion('admin', ['ajustes.feeds']), (url) => {
      if (url === '/api/v1/ajustes/feeds') return crearRespuesta(feedsConIa(pausadas, ['groq', 'opencode']))
      return undefined
    })
    await screen.findByRole('heading', { name: 'IAs soportadas' })
    const linea = () => document.querySelector('[data-prueba="ia-orden"]') as HTMLElement
    expect(linea().textContent).toMatch(/en pausa por límite \(429\); la primera se reanuda a las \d{2}:\d{2}/)
    cleanup()
    const una = [fichaIa('groq', { ...activaIa, pausa_hasta: luego }), fichaIa('opencode', activaIa),
      fichaIa('openrouter'), fichaIa('ollama'), fichaIa('otro')]
    montar('/ajustes/ia', sesion('admin', ['ajustes.feeds']), (url) => {
      if (url === '/api/v1/ajustes/feeds') return crearRespuesta(feedsConIa(una, ['opencode', 'groq']))
      return undefined
    })
    await screen.findByRole('heading', { name: 'IAs soportadas' })
    expect(linea().textContent).toMatch(/Orden ahora: OpenCode → Groq \(en pausa hasta las \d{2}:\d{2}\)/)
    cleanup()
    const apagadas = [fichaIa('groq', { ...activaIa, activa: false, en_reparto: false }), fichaIa('opencode'),
      fichaIa('openrouter'), fichaIa('ollama'), fichaIa('otro')]
    montar('/ajustes/ia', sesion('admin', ['ajustes.feeds']), (url) => {
      if (url === '/api/v1/ajustes/feeds') return crearRespuesta(feedsConIa(apagadas, []))
      return undefined
    })
    await screen.findByRole('heading', { name: 'IAs soportadas' })
    expect(linea().textContent).toMatch(/Las IAs configuradas están apagadas: enciende alguna/)
  })

  it('IA: el selector de modelos solo enseña los que la cuenta puede usar y dice cuántos oculta', async () => {
    const ias = [fichaIa('groq', activaIa), fichaIa('opencode', { tiene_clave: true, estado: 'valida' }),
      fichaIa('openrouter'), fichaIa('ollama'), fichaIa('otro')]
    const fetchSpy = montar('/ajustes/ia', sesion('admin', ['ajustes.feeds']), (url, init) => {
      if (url === '/api/v1/ajustes/feeds') return crearRespuesta(feedsConIa(ias, ['groq']))
      if (url === '/api/v1/ajustes/ia/opencode/modelos' && init?.method === 'POST') {
        return crearRespuesta({
          ok: true,
          msg: '2 modelos compatibles (pago por uso con el saldo de OpenCode; la suscripción Go no sirve para el panel).',
          modelos: [
            { id: 'deepseek-v4.1-flash', dueno: '', contexto: 128000 },
            { id: 'kimi-k3', dueno: '', contexto: null },
          ],
          ocultos: 5,
          actual: '',
        })
      }
      return undefined
    })
    await screen.findByRole('heading', { name: 'IAs soportadas' })
    fireEvent.click(within(fichaEn('opencode')).getByRole('button', { name: /Elegir modelo/ }))
    const dialogo = await screen.findByRole('dialog', { name: 'Modelo de OpenCode' })
    const lista = await within(dialogo).findByLabelText(/Modelo \(2 disponibles en tu cuenta\)/)
    expect(Array.from((lista as HTMLSelectElement).options).map((o) => o.value)).toEqual(['', 'deepseek-v4.1-flash', 'kimi-k3'])
    expect(within(dialogo).getByText('Se ocultan 5 modelos que esta cuenta no puede usar.')).toBeInTheDocument()
    expect(within(dialogo).queryByText(/claude-opus/)).not.toBeInTheDocument()
    expect(fetchSpy).toHaveBeenCalledWith('/api/v1/ajustes/ia/opencode/modelos', expect.objectContaining({ method: 'POST' }))
  })

  it('IA: el selector pide probar los modelos, cuenta el resultado y marca los que no se pudieron probar', async () => {
    const ias = [fichaIa('groq', activaIa), fichaIa('opencode', { tiene_clave: true, estado: 'valida' }),
      fichaIa('openrouter'), fichaIa('ollama'), fichaIa('otro')]
    let cuerpo = ''
    let vacia = false
    montar('/ajustes/ia', sesion('admin', ['ajustes.feeds']), (url, init) => {
      if (url === '/api/v1/ajustes/feeds') return crearRespuesta(feedsConIa(ias, ['groq']))
      if (url === '/api/v1/ajustes/ia/opencode/modelos' && init?.method === 'POST') {
        cuerpo = String(init.body)
        return crearRespuesta(vacia
          ? { ok: false, msg: 'Ningún modelo de OpenCode responde con esta cuenta: 2 sin saldo.', modelos: [],
              ocultos: 2, actual: '', prueba: '0 modelos responden; 2 ocultos: 2 sin saldo.' }
          : { ok: true, msg: '', modelos: [{ id: 'kimi-k3', dueno: '', contexto: null, sin_comprobar: true }],
              ocultos: 1, actual: '', prueba: '0 modelos responden; 1 oculto: 1 sin saldo; 1 sin comprobar.' })
      }
      return undefined
    })
    await screen.findByRole('heading', { name: 'IAs soportadas' })
    fireEvent.click(within(fichaEn('opencode')).getByRole('button', { name: /Elegir modelo/ }))
    const dialogo = await screen.findByRole('dialog', { name: 'Modelo de OpenCode' })
    expect(await within(dialogo).findByRole('option', { name: 'kimi-k3 · hoy sin respuesta' })).toBeInTheDocument()
    expect(within(dialogo).getByText('0 modelos responden; 1 oculto: 1 sin saldo; 1 sin comprobar.')).toBeInTheDocument()
    expect(JSON.parse(cuerpo)).toEqual({ probar: true })
    vacia = true
    fireEvent.click(within(dialogo).getByRole('button', { name: 'Volver a pedir la lista a OpenCode' }))
    expect(await within(dialogo).findByText(/Ningún modelo de OpenCode responde con esta cuenta: 2 sin saldo\./)).toBeInTheDocument()
    expect(JSON.parse(cuerpo)).toEqual({ probar: true, forzar: true })      // el botón vuelve a probar todo
  })

  it('IA: en una ficha sin configurar se agrega la clave directamente y se enciende con otras dos ya activas', async () => {
    const ias = [
      fichaIa('groq', activaIa),
      fichaIa('opencode', activaIa),
      fichaIa('openrouter', { activa: false }),
      fichaIa('ollama'),
      fichaIa('otro'),
    ]
    const fetchSpy = montar('/ajustes/ia', sesion('admin', ['ajustes.feeds']), (url, init) => {
      if (url === '/api/v1/ajustes/feeds') return crearRespuesta(feedsConIa(ias, ['groq', 'opencode']))
      if (url === '/api/v1/ajustes/ia/openrouter' && init?.method === 'PUT') {
        return crearRespuesta({ ok: true, mensaje: 'OpenRouter guardada.' })
      }
      if (url === '/api/v1/ajustes/ia/openrouter/reparto' && init?.method === 'PUT') {
        return crearRespuesta({ ok: true, mensaje: 'OpenRouter entra en el reparto.' })
      }
      return undefined
    })
    await screen.findByRole('heading', { name: 'IAs soportadas' })
    const openrouter = fichaEn('openrouter')
    expect(within(openrouter).getByText('Falta la clave')).toBeInTheDocument()
    fireEvent.click(within(openrouter).getByRole('button', { name: /Agregar clave/ }))
    const dialogo = await screen.findByRole('dialog')
    fireEvent.change(within(dialogo).getByLabelText('Clave de OpenRouter'), { target: { value: 'clave-de-prueba' } })
    fireEvent.click(within(dialogo).getByRole('button', { name: 'Guardar' }))
    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledWith(
        '/api/v1/ajustes/ia/openrouter',
        expect.objectContaining({ method: 'PUT', body: JSON.stringify({ clave: 'clave-de-prueba' }) }),
      )
    })
    const aviso = await screen.findByRole('dialog', { name: 'OpenRouter actualizada' })
    fireEvent.click(within(aviso).getByRole('button', { name: 'Entendido' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())

    // las otras dos siguen encendidas: no hay límite de cuántas
    expect(within(fichaEn('groq')).getByRole('switch')).toHaveAttribute('aria-checked', 'true')
    expect(within(fichaEn('opencode')).getByRole('switch')).toHaveAttribute('aria-checked', 'true')
    const interruptor = within(fichaEn('openrouter')).getByRole('switch', { name: 'En el reparto: OpenRouter' })
    expect(interruptor).toBeEnabled()
    fireEvent.click(interruptor)
    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledWith(
        '/api/v1/ajustes/ia/openrouter/reparto',
        expect.objectContaining({ method: 'PUT', body: JSON.stringify({ activa: true }) }),
      )
    })
    expect(await screen.findByText('OpenRouter entra en el reparto.')).toBeInTheDocument()
  })

  it('IA: Ollama pide una IP privada, guarda la URL con la clave y se marca como preferida', async () => {
    const fetchSpy = montar('/ajustes/ia', sesion('admin', ['ajustes.feeds']), (url, init) => {
      if (url === '/api/v1/ajustes/feeds') {
        return crearRespuesta(feedsConIa(['groq', 'opencode', 'openrouter', 'ollama', 'otro'].map((x) => fichaIa(x)), []))
      }
      if (url.startsWith('/api/v1/ajustes/ia/ollama') && init?.method === 'PUT') {
        return crearRespuesta({ ok: true, mensaje: 'Guardado.' })
      }
      return undefined
    })
    await screen.findByRole('heading', { name: 'IAs soportadas' })
    expect(screen.getByText(/Ninguna IA en el reparto todavía/)).toBeInTheDocument()
    const ollama = fichaEn('ollama')
    const campo = within(ollama).getByLabelText('URL de Ollama (tu red)')
    const guardarUrl = within(ollama).getByRole('button', { name: 'Guardar URL' })
    expect(guardarUrl).toBeDisabled()
    fireEvent.change(campo, { target: { value: 'http://192.0.2.10:11434/v1' } })
    expect(guardarUrl).toBeDisabled()
    expect(within(ollama).getByText(/solo hacia la IP privada/)).toBeInTheDocument()
    fireEvent.change(campo, { target: { value: 'http://10.0.0.5:11434/v1' } })
    expect(guardarUrl).toBeEnabled()
    // la clave se agrega con la URL escrita, sin guardarla antes
    fireEvent.click(within(ollama).getByRole('button', { name: /Agregar clave/ }))
    const dialogo = await screen.findByRole('dialog')
    fireEvent.change(within(dialogo).getByLabelText('Clave de Ollama (tu red)'), { target: { value: 'ollama' } })
    fireEvent.click(within(dialogo).getByRole('button', { name: 'Guardar' }))
    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledWith(
        '/api/v1/ajustes/ia/ollama',
        expect.objectContaining({
          method: 'PUT',
          body: JSON.stringify({ clave: 'ollama', url: 'http://10.0.0.5:11434/v1' }),
        }),
      )
    })
    const aviso = await screen.findByRole('dialog', { name: 'Ollama (tu red) actualizada' })
    fireEvent.click(within(aviso).getByRole('button', { name: 'Entendido' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    fireEvent.click(within(fichaEn('ollama')).getByRole('button', { name: 'Marcar como preferida' }))
    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledWith(
        '/api/v1/ajustes/ia/ollama/preferida',
        expect.objectContaining({ method: 'PUT', body: JSON.stringify({ preferida: true }) }),
      )
    })
  })

  it('IA: revisar un dominio con IA muestra veredicto, listas y maneja IA_NO_DISPONIBLE', async () => {
    let disponible = true
    montar('/ajustes/ia', sesion('admin', ['ajustes.dnsids']), (url, init) => {
      if (url === '/api/v1/ajustes/dns-ids') {
        return crearRespuesta({
          ok: true,
          activo: true,
          zona: { dominios: 100, generada: 1798041600, recortada: false },
          fuentes: [
            {
              id: 'phishing',
              tipo: 'feeds',
              nombre: 'Feeds de phishing',
              activa: true,
              dominios: 50,
              actualizada: 1798041000,
              estado: 'ok',
              error: '',
            },
          ],
          puntos: [],
          nunca: [],
        })
      }
      if (url === '/api/v1/ajustes/dns-ids/revisar-ia' && init?.method === 'POST') {
        if (!disponible) {
          return crearRespuesta(
            { ok: false, codigo: 'IA_NO_DISPONIBLE', msg: 'Cuota diaria de IA agotada.' },
            409,
          )
        }
        return crearRespuesta({
          ok: true,
          dominio: 'telemetria.example.com',
          veredicto: {
            veredicto: 'legitimo',
            motivo: 'Servicio de telemetría de televisor inteligente.',
            revisado: 1798041600,
            modelo: 'llama-3.3-70b-versatile',
          },
          en_listas: ['phishing'],
          nunca: false,
          msg: '',
        })
      }
      return undefined
    })

    const campo = await screen.findByLabelText('Dominio a revisar con IA')
    fireEvent.change(campo, { target: { value: 'telemetria.example.com' } })
    fireEvent.click(screen.getByRole('button', { name: 'Revisar' }))

    const modal = await screen.findByRole('dialog')
    expect(within(modal).getByText('Revisión de telemetria.example.com')).toBeInTheDocument()
    expect(within(modal).getByText('Parece legítimo')).toBeInTheDocument()
    expect(within(modal).getByText('Servicio de telemetría de televisor inteligente.')).toBeInTheDocument()
    expect(within(modal).getByText('Feeds de phishing')).toBeInTheDocument()
    expect(within(modal).getByText('No está en nunca bloquear')).toBeInTheDocument()
    fireEvent.click(within(modal).getAllByRole('button', { name: 'Cerrar' })[0])

    disponible = false
    fireEvent.click(screen.getByRole('button', { name: 'Revisar' }))
    expect(await screen.findByText('IA no disponible')).toBeInTheDocument()
    expect(screen.getByText('Cuota diaria de IA agotada.')).toBeInTheDocument()
  })

  it('Actualizar: sin el servicio del servidor lo explica y no ofrece el botón', async () => {
    montar('/ajustes/actualizar', sesion('admin', ['ajustes.actualizar']), (url) =>
      url.startsWith('/api/v1/actualizacion')
        ? crearRespuesta({
            ok: true, avance: {}, servicio: false,
            busqueda: { checked: 1766518000, instalada: 'dev-local', disponible: true, objetivo: 'abcdef1' },
          })
        : undefined,
    )
    expect(await screen.findByText('Desde aquí no se puede actualizar.')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /Actualizar ahora/ })).toBeDisabled()
  })

  it('Actualizar: dice el canal y no corta el número de la versión', async () => {
    montar('/ajustes/actualizar', sesion('admin', ['ajustes.actualizar']), (url) =>
      url.startsWith('/api/v1/actualizacion')
        ? crearRespuesta({
            ok: true, servicio: true, avance: { estado: 'ok', desde: 'a'.repeat(40), a: 'v0.1.100' },
            busqueda: { checked: 1766518000, instalada: 'v0.1.100', disponible: false, objetivo: 'v0.1.100', canal: 'estable' },
          })
        : undefined,
    )
    expect(await screen.findByText(/solo se instalan versiones firmadas y aprobadas/)).toBeInTheDocument()
    expect(screen.getAllByText('v0.1.100').length).toBeGreaterThan(1)
    expect(screen.getByText('aaaaaaa')).toBeInTheDocument()
  })

  // el user, 2026-12-26: «cuando no existan actualizaciones el boton debe permanecer desactivado»
  it.each([
    [false, true],
    [true, false],
  ])('Actualizar el panel: con disponible=%s el botón «Actualizar ahora» desactivado=%s', async (disponible, desactivado) => {
    const fetchSpy = montar('/ajustes/actualizar', sesion('admin', ['ajustes.actualizar']), (url) => {
      if (url.startsWith('/api/v1/actualizacion')) {
        return crearRespuesta({
          ok: true,
          avance: {},
          busqueda: {
            checked: 1766518000,
            instalada: 'v0.1.28',
            disponible,
            objetivo: 'abcdef1',
            n: disponible ? 2 : 0,
            mejoras: disponible ? ['panel: mejora de ejemplo'] : [],
          },
        })
      }
      return undefined
    })
    const boton = await screen.findByRole('button', { name: /Actualizar ahora/ })
    expect(screen.queryByText(/de todos modos/)).not.toBeInTheDocument()
    if (desactivado) {
      expect(boton).toBeDisabled()
      fireEvent.click(boton)
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    } else {
      expect(boton).toBeEnabled()
    }
    expect(fetchSpy.mock.calls.some(([u, i]) => String(u).includes('/actualizacion/pedir') && i?.method === 'POST')).toBe(false)
    fetchSpy.mockRestore()
  })
})

describe('Ajustes: reglas de Suricata', () => {
  const estadoReglas = {
    ok: true,
    programa: { activo: true, hora: '03:15', zona: 'America/Guayaquil', margenMin: 10, proxima: '2026-12-27T03:15:00-05:00' },
    actual: '20261226T081500Z',
    firmas: { completo: 41000 },
    releases: ['20261226T081500Z', '20261225T081500Z'],
    ultima: { codigo: 'OK', mensaje: 'reglas 20261226T081500Z', fin: '2026-12-26T03:21:00-05:00' },
  }

  it('Actualizaciones automáticas: muestra el estado, recomienda una vez al día y guarda con confirmación', async () => {
    const enviados: unknown[] = []
    montar('/ajustes/reglas', sesion('admin', ['ajustes.reglas']), (url, init) => {
      if (url === '/api/v1/ajustes/reglas/automatica' && init?.method === 'PUT') {
        const body = init.body ? JSON.parse(String(init.body)) : {}
        enviados.push(body)
        return crearRespuesta({ ...estadoReglas, programa: { ...estadoReglas.programa, activo: false, proxima: null } })
      }
      if (url === '/api/v1/ajustes/reglas') return crearRespuesta(estadoReglas)
      return undefined
    })

    expect(await screen.findByText('Actualizaciones automáticas')).toBeInTheDocument()
    expect(await screen.findByText('Recomendado: una vez al día')).toBeInTheDocument()
    expect(await screen.findByText('Correcta')).toBeInTheDocument()
    expect(screen.getByText(/41\.000|41,000|41000/)).toBeInTheDocument()
    expect(screen.getByText(/· en uso/)).toBeInTheDocument()

    const guardar = screen.getByRole('button', { name: 'Guardar' })
    expect(guardar).toBeDisabled()
    const sw = screen.getByRole('switch', { name: 'Actualizar las reglas automáticamente' })
    expect(sw).toHaveAttribute('aria-checked', 'true')
    fireEvent.click(sw)
    expect(screen.getByLabelText('Hora de la actualización diaria')).toBeDisabled()
    fireEvent.click(guardar)
    expect(await screen.findByText('Guardar la actualización automática')).toBeInTheDocument()
    expect(enviados).toHaveLength(0)
    const dialogo = screen.getByRole('dialog')
    fireEvent.click(within(dialogo).getByRole('button', { name: 'Guardar' }))
    await waitFor(() => expect(enviados).toContainEqual({ activo: false, hora: '03:15' }))
    expect(await screen.findByText('Programación guardada')).toBeInTheDocument()
  })

  it('Actualizaciones automáticas: una hora nueva activa Guardar y se envía tal cual', async () => {
    const enviados: unknown[] = []
    montar('/ajustes/reglas', sesion('admin', ['ajustes.reglas']), (url, init) => {
      if (url === '/api/v1/ajustes/reglas/automatica' && init?.method === 'PUT') {
        enviados.push(init.body ? JSON.parse(String(init.body)) : {})
        return crearRespuesta({ ...estadoReglas, programa: { ...estadoReglas.programa, hora: '04:30' } })
      }
      if (url === '/api/v1/ajustes/reglas') return crearRespuesta(estadoReglas)
      return undefined
    })
    const hora = await screen.findByLabelText('Hora de la actualización diaria')
    await waitFor(() => expect(hora).toHaveValue('03:15'))
    fireEvent.change(hora, { target: { value: '04:30' } })
    fireEvent.click(screen.getByRole('button', { name: 'Guardar' }))
    fireEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Guardar' }))
    await waitFor(() => expect(enviados).toContainEqual({ activo: true, hora: '04:30' }))
  })
})

describe('Ajustes: Shadowserver (issue #22)', () => {
  it('guarda la clave y el secreto juntos y nunca los enseña', async () => {
    const enviados: unknown[] = []
    montar('/ajustes/feeds', sesion('admin', ['ajustes.feeds']), (url, init) => {
      if (url === '/api/v1/ajustes/feeds') {
        return crearRespuesta({
          ok: true, tabla: '', generado: null, generado_texto: 'nunca', corriendo: false,
          abusech: { tiene_clave: true, estado: 'valida', comprobada: null },
          aidb: { tiene_clave: true, reportar: false, estado: 'valida', comprobada: null },
          groq: { tiene_clave: false, modelo: '', estado: null, comprobada: null },
          shadowserver: { tiene_clave: false, estado: null, comprobada: null },
        })
      }
      if (url === '/api/v1/ajustes/feeds/shadowserver' && init?.method === 'PUT') {
        enviados.push(JSON.parse(String(init.body)))
        return crearRespuesta({ ok: true, mensaje: 'Clave guardada y válida' })
      }
      return undefined
    })
    const tarjeta = await waitFor(() => {
      const t = document.getElementById('feed-shadowserver')
      expect(t).not.toBeNull()
      return t as HTMLElement
    })
    expect(within(tarjeta).getByText(/solo uso interno/)).toBeInTheDocument()
    fireEvent.click(within(tarjeta).getByRole('button', { name: /Agregar clave/ }))
    const dialogo = await screen.findByRole('dialog')
    fireEvent.change(within(dialogo).getByLabelText('Clave de la API de Shadowserver'), { target: { value: 'k-prueba' } })
    fireEvent.change(within(dialogo).getByLabelText('Secreto de Shadowserver'), { target: { value: 's-prueba' } })
    fireEvent.click(within(dialogo).getByRole('button', { name: 'Guardar' }))
    await waitFor(() => expect(enviados).toContainEqual({ clave: 'k-prueba', secreto: 's-prueba' }))
    expect(await screen.findByText('Clave guardada y válida')).toBeInTheDocument()
  })
})

describe('Ajustes: sin lo guardado no se puede guardar', () => {
  const falla = () => crearRespuesta({ ok: false, codigo: 'ERROR', mensaje: 'Falló.' }, 500)

  it('MikroTik', async () => {
    montar('/ajustes/mikrotik', sesion('admin', ['ajustes.mikrotik']), falla)
    expect(await screen.findByText(/No se pudo cargar la configuración guardada/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Guardar configuración de MikroTik', hidden: true })).toBeDisabled()
  })

  it('Empresa', async () => {
    montar('/ajustes/empresa', sesion('admin', ['ajustes.empresa']), falla)
    expect(await screen.findByText(/No se pudo cargar lo guardado/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Guardar', hidden: true })).toBeDisabled()
  })

  it('Roles', async () => {
    montar('/ajustes/roles', sesion('admin', ['usuarios.editar']), falla)
    expect((await screen.findAllByText('No se pudo cargar')).length).toBe(2)
  })
})
