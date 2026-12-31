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

// en archivo propio: ninguna prueba anterior deja la sesión a medias
describe('Ajustes: vigencia de un usuario', () => {
  it.each([
    // [caso, lo que se escribe (null = no se toca), lo que debe viajar (null = nada)]
    ['sin tocar, aunque pase la medianoche', null, null],
    ['borrando el número', '', null],
    ['con un número distinto', '30', '30'],
  ])('Usuarios: vigencia al editar %s', async (_caso, escrito, enviado) => {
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
    fireEvent.click(await screen.findByLabelText('Editar: lectura1', undefined, { timeout: 12_000 }))
    const dialogo = await screen.findByRole('dialog')
    const campo = within(dialogo).getByLabelText('Vigencia (días, contando hoy)')
    expect(campo).toHaveValue(15)
    expect(within(dialogo).getByText(/Activo hasta el 24\/03\/2030/)).toBeInTheDocument()

    if (escrito !== null) fireEvent.change(campo, { target: { value: escrito } })
    else vi.setSystemTime(new Date('2030-03-11T05:30:00Z')) // ya es día 11 en Ecuador
    if (escrito === '') expect(within(dialogo).getByText(/dejarlo vacío no cambia nada/)).toBeInTheDocument()
    fireEvent.click(within(dialogo).getByRole('button', { name: 'Guardar cambios' }))
    await waitFor(() => expect(cuerpos).toHaveLength(1))

    if (enviado === null) expect(cuerpos[0]).not.toContain('vigencia')
    else expect(JSON.parse(cuerpos[0]).vigencia_dias).toBe(enviado)
    vi.useRealTimers()
  }, 20_000)
})
