import * as React from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import {
  Eye,
  EyeOff,
  Loader2,
  Pencil,
  Plus,
  Power,
  Search,
  ShieldCheck,
  Sparkles,
  Trash2,
  Upload,
  Users,
} from 'lucide-react'
import {
  CLAVE_MINIMA,
  GRUPOS_EDITABLES,
  PLANTILLAS_ROL,
  ROL_DESCRIPCION,
  ROL_ETIQUETA,
  cambiarActivoUsuario,
  cambiarRolUsuario,
  crearUsuario,
  editarUsuario,
  eliminarUsuario,
  useUsuarios,
  type DatosAltaUsuario,
  type DatosEdicionUsuario,
  type RolUsuario,
  type UsuarioAjustes,
} from '../../api/ajustes'
import { ErrorApi } from '../../api/cliente'
import { copiarTexto } from '../../lib/copiar'
import { useSesion } from '../../contexto/SesionContexto'
import { AccionesFila, type AccionFila } from '../ui/AccionesFila'
import { Aviso, type TonoAviso } from '../ui/Aviso'
import { Boton } from '../ui/Boton'
import { Chip } from '../ui/Chip'
import { Confirmar } from '../ui/Confirmar'
import { Copiar } from '../ui/Copiar'
import { Modal } from '../ui/Modal'
import { Punto } from '../ui/Punto'
import { EstadoVacio, Tabla, Td, Th } from '../ui/Tabla'
import { Tarjeta, TarjetaCabecera, TarjetaCuerpo } from '../ui/Tarjeta'
import { AcordeonPermisos } from './AcordeonPermisos'
import {
  CabeceraAjuste,
  SinPermisoAjuste,
  generarClaveSegura,
  inicialesUsuario,
  leerImagenRedimensionada,
} from './CabeceraAjuste'

const RANGO_ROL: Record<RolUsuario, number> = { lectura: 0, operador: 1, admin: 2 }
const RE_USUARIO = /^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$/
const VIGENCIA_MAX_DIAS = 3650

/** AAAA-MM-DD → DD/MM/AAAA, sin pasar por `Date` (no depende de la zona del equipo). */
const fechaCorta = (iso: string) => iso.split('-').reverse().join('/')

/** Último día de una vigencia de `dias` contando hoy, en hora de Ecuador (UTC-5). */
function ultimoDia(dias: number) {
  const ecuador = Date.now() - 5 * 3_600_000
  return new Date(ecuador + (dias - 1) * 86_400_000).toISOString().slice(0, 10)
}

/** Días que le quedan hasta `vence` contando hoy (Ecuador); 0 o menos si ya pasó. */
function diasQueQuedan(vence: string) {
  return Math.round((Date.parse(vence) - Date.parse(ultimoDia(1))) / 86_400_000) + 1
}

/** Sub-ruta `/ajustes/usuarios`: gestión de usuarios, roles, puntos y permisos propios. */
export function AjusteUsuarios() {
  const { sesion, puede } = useSesion()
  const queryClient = useQueryClient()

  const puedeEditar = puede('usuarios.editar')
  const puedeBorrar = puede('usuarios.borrar')
  const puedeVer = puede('usuarios.ver') || puedeEditar || puedeBorrar
  const esAdminTotal = sesion?.rol === 'admin' && Boolean(sesion?.puede_todos)

  const consulta = useUsuarios(puedeEditar)

  const [busqueda, setBusqueda] = React.useState('')
  const [modalAlta, setModalAlta] = React.useState(false)
  const [usuarioEditar, setUsuarioEditar] = React.useState<UsuarioAjustes | null>(null)
  const [usuarioRolModal, setUsuarioRolModal] = React.useState<UsuarioAjustes | null>(null)
  const [nuevoRolRapido, setNuevoRolRapido] = React.useState<RolUsuario>('lectura')
  const [usuarioDesactivar, setUsuarioDesactivar] = React.useState<UsuarioAjustes | null>(null)
  const [usuarioBorrar, setUsuarioBorrar] = React.useState<UsuarioAjustes | null>(null)

  const [aviso, setAviso] = React.useState<{
    titulo: string
    mensaje: string
    tono: TonoAviso
  } | null>(null)

  React.useEffect(() => {
    if (consulta.error) {
      setAviso({
        titulo: 'No se pudo cargar la lista de usuarios',
        mensaje:
          consulta.error instanceof ErrorApi
            ? consulta.error.mensaje
            : 'Error al consultar los usuarios.',
        tono: 'bad',
      })
    }
  }, [consulta.error])

  // Estado del formulario (alta y edición)
  const [fUsuario, setFUsuario] = React.useState('')
  const [fNombre, setFNombre] = React.useState('')
  const [fCorreo, setFCorreo] = React.useState('')
  const [fRol, setFRol] = React.useState<RolUsuario>('lectura')
  const [fClave, setFClave] = React.useState('')
  const [fVerClave, setFVerClave] = React.useState(false)
  const [fNotaClave, setFNotaClave] = React.useState('')
  const [fAvatar, setFAvatar] = React.useState('')
  const [fAvatarVista, setFAvatarVista] = React.useState('')
  const [fPuntosModo, setFPuntosModo] = React.useState<'todos' | 'solo'>('todos')
  const [fPuntos, setFPuntos] = React.useState<string[]>([])
  const [fModoPermisos, setFModoPermisos] = React.useState<'rol' | 'propios'>('rol')
  const [fPermisos, setFPermisos] = React.useState<string[]>([])
  const [fDias, setFDias] = React.useState('')
  // lo que traía el campo al abrir: solo un número distinto cambia la fecha (aunque pase la medianoche)
  const [fDiasInicial, setFDiasInicial] = React.useState('')
  const diasCambiados = fDias !== fDiasInicial
  const [fSinCaducidad, setFSinCaducidad] = React.useState(false)

  const rolesDisponibles = React.useMemo(() => {
    const miRol = (sesion?.rol as RolUsuario | undefined) ?? 'lectura'
    const maxRango = esAdminTotal ? 2 : (RANGO_ROL[miRol] ?? 0)
    return (['lectura', 'operador', 'admin'] as const).filter((r) => RANGO_ROL[r] <= maxRango)
  }, [esAdminTotal, sesion?.rol])

  const permisosConcedibles = React.useMemo(() => {
    if (esAdminTotal) return null
    return new Set(sesion?.permisos ?? [])
  }, [esAdminTotal, sesion?.permisos])

  const abrirModalAlta = () => {
    const rolInicial: RolUsuario = 'lectura'
    setFUsuario('')
    setFNombre('')
    setFCorreo('')
    setFRol(rolInicial)
    setFClave('')
    setFVerClave(false)
    setFNotaClave(`Mínimo ${CLAVE_MINIMA} caracteres. Con «Generar» se crea una segura y se copia.`)
    setFAvatar('')
    setFAvatarVista('')
    setFPuntosModo(sesion?.puede_todos ? 'todos' : 'solo')
    setFPuntos([])
    setFModoPermisos('rol')
    setFPermisos([...(PLANTILLAS_ROL[rolInicial] ?? [])])
    setFDias('')
    setFDiasInicial('')
    setFSinCaducidad(false)
    setModalAlta(true)
  }

  const abrirModalEditar = (u: UsuarioAjustes) => {
    const tienePropios = Array.isArray(u.permisos)
    setFUsuario(u.user)
    setFNombre(u.nombre ?? '')
    setFCorreo(u.correo ?? '')
    setFRol(u.role)
    setFClave('')
    setFVerClave(false)
    setFNotaClave(`Vacía = no se cambia. Si la escribes, mínimo ${CLAVE_MINIMA} caracteres.`)
    setFAvatar('')
    setFAvatarVista(u.avatar && u.avatar.startsWith('data:image/') ? u.avatar : '')
    setFPuntosModo(u.puntos === undefined ? 'todos' : 'solo')
    setFPuntos(u.puntos ?? [])
    setFModoPermisos(tienePropios ? 'propios' : 'rol')
    setFPermisos(tienePropios ? [...(u.permisos ?? [])] : [...(PLANTILLAS_ROL[u.role] ?? [])])
    const quedan = u.vence && !u.vencido ? diasQueQuedan(u.vence) : 0
    const dias = quedan > 0 ? String(quedan) : ''
    setFDias(dias)
    setFDiasInicial(dias)
    setFSinCaducidad(false)
    setUsuarioEditar(u)
  }

  const recargar = () => {
    void queryClient.invalidateQueries({ queryKey: ['ajustes-usuarios'] })
    void queryClient.invalidateQueries({ queryKey: ['sesion'] })
  }

  const mutCrear = useMutation({
    mutationFn: (datos: DatosAltaUsuario) => crearUsuario(datos),
    onSuccess: (res) => {
      setModalAlta(false)
      recargar()
      setAviso({
        titulo: 'Usuario creado',
        mensaje: res.mensaje || 'El usuario fue creado correctamente.',
        tono: 'ok',
      })
    },
    onError: (err) => {
      setAviso({
        titulo: 'No se pudo crear el usuario',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al crear el usuario.',
        tono: 'bad',
      })
    },
  })

  const mutEditar = useMutation({
    mutationFn: ({ user, datos }: { user: string; datos: DatosEdicionUsuario }) =>
      editarUsuario(user, datos),
    onSuccess: (res) => {
      setUsuarioEditar(null)
      recargar()
      setAviso({
        titulo: 'Usuario actualizado',
        mensaje: res.mensaje || 'Cambios guardados.',
        tono: 'ok',
      })
    },
    onError: (err) => {
      setAviso({
        titulo: 'No se pudo actualizar el usuario',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al guardar los cambios.',
        tono: 'bad',
      })
    },
  })

  const mutRol = useMutation({
    mutationFn: ({ user, rol }: { user: string; rol: RolUsuario }) => cambiarRolUsuario(user, rol),
    onSuccess: (res) => {
      setUsuarioRolModal(null)
      recargar()
      setAviso({
        titulo: 'Rol actualizado',
        mensaje: res.mensaje || 'El rol del usuario fue actualizado.',
        tono: 'ok',
      })
    },
    onError: (err) => {
      setUsuarioRolModal(null)
      setAviso({
        titulo: 'No se pudo cambiar el rol',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al cambiar el rol.',
        tono: 'bad',
      })
    },
  })

  const mutActivo = useMutation({
    mutationFn: ({ user, activo }: { user: string; activo: boolean }) =>
      cambiarActivoUsuario(user, activo),
    onSuccess: (res) => {
      setUsuarioDesactivar(null)
      recargar()
      setAviso({
        titulo: res.activo ? 'Usuario activado' : 'Usuario desactivado',
        mensaje:
          res.mensaje ||
          (res.activo ? 'El usuario puede volver a entrar.' : 'El usuario quedó desactivado.'),
        tono: 'ok',
      })
    },
    onError: (err) => {
      setUsuarioDesactivar(null)
      setAviso({
        titulo: 'No se pudo cambiar el estado',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al cambiar el estado del usuario.',
        tono: 'bad',
      })
    },
  })

  const mutBorrar = useMutation({
    mutationFn: (user: string) => eliminarUsuario(user),
    onSuccess: (res) => {
      setUsuarioBorrar(null)
      recargar()
      setAviso({
        titulo: 'Usuario eliminado',
        mensaje: res.mensaje || 'El usuario fue eliminado.',
        tono: 'ok',
      })
    },
    onError: (err) => {
      setUsuarioBorrar(null)
      setAviso({
        titulo: 'No se pudo eliminar el usuario',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al eliminar el usuario.',
        tono: 'bad',
      })
    },
  })

  if (!puedeVer) {
    return <SinPermisoAjuste permiso="usuarios.editar" />
  }

  const mapaNombresPuntos = new Map(
    (sesion?.puntos ?? []).map((p) => [p.id, p.nombre || p.id]),
  )

  const usuarios = consulta.data?.usuarios ?? []
  const filtrados = usuarios.filter((u) => {
    const q = busqueda.trim().toLowerCase()
    if (!q) return true
    return `${u.user} ${u.nombre ?? ''} ${u.correo ?? ''} ${u.role}`.toLowerCase().includes(q)
  })

  const describirPuntos = (u: UsuarioAjustes): { texto: string; tono: 'ok' | 'warn' | 'muted' } => {
    if (u.puntos === undefined) return { texto: 'Todos', tono: 'muted' }
    if (u.puntos.length === 0) return { texto: 'Ninguno', tono: 'warn' }
    const nombres = u.puntos.map((pid) => mapaNombresPuntos.get(pid) ?? pid).join(', ')
    return { texto: nombres, tono: 'ok' }
  }

  const alGenerar = async () => {
    const generada = generarClaveSegura(14)
    setFClave(generada)
    setFVerClave(true)
    setFNotaClave(
      (await copiarTexto(generada))
        ? 'Generada y copiada: pásala por un canal seguro; al guardar ya no se vuelve a ver.'
        : 'Generada: pásala al usuario por un canal seguro; al guardar ya no se vuelve a ver.',
    )
  }

  const alElegirFoto = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0]
    if (!f) return
    try {
      const dataUrl = await leerImagenRedimensionada(f, 160)
      setFAvatar(dataUrl)
      setFAvatarVista(dataUrl)
    } catch (err) {
      setAviso({
        titulo: 'Foto no válida',
        mensaje: err instanceof Error ? err.message : 'No se pudo leer la imagen.',
        tono: 'bad',
      })
    }
  }

  const alternarPunto = (pid: string, marcado: boolean) => {
    setFPuntos((prev) =>
      marcado ? Array.from(new Set([...prev, pid])).sort() : prev.filter((x) => x !== pid),
    )
  }

  const diasValidos = () => {
    if (!fDias || !diasCambiados) return true
    const n = Number(fDias)
    if (Number.isInteger(n) && n >= 1 && n <= VIGENCIA_MAX_DIAS) return true
    setAviso({
      titulo: 'Vigencia no válida',
      mensaje: `La vigencia son días: un número entre 1 y ${VIGENCIA_MAX_DIAS}.`,
      tono: 'bad',
    })
    return false
  }

  const enviarAlta = (e: React.FormEvent) => {
    e.preventDefault()
    const usuarioLimpio = fUsuario.trim().toLowerCase()
    if (!RE_USUARIO.test(usuarioLimpio)) {
      setAviso({
        titulo: 'Usuario no válido',
        mensaje:
          'Usa letras sin tildes ni eñe, números, punto, guion o guion bajo, sin espacios (máx. 32).',
        tono: 'bad',
      })
      return
    }
    if (fClave.length < CLAVE_MINIMA) {
      setAviso({
        titulo: 'Clave demasiado corta',
        mensaje: `La clave debe tener al menos ${CLAVE_MINIMA} caracteres.`,
        tono: 'bad',
      })
      return
    }
    const cuerpo: DatosAltaUsuario = {
      usuario: usuarioLimpio,
      clave: fClave,
      rol: fRol,
      nombre: fNombre.trim(),
      correo: fCorreo.trim(),
      puntos_modo: fPuntosModo,
    }
    if (fAvatar) cuerpo.avatar = fAvatar
    if (fPuntosModo === 'solo') cuerpo.puntos = fPuntos
    if (fModoPermisos === 'propios') {
      cuerpo.perm_grupos = GRUPOS_EDITABLES
      cuerpo.perm = fPermisos
    }
    if (!diasValidos()) return
    if (fDias) cuerpo.vigencia_dias = fDias
    mutCrear.mutate(cuerpo)
  }

  const enviarEdicion = (e: React.FormEvent) => {
    e.preventDefault()
    if (!usuarioEditar) return
    if (fClave && fClave.length < CLAVE_MINIMA) {
      setAviso({
        titulo: 'Clave demasiado corta',
        mensaje: `Si escribes una clave nueva, debe tener al menos ${CLAVE_MINIMA} caracteres.`,
        tono: 'bad',
      })
      return
    }
    const cuerpo: DatosEdicionUsuario = {
      nombre: fNombre.trim(),
      correo: fCorreo.trim(),
      rol: fRol,
      puntos_modo: fPuntosModo,
    }
    if (fClave) cuerpo.clave = fClave
    if (fAvatar) cuerpo.avatar = fAvatar
    if (fPuntosModo === 'solo') cuerpo.puntos = fPuntos
    if (fModoPermisos === 'propios') {
      cuerpo.perm_grupos = GRUPOS_EDITABLES
      cuerpo.perm = fPermisos
    } else if (Array.isArray(usuarioEditar.permisos)) {
      cuerpo.usar_rol = '1'
    }
    if (!diasValidos()) return
    if (fSinCaducidad) cuerpo.vigencia_quitar = '1'
    else if (fDias && diasCambiados) cuerpo.vigencia_dias = fDias
    mutEditar.mutate({ user: usuarioEditar.user, datos: cuerpo })
  }

  const renderVigencia = (esEdicion: boolean) => {
    const u = esEdicion ? usuarioEditar : null
    const esMia = u !== null && u.user === sesion?.usuario
    const dias = Number(fDias)
    const nueva =
      fDias && diasCambiados && Number.isInteger(dias) && dias >= 1 && dias <= VIGENCIA_MAX_DIAS
        ? ultimoDia(dias)
        : ''
    let estado = 'Vacía = la cuenta no caduca.'
    const vigente = u?.vence && !u.vencido ? fechaCorta(u.vence) : ''
    if (esMia)
      estado = `${vigente ? `Activo hasta el ${vigente}. ` : ''}No puedes cambiar la vigencia de tu propia cuenta.`
    else if (fSinCaducidad) estado = 'Al guardar, la cuenta dejará de caducar.'
    else if (nueva) estado = `Activo hasta el ${fechaCorta(nueva)} incluido (hora de Ecuador).`
    else if (u?.vence)
      estado = u.vencido
        ? `Venció el ${fechaCorta(u.vence)}: no puede entrar. Escribe días nuevos para renovarla.`
        : fDias
          ? `Activo hasta el ${vigente} incluido. Si no cambias el número, la fecha no se mueve.`
          : `Sigue activo hasta el ${vigente}: dejarlo vacío no cambia nada. Para que no caduque, marca «Quitar la caducidad».`
    else if (u) estado = 'Sin caducidad. Escribe días para ponerle una.'

    return (
      <div>
        <label htmlFor="usr-vigencia" className="mb-1 block text-xs font-semibold text-ink-2">
          Vigencia (días, contando hoy)
        </label>
        <div className="flex flex-wrap items-center gap-3">
          <input
            id="usr-vigencia"
            type="number"
            inputMode="numeric"
            min={1}
            // lo que ya traía la cuenta no lo frena el navegador aunque pase del tope
            max={diasCambiados ? VIGENCIA_MAX_DIAS : undefined}
            step={1}
            value={fDias}
            onChange={(e) => setFDias(e.target.value)}
            disabled={esMia || fSinCaducidad}
            placeholder="ej. 30"
            className="h-9 w-32 rounded-[8px] border border-line bg-surface px-3 text-sm text-ink placeholder:text-ink-3 focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/25 disabled:bg-surface-2"
          />
          {u?.vence && !esMia && (
            <label className="inline-flex cursor-pointer items-center gap-2 text-xs font-medium text-ink">
              <input
                type="checkbox"
                checked={fSinCaducidad}
                onChange={(e) => setFSinCaducidad(e.target.checked)}
                className="size-4 accent-brand"
              />
              Quitar la caducidad
            </label>
          )}
        </div>
        <p className={`mt-1 text-xs ${u?.vencido && !nueva ? 'font-semibold text-bad' : 'text-ink-3'}`}>
          {estado}
        </p>
      </div>
    )
  }

  const renderCamposComunes = (esEdicion: boolean) => (
    <div className="space-y-4">
      <div className="grid gap-3 sm:grid-cols-2">
        <div>
          <label htmlFor="usr-nombre" className="mb-1 block text-xs font-semibold text-ink-2">
            Nombre a mostrar
          </label>
          <input
            id="usr-nombre"
            type="text"
            maxLength={60}
            value={fNombre}
            onChange={(e) => setFNombre(e.target.value)}
            placeholder={esEdicion ? 'Sin nombre guardado' : 'Opcional'}
            className="h-9 w-full rounded-[8px] border border-line bg-surface px-3 text-sm text-ink placeholder:text-ink-3 focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/25"
          />
        </div>

        <div>
          <label htmlFor="usr-login" className="mb-1 block text-xs font-semibold text-ink-2">
            Usuario para entrar
          </label>
          <input
            id="usr-login"
            type="text"
            maxLength={32}
            value={fUsuario}
            onChange={(e) => setFUsuario(e.target.value)}
            readOnly={esEdicion}
            disabled={esEdicion}
            required={!esEdicion}
            placeholder="ej. operador1"
            className="h-9 w-full rounded-[8px] border border-line bg-surface px-3 font-mono text-sm text-ink placeholder:text-ink-3 focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/25 disabled:bg-surface-2 disabled:text-ink-2"
          />
          <p className="mt-1 text-[11px] text-ink-3">
            {esEdicion
              ? 'El usuario no se cambia nunca. Si hace falta otro, crea uno nuevo y elimina este.'
              : 'Letras sin tildes, números, punto, guion y guion bajo, sin espacios.'}
          </p>
        </div>
      </div>

      <div className="grid gap-3 sm:grid-cols-2">
        <div>
          <label htmlFor="usr-correo" className="mb-1 block text-xs font-semibold text-ink-2">
            Correo
          </label>
          <input
            id="usr-correo"
            type="email"
            maxLength={80}
            value={fCorreo}
            onChange={(e) => setFCorreo(e.target.value)}
            placeholder="Opcional"
            className="h-9 w-full rounded-[8px] border border-line bg-surface px-3 text-sm text-ink placeholder:text-ink-3 focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/25"
          />
        </div>

        <div>
          <label htmlFor="usr-rol" className="mb-1 block text-xs font-semibold text-ink-2">
            Rol
          </label>
          <select
            id="usr-rol"
            value={fRol}
            onChange={(e) => {
              const nuevoRol = e.target.value as RolUsuario
              setFRol(nuevoRol)
              if (fModoPermisos === 'rol') {
                setFPermisos([...(PLANTILLAS_ROL[nuevoRol] ?? [])])
              }
            }}
            className="h-9 w-full cursor-pointer rounded-[8px] border border-line bg-surface px-2.5 text-sm text-ink focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/25"
          >
            {rolesDisponibles.map((r) => (
              <option key={r} value={r}>
                {ROL_ETIQUETA[r]}
              </option>
            ))}
          </select>
        </div>
      </div>
      <p className="-mt-2 text-xs text-ink-2">{ROL_DESCRIPCION[fRol]}</p>

      {renderVigencia(esEdicion)}

      <div className="space-y-2 rounded-[10px] border border-line bg-surface-2 p-3">
        <span className="block text-xs font-semibold text-ink">Puntos que ve</span>
        {fRol === 'admin' && fPuntosModo === 'solo' && (
          <p className="text-xs text-warn">
            Un administrador con «Solo estos puntos» gestiona únicamente esos puntos; los ajustes
            globales, usuarios y actualizaciones quedan reservados a un administrador con todos.
          </p>
        )}
        <div className="flex flex-wrap gap-4 text-xs font-medium text-ink">
          {sesion?.puede_todos && (
            <label className="inline-flex cursor-pointer items-center gap-2">
              <input
                type="radio"
                name="puntos_modo"
                value="todos"
                checked={fPuntosModo === 'todos'}
                onChange={() => setFPuntosModo('todos')}
                className="accent-brand"
              />
              Todos los puntos
            </label>
          )}
          <label className="inline-flex cursor-pointer items-center gap-2">
            <input
              type="radio"
              name="puntos_modo"
              value="solo"
              checked={fPuntosModo === 'solo'}
              onChange={() => setFPuntosModo('solo')}
              className="accent-brand"
            />
            Solo estos puntos
          </label>
        </div>

        {fPuntosModo === 'solo' && (
          <div className="mt-2 space-y-1.5 rounded-[8px] border border-line bg-surface p-2.5">
            {(sesion?.puntos ?? []).length === 0 ? (
              <p className="text-xs text-ink-3">Todavía no hay puntos dados de alta.</p>
            ) : (
              <div className="grid max-h-40 gap-1.5 overflow-y-auto sm:grid-cols-2">
                {(sesion?.puntos ?? []).map((p) => (
                  <label
                    key={p.id}
                    className="flex cursor-pointer items-center gap-2 rounded px-1.5 py-1 text-xs text-ink hover:bg-surface-2"
                  >
                    <input
                      type="checkbox"
                      checked={fPuntos.includes(p.id)}
                      onChange={(e) => alternarPunto(p.id, e.target.checked)}
                      className="size-4 accent-brand"
                    />
                    <span className="truncate">{p.nombre}</span>
                    <span className="font-mono text-[11px] text-ink-3">{p.id}</span>
                  </label>
                ))}
              </div>
            )}
            <p className="text-[11px] text-ink-3">
              Sin ninguno marcado el usuario no verá ningún punto hasta que le asignes uno.
            </p>
          </div>
        )}
      </div>

      <div className="space-y-2 rounded-[10px] border border-line bg-surface-2 p-3">
        <span className="block text-xs font-semibold text-ink">Permisos del usuario</span>
        <div className="flex flex-wrap gap-4 text-xs font-medium text-ink">
          <label className="inline-flex cursor-pointer items-center gap-2">
            <input
              type="radio"
              name="modo_permisos"
              checked={fModoPermisos === 'rol'}
              onChange={() => setFModoPermisos('rol')}
              className="accent-brand"
            />
            Usar los permisos de su rol ({ROL_ETIQUETA[fRol]})
          </label>
          <label className="inline-flex cursor-pointer items-center gap-2">
            <input
              type="radio"
              name="modo_permisos"
              checked={fModoPermisos === 'propios'}
              onChange={() => {
                setFModoPermisos('propios')
                if (fPermisos.length === 0) {
                  setFPermisos([...(PLANTILLAS_ROL[fRol] ?? [])])
                }
              }}
              className="accent-brand"
            />
            Personalizar permisos propios
          </label>
        </div>

        {fModoPermisos === 'propios' && (
          <div className="mt-2">
            <AcordeonPermisos
              rolBase={fRol}
              marcados={fPermisos}
              onCambiar={setFPermisos}
              permisosConcedibles={permisosConcedibles}
            />
          </div>
        )}
      </div>

      <div>
        <label htmlFor="usr-clave" className="mb-1 block text-xs font-semibold text-ink-2">
          {esEdicion ? 'Clave nueva (opcional)' : 'Clave'}
        </label>
        <div className="flex flex-wrap gap-1.5">
          <input
            id="usr-clave"
            type={fVerClave ? 'text' : 'password'}
            autoComplete="new-password"
            minLength={CLAVE_MINIMA}
            required={!esEdicion}
            value={fClave}
            onChange={(e) => setFClave(e.target.value)}
            placeholder={esEdicion ? 'Vacía = no se cambia' : ''}
            className="h-9 min-w-[12rem] flex-1 rounded-[8px] border border-line bg-surface px-3 text-sm text-ink placeholder:text-ink-3 focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/25"
          />
          <Boton
            type="button"
            variante="contorno"
            tamano="sm"
            onClick={() => setFVerClave((v) => !v)}
          >
            {fVerClave ? <EyeOff className="size-3.5" /> : <Eye className="size-3.5" />}
            {fVerClave ? 'Ocultar' : 'Ver'}
          </Boton>
          <Boton type="button" variante="contorno" tamano="sm" onClick={alGenerar}>
            <Sparkles className="size-3.5" />
            Generar
          </Boton>
        </div>
        <p className="mt-1 text-xs text-ink-3">{fNotaClave}</p>
      </div>

      <div>
        <span className="mb-1 block text-xs font-semibold text-ink-2">Foto (opcional)</span>
        <div className="flex items-center gap-3">
          {fAvatarVista ? (
            <img
              src={fAvatarVista}
              alt=""
              className="size-11 shrink-0 rounded-full border border-line object-cover"
            />
          ) : (
            <span className="flex size-11 shrink-0 items-center justify-center rounded-full bg-brand-soft text-xs font-bold text-brand-ink">
              {inicialesUsuario(fNombre, fUsuario)}
            </span>
          )}
          <div className="flex flex-wrap items-center gap-2">
            <label className="inline-flex h-8 cursor-pointer items-center gap-1.5 rounded-[8px] border border-line bg-surface-2 px-3 text-xs font-semibold text-ink hover:bg-line-2">
              <Upload className="size-3.5 text-brand" aria-hidden="true" />
              Elegir imagen
              <input
                type="file"
                accept="image/png,image/jpeg,image/gif,image/webp"
                aria-label="Seleccionar foto del usuario"
                onChange={alElegirFoto}
                className="sr-only"
              />
            </label>
            {fAvatarVista && (
              <Boton
                type="button"
                variante="contorno"
                tamano="sm"
                onClick={() => {
                  setFAvatar(esEdicion ? '__BORRAR__' : '')
                  setFAvatarVista('')
                }}
              >
                Quitar foto
              </Boton>
            )}
          </div>
        </div>
      </div>
    </div>
  )

  return (
    <div className="space-y-5">
      <CabeceraAjuste
        titulo="Usuarios"
        icono={Users}
        descripcion="Altas, bajas, activación, rol, puntos asignados y permisos propios de cada cuenta."
        acciones={
          puedeEditar ? (
            <Boton type="button" onClick={abrirModalAlta}>
              <Plus className="size-4" aria-hidden="true" />
              Nuevo usuario
            </Boton>
          ) : undefined
        }
      />

      <section aria-label="Leyenda de roles" className="grid gap-3 md:grid-cols-3">
        {(['admin', 'operador', 'lectura'] as const).map((rol) => (
          <Tarjeta key={rol} className="p-3.5">
            <Chip
              variante={rol === 'admin' ? 'default' : rol === 'operador' ? 'ok' : 'muted'}
            >
              {ROL_ETIQUETA[rol]}
            </Chip>
            <p className="mt-2 text-xs leading-relaxed text-ink-2">{ROL_DESCRIPCION[rol]}</p>
          </Tarjeta>
        ))}
      </section>

      <Tarjeta>
        <TarjetaCabecera>
          <div className="flex items-center gap-2">
            <span className="text-sm font-bold text-ink">Cuentas registradas</span>
            <Chip variante="muted">{usuarios.length}</Chip>
          </div>
          <div className="relative w-full sm:w-64">
            <Search
              aria-hidden="true"
              className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-ink-3"
            />
            <input
              type="search"
              value={busqueda}
              onChange={(e) => setBusqueda(e.target.value)}
              placeholder="Buscar usuario o correo…"
              aria-label="Buscar usuarios"
              className="h-9 w-full rounded-[8px] border border-line bg-surface pl-9 pr-3 text-sm text-ink placeholder:text-ink-3 focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/25"
            />
          </div>
        </TarjetaCabecera>

        {!puedeEditar ? (
          <TarjetaCuerpo>
            <EstadoVacio
              titulo="Edición restringida"
              descripcion="Se requiere el permiso «Crear y editar usuarios» (usuarios.editar) para listar y modificar cuentas."
            />
          </TarjetaCuerpo>
        ) : consulta.isLoading ? (
          <TarjetaCuerpo className="flex items-center justify-center gap-2 py-12 text-sm text-ink-2">
            <Loader2 className="size-4 animate-spin" aria-hidden="true" />
            Cargando usuarios…
          </TarjetaCuerpo>
        ) : filtrados.length === 0 ? (
          <TarjetaCuerpo>
            <EstadoVacio titulo="Sin usuarios que coincidan con la búsqueda" />
          </TarjetaCuerpo>
        ) : (
          <Tabla id="ajustes-usuarios">
            <thead>
              <tr>
                <Th>Usuario</Th>
                <Th>Correo</Th>
                <Th>Rol</Th>
                <Th>Estado</Th>
                <Th>Vigencia</Th>
                <Th>Puntos</Th>
                <Th sinOrden>
                  Acciones
                </Th>
              </tr>
            </thead>
            <tbody>
              {filtrados.map((u) => {
                const esYo = u.user === sesion?.usuario
                const activo = u.activo !== false
                const pts = describirPuntos(u)
                const acciones: AccionFila[] = []

                if (puedeEditar && (!esYo || esAdminTotal)) {
                  acciones.push({
                    texto: 'Editar',
                    icono: Pencil,
                    onSelect: () => abrirModalEditar(u),
                  })
                  if (!esYo) {
                    acciones.push({
                      texto: 'Cambiar rol',
                      icono: ShieldCheck,
                      onSelect: () => {
                        setNuevoRolRapido(u.role)
                        setUsuarioRolModal(u)
                      },
                    })
                  }
                }
                if (puedeBorrar && !esYo) {
                  acciones.push({
                    texto: activo ? 'Desactivar' : 'Activar',
                    icono: Power,
                    onSelect: () => {
                      if (activo) setUsuarioDesactivar(u)
                      else mutActivo.mutate({ user: u.user, activo: true })
                    },
                  })
                  acciones.push({
                    texto: 'Eliminar',
                    icono: Trash2,
                    peligro: true,
                    separadoAntes: true,
                    onSelect: () => setUsuarioBorrar(u),
                  })
                }

                return (
                  <tr key={u.user}>
                    <Td valor={u.nombre || u.user}>
                      <div className="mx-auto flex w-52 items-center justify-start! gap-2.5 text-left">
                        {u.avatar && u.avatar.startsWith('data:image/') ? (
                          <img
                            src={u.avatar}
                            alt=""
                            className="size-8 shrink-0 rounded-full object-cover"
                          />
                        ) : (
                          <span className="flex size-8 shrink-0 items-center justify-center rounded-full bg-brand-soft text-xs font-bold text-brand-ink">
                            {inicialesUsuario(u.nombre ?? '', u.user)}
                          </span>
                        )}
                        <div className="min-w-0 leading-tight">
                          <div className="flex items-center gap-1.5">
                            <span className="font-semibold text-ink">
                              {u.nombre || u.user}
                            </span>
                            {esYo && (
                              <Chip variante="default" className="px-1.5 py-0 text-[10px]">
                                tú
                              </Chip>
                            )}
                          </div>
                          <Copiar texto={u.user} flotante className="text-xs text-ink-3" />
                        </div>
                      </div>
                    </Td>
                    <Td valor={u.correo ?? ''} className="text-xs text-ink-2">
                      {u.correo || <span className="text-ink-3">—</span>}
                    </Td>
                    <Td valor={u.role}>
                      <div className="flex items-center gap-1.5">
                        <Chip
                          variante={
                            u.role === 'admin'
                              ? 'default'
                              : u.role === 'operador'
                                ? 'ok'
                                : 'muted'
                          }
                        >
                          {ROL_ETIQUETA[u.role] ?? u.role}
                        </Chip>
                        {Array.isArray(u.permisos) && (
                          <Chip
                            variante="warn"
                            title="Tiene permisos propios distintos de los de su rol"
                          >
                            propios
                          </Chip>
                        )}
                      </div>
                    </Td>
                    <Td valor={!activo ? 'Desactivado' : u.vencido ? 'Vencido' : 'Activo'}>
                      <Punto
                        tono={!activo ? 'muted' : u.vencido ? 'bad' : 'ok'}
                        className="text-xs font-semibold"
                      >
                        {!activo ? 'Desactivado' : u.vencido ? 'Vencido' : 'Activo'}
                      </Punto>
                    </Td>
                    <Td valor={u.vence ?? '9999-99-99'} className="whitespace-nowrap text-xs">
                      {u.vence ? (
                        <span className={u.vencido ? 'font-bold text-bad' : 'text-ink'}>
                          {u.vencido ? 'Venció el ' : 'Hasta el '}
                          {fechaCorta(u.vence)}
                        </span>
                      ) : (
                        <span className="text-ink-3">Sin caducidad</span>
                      )}
                    </Td>
                    <Td valor={pts.texto} className="max-w-[16rem] truncate text-xs">
                      <span
                        title={pts.texto}
                        className={
                          pts.tono === 'warn'
                            ? 'font-bold text-warn'
                            : pts.tono === 'ok'
                              ? 'text-ink'
                              : 'text-ink-2'
                        }
                      >
                        {pts.texto}
                      </span>
                    </Td>
                    <Td>
                      {acciones.length > 0 ? (
                        <AccionesFila acciones={acciones} sujeto={u.user} />
                      ) : (
                        <span className="block text-center text-xs text-ink-3">—</span>
                      )}
                    </Td>
                  </tr>
                )
              })}
            </tbody>
          </Tabla>
        )}
      </Tarjeta>

      <Modal
        abierto={modalAlta}
        onCerrar={() => setModalAlta(false)}
        titulo="Nuevo usuario"
        tamano="lg"
        pie={
          <>
            <Boton variante="contorno" onClick={() => setModalAlta(false)} disabled={mutCrear.isPending}>
              Cancelar
            </Boton>
            <Boton type="submit" form="form-alta-usuario" disabled={mutCrear.isPending}>
              {mutCrear.isPending ? 'Creando…' : 'Crear usuario'}
            </Boton>
          </>
        }
      >
        <form id="form-alta-usuario" onSubmit={enviarAlta}>
          {renderCamposComunes(false)}
        </form>
      </Modal>

      <Modal
        abierto={usuarioEditar !== null}
        onCerrar={() => setUsuarioEditar(null)}
        titulo={usuarioEditar ? `Editar usuario: ${usuarioEditar.user}` : 'Editar usuario'}
        tamano="lg"
        pie={
          <>
            <Boton
              variante="contorno"
              onClick={() => setUsuarioEditar(null)}
              disabled={mutEditar.isPending}
            >
              Cancelar
            </Boton>
            <Boton type="submit" form="form-editar-usuario" disabled={mutEditar.isPending}>
              {mutEditar.isPending ? 'Guardando…' : 'Guardar cambios'}
            </Boton>
          </>
        }
      >
        <form id="form-editar-usuario" onSubmit={enviarEdicion}>
          {renderCamposComunes(true)}
        </form>
      </Modal>

      <Modal
        abierto={usuarioRolModal !== null}
        onCerrar={() => setUsuarioRolModal(null)}
        titulo={usuarioRolModal ? `Cambiar rol de ${usuarioRolModal.user}` : 'Cambiar rol'}
        tamano="sm"
        pie={
          <>
            <Boton
              variante="contorno"
              onClick={() => setUsuarioRolModal(null)}
              disabled={mutRol.isPending}
            >
              Cancelar
            </Boton>
            <Boton
              onClick={() => {
                if (usuarioRolModal) {
                  mutRol.mutate({ user: usuarioRolModal.user, rol: nuevoRolRapido })
                }
              }}
              disabled={mutRol.isPending}
            >
              {mutRol.isPending ? 'Guardando…' : 'Guardar rol'}
            </Boton>
          </>
        }
      >
        <div className="space-y-3">
          <label htmlFor="cambio-rol-select" className="block text-xs font-semibold text-ink-2">
            Nuevo rol
          </label>
          <select
            id="cambio-rol-select"
            value={nuevoRolRapido}
            onChange={(e) => setNuevoRolRapido(e.target.value as RolUsuario)}
            className="h-9 w-full cursor-pointer rounded-[8px] border border-line bg-surface px-2.5 text-sm text-ink focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/25"
          >
            {rolesDisponibles.map((r) => (
              <option key={r} value={r}>
                {ROL_ETIQUETA[r]}
              </option>
            ))}
          </select>
          <p className="text-xs text-ink-2">{ROL_DESCRIPCION[nuevoRolRapido]}</p>
        </div>
      </Modal>

      <Confirmar
        abierto={usuarioDesactivar !== null}
        onCerrar={() => setUsuarioDesactivar(null)}
        onConfirmar={() => {
          if (usuarioDesactivar) {
            mutActivo.mutate({ user: usuarioDesactivar.user, activo: false })
          }
        }}
        titulo="Desactivar usuario"
        mensaje={
          usuarioDesactivar
            ? `${usuarioDesactivar.user} no podrá entrar hasta que lo vuelvas a activar. Sus sesiones abiertas se cierran.`
            : ''
        }
        textoConfirmar="Desactivar"
        peligro
        ocupado={mutActivo.isPending}
      />

      <Confirmar
        abierto={usuarioBorrar !== null}
        onCerrar={() => setUsuarioBorrar(null)}
        onConfirmar={() => {
          if (usuarioBorrar) mutBorrar.mutate(usuarioBorrar.user)
        }}
        titulo="Eliminar usuario"
        mensaje={
          usuarioBorrar
            ? `${usuarioBorrar.user} dejará de poder entrar al panel. No se borra nada de lo que haya hecho en el registro.`
            : ''
        }
        textoConfirmar="Eliminar"
        peligro
        ocupado={mutBorrar.isPending}
      />

      <Aviso
        abierto={aviso !== null}
        onCerrar={() => setAviso(null)}
        titulo={aviso?.titulo ?? ''}
        mensaje={aviso?.mensaje ?? ''}
        tono={aviso?.tono ?? 'info'}
      />
    </div>
  )
}
