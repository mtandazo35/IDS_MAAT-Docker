import * as React from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Eye, EyeOff, KeyRound, Sparkles, Trash2, Upload, User } from 'lucide-react'
import {
  CLAVE_MINIMA,
  ROL_ETIQUETA,
  actualizarMiClave,
  actualizarMiFoto,
  type RolUsuario,
} from '../../api/ajustes'
import { ErrorApi } from '../../api/cliente'
import { copiarTexto } from '../../lib/copiar'
import { useSesion } from '../../contexto/SesionContexto'
import { Aviso, type TonoAviso } from '../ui/Aviso'
import { Boton } from '../ui/Boton'
import { Chip } from '../ui/Chip'
import { Confirmar } from '../ui/Confirmar'
import { Tarjeta, TarjetaCabecera, TarjetaCuerpo, TarjetaTitulo } from '../ui/Tarjeta'
import {
  CabeceraAjuste,
  generarClaveSegura,
  inicialesUsuario,
  leerImagenRedimensionada,
} from './CabeceraAjuste'

/** Sub-ruta `/ajustes/perfil`: foto de usuario y cambio de clave propia. */
export function AjustePerfil() {
  const { sesion } = useSesion()
  const queryClient = useQueryClient()

  const [fotoVersion, setFotoVersion] = React.useState(() => Date.now())
  const [fotoServidorOk, setFotoServidorOk] = React.useState(true)
  const [nuevaFotoData, setNuevaFotoData] = React.useState<string>('')
  const [nombreArchivo, setNombreArchivo] = React.useState<string>('')
  const [confirmarQuitarFoto, setConfirmarQuitarFoto] = React.useState(false)

  const [actual, setActual] = React.useState('')
  const [nueva, setNueva] = React.useState('')
  const [nueva2, setNueva2] = React.useState('')
  const [verClave, setVerClave] = React.useState(false)
  const [notaClave, setNotaClave] = React.useState(`Mínimo ${CLAVE_MINIMA} caracteres.`)

  const [aviso, setAviso] = React.useState<{
    titulo: string
    mensaje: string
    tono: TonoAviso
  } | null>(null)

  const mutFoto = useMutation({
    mutationFn: (avatar: string) => actualizarMiFoto(avatar),
    onSuccess: (res, avatar) => {
      setNuevaFotoData('')
      setNombreArchivo('')
      setConfirmarQuitarFoto(false)
      if (avatar === '__BORRAR__') {
        setFotoServidorOk(false)
      } else {
        setFotoServidorOk(true)
        setFotoVersion(Date.now())
      }
      void queryClient.invalidateQueries({ queryKey: ['sesion'] })
      setAviso({
        titulo: 'Foto actualizada',
        mensaje: res.mensaje || 'Tu foto fue actualizada.',
        tono: 'ok',
      })
    },
    onError: (err) => {
      setConfirmarQuitarFoto(false)
      setAviso({
        titulo: 'No se pudo guardar la foto',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al actualizar la foto.',
        tono: 'bad',
      })
    },
  })

  const mutClave = useMutation({
    mutationFn: () => actualizarMiClave(actual, nueva, nueva2),
    onSuccess: (res) => {
      setActual('')
      setNueva('')
      setNueva2('')
      setVerClave(false)
      setNotaClave(`Mínimo ${CLAVE_MINIMA} caracteres.`)
      setAviso({
        titulo: 'Clave actualizada',
        mensaje: res.mensaje || 'Tu clave fue actualizada.',
        tono: 'ok',
      })
    },
    onError: (err) => {
      setAviso({
        titulo: 'No se pudo cambiar la clave',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al actualizar la clave.',
        tono: 'bad',
      })
    },
  })

  const alElegirArchivo = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0]
    if (!f) return
    try {
      const dataUrl = await leerImagenRedimensionada(f, 160)
      setNuevaFotoData(dataUrl)
      setNombreArchivo(f.name)
    } catch (err) {
      setAviso({
        titulo: 'Imagen no válida',
        mensaje: err instanceof Error ? err.message : 'No se pudo procesar la imagen.',
        tono: 'bad',
      })
    }
  }

  const alGenerarClave = async () => {
    const generada = generarClaveSegura(14)
    setNueva(generada)
    setNueva2(generada)
    setVerClave(true)
    setNotaClave(
      (await copiarTexto(generada))
        ? 'Generada y copiada al portapapeles: guárdala en un lugar seguro.'
        : 'Clave generada: cópiala y guárdala en un lugar seguro.',
    )
  }

  const alEnviarClave = (e: React.FormEvent) => {
    e.preventDefault()
    if (!actual) {
      setAviso({ titulo: 'Datos incompletos', mensaje: 'Escribe tu clave actual.', tono: 'bad' })
      return
    }
    if (nueva.length < CLAVE_MINIMA) {
      setAviso({
        titulo: 'Clave demasiado corta',
        mensaje: `La clave nueva debe tener al menos ${CLAVE_MINIMA} caracteres.`,
        tono: 'bad',
      })
      return
    }
    if (nueva !== nueva2) {
      setAviso({
        titulo: 'Las claves no coinciden',
        mensaje: 'Las dos claves nuevas deben coincidir.',
        tono: 'bad',
      })
      return
    }
    mutClave.mutate()
  }

  const usuario = sesion?.usuario ?? ''
  const nombre = sesion?.nombre || usuario
  const rol = (sesion?.rol as RolUsuario | undefined) ?? 'lectura'
  const iniciales = inicialesUsuario(nombre, usuario)
  const vistaFoto = nuevaFotoData || (fotoServidorOk ? `/api/v1/yo/foto?v=${fotoVersion}` : '')

  return (
    <div className="space-y-5">
      <CabeceraAjuste
        titulo="Mi cuenta"
        icono={User}
        descripcion="Gestiona tu foto de perfil y cambia tu contraseña de acceso al panel. Al cambiar la clave, tu sesión actual se renueva y cualquier otra sesión abierta con tu usuario se cierra."
      />

      <div className="grid gap-5 lg:grid-cols-2">
        <Tarjeta>
          <TarjetaCabecera>
            <TarjetaTitulo>Perfil y foto</TarjetaTitulo>
          </TarjetaCabecera>
          <TarjetaCuerpo className="space-y-4">
            <div className="flex items-center gap-4">
              {vistaFoto ? (
                <img
                  src={vistaFoto}
                  alt="Foto de perfil"
                  onError={() => {
                    if (!nuevaFotoData) setFotoServidorOk(false)
                  }}
                  className="size-14 shrink-0 rounded-full border border-line object-cover"
                />
              ) : (
                <div className="flex size-14 shrink-0 items-center justify-center rounded-full bg-gradient-to-br from-brand to-brand-ink text-lg font-bold text-white">
                  {iniciales}
                </div>
              )}
              <div className="min-w-0">
                <p className="truncate text-base font-bold text-ink">{nombre}</p>
                <div className="mt-1 flex flex-wrap items-center gap-2">
                  <span className="font-mono text-xs text-ink-2">{usuario}</span>
                  <Chip variante={rol === 'admin' ? 'default' : rol === 'operador' ? 'ok' : 'muted'}>
                    {ROL_ETIQUETA[rol] ?? rol}
                  </Chip>
                </div>
              </div>
            </div>

            <div className="space-y-2 border-t border-line-2 pt-4">
              <label className="block text-xs font-semibold text-ink-2">Cambiar mi foto</label>
              <div className="flex flex-wrap items-center gap-2.5">
                <label className="inline-flex h-9 cursor-pointer items-center gap-2 rounded-[9px] border border-line bg-surface-2 px-3.5 text-xs font-semibold text-ink transition-colors hover:bg-line-2">
                  <Upload className="size-4 text-brand" aria-hidden="true" />
                  <span>Elegir imagen</span>
                  <input
                    type="file"
                    accept="image/png,image/jpeg,image/gif,image/webp"
                    aria-label="Seleccionar foto de perfil"
                    onChange={alElegirArchivo}
                    className="sr-only"
                  />
                </label>

                {nuevaFotoData && (
                  <Boton
                    type="button"
                    tamano="sm"
                    disabled={mutFoto.isPending}
                    onClick={() => mutFoto.mutate(nuevaFotoData)}
                  >
                    {mutFoto.isPending ? 'Guardando…' : 'Guardar foto'}
                  </Boton>
                )}

                {(fotoServidorOk || nuevaFotoData) && (
                  <Boton
                    type="button"
                    variante="contorno"
                    tamano="sm"
                    disabled={mutFoto.isPending}
                    onClick={() => {
                      if (nuevaFotoData && !fotoServidorOk) {
                        setNuevaFotoData('')
                        setNombreArchivo('')
                      } else {
                        setConfirmarQuitarFoto(true)
                      }
                    }}
                  >
                    <Trash2 className="size-3.5 text-bad" aria-hidden="true" />
                    Quitar foto
                  </Boton>
                )}
              </div>
              <p className="text-xs text-ink-3">
                {nombreArchivo
                  ? `Seleccionado: ${nombreArchivo} (pulsa «Guardar foto» para aplicar).`
                  : 'PNG, JPG, GIF o WebP. Se ajusta automáticamente a 160 px.'}
              </p>
            </div>
          </TarjetaCuerpo>
        </Tarjeta>

        <Tarjeta>
          <TarjetaCabecera>
            <TarjetaTitulo className="flex items-center gap-2">
              <KeyRound className="size-4 text-brand" aria-hidden="true" />
              Cambiar mi clave
            </TarjetaTitulo>
          </TarjetaCabecera>
          <TarjetaCuerpo>
            <form onSubmit={alEnviarClave} className="space-y-3.5">
              <div>
                <label htmlFor="mi-clave-actual" className="mb-1 block text-xs font-semibold text-ink-2">
                  Clave actual
                </label>
                <input
                  id="mi-clave-actual"
                  type="password"
                  autoComplete="current-password"
                  value={actual}
                  onChange={(e) => setActual(e.target.value)}
                  required
                  className="h-9 w-full rounded-[8px] border border-line bg-surface px-3 text-sm text-ink focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/25"
                />
              </div>

              <div className="grid gap-3 sm:grid-cols-2">
                <div>
                  <label htmlFor="mi-clave-nueva" className="mb-1 block text-xs font-semibold text-ink-2">
                    Clave nueva
                  </label>
                  <div className="flex gap-1.5">
                    <input
                      id="mi-clave-nueva"
                      type={verClave ? 'text' : 'password'}
                      autoComplete="new-password"
                      minLength={CLAVE_MINIMA}
                      value={nueva}
                      onChange={(e) => setNueva(e.target.value)}
                      required
                      className="h-9 min-w-0 flex-1 rounded-[8px] border border-line bg-surface px-3 text-sm text-ink focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/25"
                    />
                    <Boton
                      type="button"
                      variante="contorno"
                      tamano="icono"
                      onClick={() => setVerClave((v) => !v)}
                      aria-label={verClave ? 'Ocultar clave' : 'Ver clave'}
                      title={verClave ? 'Ocultar clave' : 'Ver clave'}
                    >
                      {verClave ? <EyeOff className="size-4" /> : <Eye className="size-4" />}
                    </Boton>
                  </div>
                </div>

                <div>
                  <label htmlFor="mi-clave-nueva2" className="mb-1 block text-xs font-semibold text-ink-2">
                    Repetir clave nueva
                  </label>
                  <input
                    id="mi-clave-nueva2"
                    type={verClave ? 'text' : 'password'}
                    autoComplete="new-password"
                    minLength={CLAVE_MINIMA}
                    value={nueva2}
                    onChange={(e) => setNueva2(e.target.value)}
                    required
                    className="h-9 w-full rounded-[8px] border border-line bg-surface px-3 text-sm text-ink focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/25"
                  />
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2">
                <p className="text-xs text-ink-3">{notaClave}</p>
                <Boton type="button" variante="contorno" tamano="sm" onClick={alGenerarClave}>
                  <Sparkles className="size-3.5" aria-hidden="true" />
                  Generar clave segura
                </Boton>
              </div>

              <div className="pt-1">
                <Boton type="submit" disabled={mutClave.isPending}>
                  {mutClave.isPending ? 'Actualizando…' : 'Actualizar mi clave'}
                </Boton>
              </div>
            </form>
          </TarjetaCuerpo>
        </Tarjeta>
      </div>

      <Confirmar
        abierto={confirmarQuitarFoto}
        onCerrar={() => setConfirmarQuitarFoto(false)}
        onConfirmar={() => mutFoto.mutate('__BORRAR__')}
        titulo="Quitar foto de perfil"
        mensaje="Se eliminará tu foto actual y volverán a mostrarse tus iniciales en la barra."
        textoConfirmar="Quitar foto"
        peligro
        ocupado={mutFoto.isPending}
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
