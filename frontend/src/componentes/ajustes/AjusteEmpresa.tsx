import * as React from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Building2, Loader2, Trash2, Upload } from 'lucide-react'
import { guardarEmpresaAjustes, useEmpresaAjustes } from '../../api/ajustes'
import { ErrorApi } from '../../api/cliente'
import { useSesion } from '../../contexto/SesionContexto'
import { Aviso, type TonoAviso } from '../ui/Aviso'
import { Boton } from '../ui/Boton'
import { Confirmar } from '../ui/Confirmar'
import { Tarjeta, TarjetaCabecera, TarjetaCuerpo, TarjetaTitulo } from '../ui/Tarjeta'
import { CabeceraAjuste, SinPermisoAjuste, leerImagenRedimensionada } from './CabeceraAjuste'

/** Sub-ruta `/ajustes/empresa`: nombre y logo de la empresa en la cabecera. */
export function AjusteEmpresa() {
  const { puede } = useSesion()
  const queryClient = useQueryClient()
  const permitido = puede('ajustes.empresa')

  const consulta = useEmpresaAjustes(permitido)

  const [nombre, setNombre] = React.useState('')
  const [logoAccion, setLogoAccion] = React.useState<string>('') // '' = conservar, '__BORRAR__' = quitar, 'data:image/...' = nuevo
  const [nombreArchivo, setNombreArchivo] = React.useState('')
  const [inicializado, setInicializado] = React.useState(false)
  const [confirmarQuitar, setConfirmarQuitar] = React.useState(false)
  const [aviso, setAviso] = React.useState<{
    titulo: string
    mensaje: string
    tono: TonoAviso
  } | null>(null)

  React.useEffect(() => {
    if (consulta.data && !inicializado) {
      setNombre(consulta.data.nombre || '')
      setInicializado(true)
    }
  }, [consulta.data, inicializado])

  React.useEffect(() => {
    if (consulta.error) {
      setAviso({
        titulo: 'No se pudieron cargar los datos de empresa',
        mensaje:
          consulta.error instanceof ErrorApi
            ? consulta.error.mensaje
            : 'Error al consultar la empresa.',
        tono: 'bad',
      })
    }
  }, [consulta.error])

  const mutGuardar = useMutation({
    mutationFn: () => guardarEmpresaAjustes(nombre, logoAccion),
    onSuccess: (res) => {
      setLogoAccion('')
      setNombreArchivo('')
      void queryClient.invalidateQueries({ queryKey: ['ajustes-empresa'] })
      void queryClient.invalidateQueries({ queryKey: ['sesion'] })
      setAviso({
        titulo: 'Empresa actualizada',
        mensaje: res.mensaje || 'Datos de la empresa guardados.',
        tono: 'ok',
      })
    },
    onError: (err) => {
      setAviso({
        titulo: 'No se pudo guardar',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al guardar los datos de la empresa.',
        tono: 'bad',
      })
    },
  })

  if (!permitido) {
    return <SinPermisoAjuste permiso="ajustes.empresa" />
  }

  const logoActual = consulta.data?.logo ?? ''
  const logoEfectivo =
    logoAccion === '__BORRAR__'
      ? ''
      : logoAccion.startsWith('data:image/')
        ? logoAccion
        : logoActual
  const tieneLogoVisible = Boolean(logoEfectivo)

  const alElegirLogo = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0]
    if (!f) return
    try {
      const dataUrl = await leerImagenRedimensionada(f, 160)
      setLogoAccion(dataUrl)
      setNombreArchivo(f.name)
    } catch (err) {
      setAviso({
        titulo: 'Logo no válido',
        mensaje: err instanceof Error ? err.message : 'No se pudo procesar la imagen.',
        tono: 'bad',
      })
    }
  }

  const alEnviar = (e: React.FormEvent) => {
    e.preventDefault()
    if (!inicializado) return
    mutGuardar.mutate()
  }

  return (
    <div className="space-y-5">
      <CabeceraAjuste
        titulo="Empresa"
        icono={Building2}
        descripcion="El nombre y el logo aparecen en la cabecera superior del panel para identificar la instalación."
      />

      {consulta.isLoading ? (
        <Tarjeta>
          <TarjetaCuerpo className="flex items-center justify-center gap-2 py-12 text-sm text-ink-2">
            <Loader2 className="size-4 animate-spin" aria-hidden="true" />
            Cargando datos de la empresa…
          </TarjetaCuerpo>
        </Tarjeta>
      ) : (
        <Tarjeta className="max-w-2xl">
          <TarjetaCabecera>
            <TarjetaTitulo>Identidad en la cabecera</TarjetaTitulo>
          </TarjetaCabecera>
          <TarjetaCuerpo>
            <form onSubmit={alEnviar} className="space-y-4">
              <div>
                <label htmlFor="empresa-nombre" className="mb-1 block text-xs font-semibold text-ink-2">
                  Nombre de la empresa
                </label>
                <input
                  id="empresa-nombre"
                  type="text"
                  maxLength={60}
                  value={nombre}
                  onChange={(e) => setNombre(e.target.value)}
                  placeholder="Ej.: Operador Ejemplo S.A."
                  className="h-9 w-full rounded-[8px] border border-line bg-surface px-3 text-sm text-ink placeholder:text-ink-3 focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/25"
                />
                <p className="mt-1 text-xs text-ink-3">Hasta 60 caracteres. Si queda vacío, no se muestra.</p>
              </div>

              <div>
                <span className="mb-1.5 block text-xs font-semibold text-ink-2">Logo</span>
                <div className="flex flex-col items-start gap-4 sm:flex-row sm:items-center">
                  <div className="flex h-16 w-28 shrink-0 items-center justify-center overflow-hidden rounded-[10px] border border-dashed border-line bg-surface-2 p-2">
                    {tieneLogoVisible ? (
                      <img
                        src={logoEfectivo}
                        alt="Vista previa del logo"
                        className="max-h-12 max-w-24 object-contain"
                      />
                    ) : (
                      <span className="text-xs text-ink-3">Sin logo</span>
                    )}
                  </div>

                  <div className="space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <label className="inline-flex h-9 cursor-pointer items-center gap-2 rounded-[9px] border border-line bg-surface-2 px-3.5 text-xs font-semibold text-ink transition-colors hover:bg-line-2">
                        <Upload className="size-4 text-brand" aria-hidden="true" />
                        <span>Elegir imagen</span>
                        <input
                          type="file"
                          accept="image/png,image/jpeg,image/gif,image/webp"
                          aria-label="Seleccionar logo de la empresa"
                          onChange={alElegirLogo}
                          className="sr-only"
                        />
                      </label>

                      {tieneLogoVisible && (
                        <Boton
                          type="button"
                          variante="contorno"
                          tamano="sm"
                          onClick={() => setConfirmarQuitar(true)}
                        >
                          <Trash2 className="size-3.5 text-bad" aria-hidden="true" />
                          Quitar logo
                        </Boton>
                      )}
                    </div>
                    <p className="text-xs text-ink-3">
                      {logoAccion === '__BORRAR__'
                        ? 'El logo se quitará al pulsar «Guardar».'
                        : nombreArchivo
                          ? `Archivo elegido: ${nombreArchivo}`
                          : 'PNG, JPG, GIF o WebP. Se ajusta a 160 px; queda mejor horizontal y con fondo transparente.'}
                    </p>
                  </div>
                </div>
              </div>

              <div className="overflow-hidden rounded-[10px] border border-line">
                <div className="border-b border-line-2 bg-surface-2 px-3 py-1.5 text-[11px] font-bold uppercase tracking-wider text-ink-3">
                  Así se verá en la barra
                </div>
                <div className="flex min-h-11 items-center gap-2.5 bg-surface px-3.5 py-2">
                  {!tieneLogoVisible && !nombre.trim() ? (
                    <span className="text-xs text-ink-3">
                      Sin nombre ni logo: el bloque de empresa no se muestra en la cabecera.
                    </span>
                  ) : (
                    <>
                      {tieneLogoVisible && (
                        <img
                          src={logoEfectivo}
                          alt=""
                          className="h-6 max-w-[100px] object-contain"
                        />
                      )}
                      {nombre.trim() && (
                        <span className="truncate text-xs font-semibold text-ink">
                          {nombre.trim()}
                        </span>
                      )}
                    </>
                  )}
                </div>
              </div>

              {consulta.isError && !inicializado && (
                <p role="alert" className="text-xs font-medium text-bad">
                  No se pudo cargar lo guardado; no se puede guardar. Recarga la página para reintentar.
                </p>
              )}

              <div className="flex justify-end pt-1">
                <Boton type="submit" disabled={!inicializado || mutGuardar.isPending}>
                  {mutGuardar.isPending ? 'Guardando…' : 'Guardar'}
                </Boton>
              </div>
            </form>
          </TarjetaCuerpo>
        </Tarjeta>
      )}

      <Confirmar
        abierto={confirmarQuitar}
        onCerrar={() => setConfirmarQuitar(false)}
        onConfirmar={() => {
          setLogoAccion('__BORRAR__')
          setNombreArchivo('')
          setConfirmarQuitar(false)
        }}
        titulo="Quitar logo de la empresa"
        mensaje="El logo actual se marcará para eliminarse cuando pulses «Guardar»."
        textoConfirmar="Quitar logo"
        peligro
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
