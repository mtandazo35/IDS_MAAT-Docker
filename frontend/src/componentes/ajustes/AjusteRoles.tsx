import * as React from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Loader2, Pencil, Shield } from 'lucide-react'
import {
  PLANTILLAS_ROL,
  ROLES_EDITABLES,
  ROL_DESCRIPCION,
  ROL_ETIQUETA,
  TODOS_PERMISOS,
  guardarPermisosRol,
  useRol,
  useUsuarios,
  type RolUsuario,
} from '../../api/ajustes'
import { ErrorApi } from '../../api/cliente'
import { useSesion } from '../../contexto/SesionContexto'
import { AccionesFila } from '../ui/AccionesFila'
import { Aviso, type TonoAviso } from '../ui/Aviso'
import { Boton } from '../ui/Boton'
import { Chip } from '../ui/Chip'
import { Modal } from '../ui/Modal'
import { Tabla, Td, Th } from '../ui/Tabla'
import { Tarjeta, TarjetaCuerpo } from '../ui/Tarjeta'
import { AcordeonPermisos } from './AcordeonPermisos'
import { CabeceraAjuste, SinPermisoAjuste } from './CabeceraAjuste'

/** Sub-ruta `/ajustes/roles`: edición de permisos por grupo de `permisos.CATALOGO` (solo admin). */
export function AjusteRoles() {
  const { sesion, puede } = useSesion()
  const queryClient = useQueryClient()
  const esAdmin = puede('admin') && Boolean(sesion?.puede_todos ?? true)

  const consultaOperador = useRol('operador', esAdmin)
  const consultaLectura = useRol('lectura', esAdmin)
  const consultaUsuarios = useUsuarios(esAdmin && puede('usuarios.editar'))

  const [rolEditar, setRolEditar] = React.useState<RolUsuario | null>(null)
  const [permisosMarcados, setPermisosMarcados] = React.useState<string[]>([])
  const [aviso, setAviso] = React.useState<{
    titulo: string
    mensaje: string
    tono: TonoAviso
  } | null>(null)

  React.useEffect(() => {
    const err = consultaOperador.error || consultaLectura.error
    if (err) {
      setAviso({
        titulo: 'No se pudieron cargar los roles',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al consultar los roles.',
        tono: 'bad',
      })
    }
  }, [consultaOperador.error, consultaLectura.error])

  const mutGuardar = useMutation({
    mutationFn: ({ rol, permisos }: { rol: RolUsuario; permisos: string[] }) =>
      guardarPermisosRol(rol, permisos),
    onSuccess: (res, vars) => {
      setRolEditar(null)
      void queryClient.invalidateQueries({ queryKey: ['ajustes-rol', vars.rol] })
      void queryClient.invalidateQueries({ queryKey: ['sesion'] })
      setAviso({
        titulo: 'Rol guardado',
        mensaje:
          res.mensaje ||
          `Rol ${ROL_ETIQUETA[vars.rol]} guardado: sus usuarios lo notan en su siguiente clic.`,
        tono: 'ok',
      })
    },
    onError: (err) => {
      setAviso({
        titulo: 'No se pudo guardar el rol',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al guardar los permisos del rol.',
        tono: 'bad',
      })
    },
  })

  if (!esAdmin) {
    return <SinPermisoAjuste permiso="admin" />
  }

  const permisosDeRol: Record<RolUsuario, string[]> = {
    admin: TODOS_PERMISOS,
    operador: consultaOperador.data?.permisos ?? PLANTILLAS_ROL.operador,
    lectura: consultaLectura.data?.permisos ?? PLANTILLAS_ROL.lectura,
  }

  const usuarios = consultaUsuarios.data?.usuarios ?? []
  const cargando = consultaOperador.isLoading || consultaLectura.isLoading

  const abrirEdicion = (rol: RolUsuario) => {
    setPermisosMarcados([...(permisosDeRol[rol] ?? [])])
    setRolEditar(rol)
  }

  return (
    <div className="space-y-5">
      <CabeceraAjuste
        titulo="Roles y permisos"
        icono={Shield}
        descripcion="Cada usuario tiene un rol; lo que puede hacer lo deciden los permisos de su rol. Cambiar un rol surte efecto para todos sus usuarios en su siguiente clic. El administrador conserva siempre todos los permisos como salvaguarda."
      />

      <Tarjeta>
        {cargando ? (
          <TarjetaCuerpo className="flex items-center justify-center gap-2 py-12 text-sm text-ink-2">
            <Loader2 className="size-4 animate-spin" aria-hidden="true" />
            Cargando roles…
          </TarjetaCuerpo>
        ) : (
          <Tabla pareja id="ajustes-roles">
            <thead>
              <tr>
                <Th>Rol</Th>
                <Th peso={4}>Qué hace</Th>
                <Th peso={1.2}>Usuarios</Th>
                <Th>Permisos</Th>
                <Th sinOrden>
                  Acciones
                </Th>
              </tr>
            </thead>
            <tbody>
              {(['admin', 'operador', 'lectura'] as const).map((rol) => {
                const editable = ROLES_EDITABLES.includes(rol)
                const nUsuarios = usuarios.filter((u) => u.role === rol).length
                const nPropios = usuarios.filter(
                  (u) => u.role === rol && Array.isArray(u.permisos),
                ).length
                const listaPermisos = permisosDeRol[rol]
                // sin los permisos guardados, editar partiría de la plantilla y los pisaría
                const sinCargar =
                  (rol === 'operador' && !consultaOperador.data) ||
                  (rol === 'lectura' && !consultaLectura.data)

                return (
                  <tr key={rol}>
                    <Td valor={ROL_ETIQUETA[rol]}>
                      <Chip
                        variante={rol === 'admin' ? 'default' : rol === 'operador' ? 'ok' : 'muted'}
                      >
                        {ROL_ETIQUETA[rol]}
                      </Chip>
                    </Td>
                    <Td
                      valor={ROL_DESCRIPCION[rol]}
                      className="min-w-72 whitespace-normal! text-xs text-ink-2"
                      title={ROL_DESCRIPCION[rol]}
                    >
                      {ROL_DESCRIPCION[rol]}
                    </Td>
                    <Td valor={nUsuarios} className="font-mono text-xs">
                      {consultaUsuarios.data ? (
                        <span>
                          {nUsuarios}
                          {nPropios > 0 && (
                            <span className="ml-1.5 text-[11px] text-ink-3">
                              ({nPropios} con propios)
                            </span>
                          )}
                        </span>
                      ) : (
                        '—'
                      )}
                    </Td>
                    <Td valor={listaPermisos.length} className="font-mono text-xs font-semibold">
                      {sinCargar ? 'No se pudo cargar' : `${listaPermisos.length}/${TODOS_PERMISOS.length}`}
                    </Td>
                    <Td>
                      {editable ? (
                        <AccionesFila
                          sujeto={ROL_ETIQUETA[rol]}
                          acciones={[
                            {
                              texto: 'Editar permisos',
                              icono: Pencil,
                              deshabilitada: sinCargar,
                              onSelect: () => abrirEdicion(rol),
                            },
                          ]}
                        />
                      ) : (
                        <span className="block text-center text-xs text-ink-3">Fijo</span>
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
        abierto={rolEditar !== null}
        onCerrar={() => setRolEditar(null)}
        titulo={rolEditar ? `Permisos del rol: ${ROL_ETIQUETA[rolEditar]}` : 'Permisos del rol'}
        descripcion="Marca los permisos por grupo del catálogo. El cambio vale para todos los usuarios de este rol que no tengan permisos propios."
        tamano="lg"
        pie={
          <>
            <Boton
              variante="contorno"
              onClick={() => setRolEditar(null)}
              disabled={mutGuardar.isPending}
            >
              Cancelar
            </Boton>
            <Boton
              onClick={() => {
                if (rolEditar) {
                  mutGuardar.mutate({ rol: rolEditar, permisos: permisosMarcados })
                }
              }}
              disabled={mutGuardar.isPending}
            >
              {mutGuardar.isPending ? 'Guardando…' : 'Guardar el rol'}
            </Boton>
          </>
        }
      >
        {rolEditar && (
          <AcordeonPermisos
            rolBase={rolEditar}
            marcados={permisosMarcados}
            onCambiar={setPermisosMarcados}
            abiertoPorDefecto
          />
        )}
      </Modal>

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
