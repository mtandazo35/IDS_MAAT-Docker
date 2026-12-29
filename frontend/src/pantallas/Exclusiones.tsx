import * as React from 'react'
import { Download, Pencil, Plus, Trash2, Upload } from 'lucide-react'
import {
  useEliminarExclusion,
  useExclusiones,
  useGuardarNuncaBloquear,
  useImportarExclusiones,
  useNuncaBloquear,
  type ExclusionRegla,
} from '../api/proteccion'
import { ExclusionModal } from '../componentes/exclusiones/ExclusionModal'
import { AccionesFila } from '../componentes/ui/AccionesFila'
import { Aviso, type TonoAviso } from '../componentes/ui/Aviso'
import { Boton } from '../componentes/ui/Boton'
import { Chip } from '../componentes/ui/Chip'
import { Confirmar } from '../componentes/ui/Confirmar'
import { Copiar } from '../componentes/ui/Copiar'
import { EstadoVacio, Paginacion, Tabla, Td, Th } from '../componentes/ui/Tabla'
import { Tarjeta, TarjetaCabecera, TarjetaCuerpo, TarjetaTitulo } from '../componentes/ui/Tarjeta'
import { useSesion } from '../contexto/SesionContexto'
import { formatearFechaHoraCorta } from '../lib/fechas'

function textoVigencia(r: ExclusionRegla): { texto: string; tono: 'muted' | 'warn' | 'bad' } {
  const h = r.hasta || 0
  if (!h) return { texto: 'permanente', tono: 'muted' }
  const ahora = Date.now() / 1000
  const fecha = formatearFechaHoraCorta(h)
  if (r.vencida || ahora > h) return { texto: `vencida ${fecha}`, tono: 'bad' }
  const rest = Math.floor(h - ahora)
  const q =
    rest >= 86400
      ? `${Math.floor(rest / 86400)} d`
      : rest >= 3600
        ? `${Math.floor(rest / 3600)} h`
        : `${Math.max(1, Math.floor(rest / 60))} min`
  return { texto: `vence en ${q} (${fecha})`, tono: 'warn' }
}

export function Exclusiones() {
  const { sesion } = useSesion()
  const { data, isLoading, error } = useExclusiones()
  const nuncaQuery = useNuncaBloquear()
  const eliminarMut = useEliminarExclusion()
  const importarMut = useImportarExclusiones()
  const guardarNuncaMut = useGuardarNuncaBloquear()

  const [nuncaTexto, setNuncaTexto] = React.useState('')

  React.useEffect(() => {
    if (nuncaQuery.data) {
      setNuncaTexto(nuncaQuery.data.texto)
    }
  }, [nuncaQuery.data])

  const [modalAbierto, setModalAbierto] = React.useState(false)
  const [reglaEdit, setReglaEdit] = React.useState<ExclusionRegla | null>(null)
  const [reglaBorrar, setReglaBorrar] = React.useState<ExclusionRegla | null>(null)
  const [archivoNombre, setArchivoNombre] = React.useState('ningún archivo')
  const [jsonImportar, setJsonImportar] = React.useState<unknown[] | null>(null)
  const [confirmarImport, setConfirmarImport] = React.useState(false)
  const [aviso, setAviso] = React.useState<{
    titulo: string
    mensaje: string
    tono: TonoAviso
  } | null>(null)

  const [pagina, setPagina] = React.useState(1)
  const [tamano, setTamano] = React.useState(20)

  const reglas = data?.exclusiones ?? []
  const nPropias = React.useMemo(
    () => reglas.filter((r) => r.motivo !== '(conf)').length,
    [reglas],
  )

  const nombreNodo = (pid?: string) => {
    if (!pid) return 'Todos'
    return sesion?.puntos.find((p) => p.id === pid)?.nombre || pid
  }

  const leerArchivo = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (!file) {
      setArchivoNombre('ningún archivo')
      setJsonImportar(null)
      return
    }
    setArchivoNombre(file.name)
    const reader = new FileReader()
    reader.onload = () => {
      try {
        const parsed: unknown = JSON.parse(String(reader.result || ''))
        if (!Array.isArray(parsed)) {
          setJsonImportar(null)
          setAviso({
            titulo: 'Archivo no válido',
            mensaje: 'El archivo no es una lista de exclusiones en JSON. No se importó nada.',
            tono: 'bad',
          })
          return
        }
        if (parsed.length === 0) {
          setJsonImportar(null)
          setAviso({
            titulo: 'Archivo vacío',
            mensaje: 'El archivo no trae ninguna exclusión. No se importó nada.',
            tono: 'bad',
          })
          return
        }
        setJsonImportar(parsed)
      } catch {
        setJsonImportar(null)
        setAviso({
          titulo: 'Archivo no válido',
          mensaje: 'El archivo no es JSON válido.',
          tono: 'bad',
        })
      }
    }
    reader.readAsText(file)
  }

  const paginas = tamano > 0 ? Math.max(1, Math.ceil(reglas.length / tamano)) : 1
  const pagSegura = Math.min(pagina, paginas)
  const tramo: [number, number] | undefined =
    tamano > 0 ? [(pagSegura - 1) * tamano, pagSegura * tamano] : undefined

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-[22px] font-extrabold tracking-tight text-ink">Exclusiones</h2>
          <p className="mt-1 text-sm text-ink-2">
            Reglas que silencian tráfico conocido en el panel y en los reportes (p.ej. tu DNS o
            monitoreo SNMP).
          </p>
        </div>
        <Boton
          onClick={() => {
            setReglaEdit(null)
            setModalAbierto(true)
          }}
        >
          <Plus className="size-4" />
          Agregar exclusión
        </Boton>
      </div>

      {isLoading && <p className="text-sm text-ink-2">Cargando exclusiones…</p>}
      {error && (
        <Tarjeta>
          <TarjetaCuerpo>
            <p className="text-sm text-bad">
              {error instanceof Error ? error.message : 'No se pudieron cargar las exclusiones.'}
            </p>
          </TarjetaCuerpo>
        </Tarjeta>
      )}

      {data && (
        <Tarjeta>
          <TarjetaCabecera>
            <TarjetaTitulo>Exclusiones activas ({reglas.length})</TarjetaTitulo>
          </TarjetaCabecera>
          <TarjetaCuerpo className="p-0">
            {reglas.length === 0 ? (
              <EstadoVacio
                titulo="No hay exclusiones"
                descripcion="Todo el tráfico se analiza normalmente."
              />
            ) : (
              <>
                <Tabla id="exclusiones-activas" tramo={tramo}>
                  <thead>
                    <tr>
                      <Th>Tipo</Th>
                      <Th>IP</Th>
                      <Th>Punto</Th>
                      <Th>Puertos</Th>
                      <Th>Firma (SID)</Th>
                      <Th>Vigencia</Th>
                      <Th encoge>Motivo</Th>
                      <Th sinOrden>Acción</Th>
                    </tr>
                  </thead>
                  <tbody>
                    {reglas.map((r, idx) => {
                      const legacy = r.motivo === '(conf)'
                      const vig = textoVigencia(r)
                      const puertosTxt =
                        r.puertos && r.puertos.length > 0 ? r.puertos.join(', ') : 'todos'
                      const tipoTxt = r.tipo === 'dst' ? 'Destino' : 'Origen'

                      return (
                        <tr key={r.id || `${r.ip}-${idx}`}>
                          <Td valor={tipoTxt}>{tipoTxt}</Td>
                          <Td valor={r.ip}>
                            <Copiar texto={r.ip} flotante className="font-semibold text-ink" />
                          </Td>
                          <Td valor={nombreNodo(r.nodo)}>
                            {r.nodo ? (
                              <Chip variante="nodo">{nombreNodo(r.nodo)}</Chip>
                            ) : (
                              <span className="text-ink-3">todos</span>
                            )}
                          </Td>
                          <Td valor={puertosTxt} className="font-mono text-xs">
                            {puertosTxt}
                          </Td>
                          <Td valor={r.sid || 'cualquiera'} className="font-mono text-xs">
                            {r.sid || 'cualquiera'}
                          </Td>
                          <Td valor={vig.texto}>
                            <Chip variante={vig.tono}>{vig.texto}</Chip>
                          </Td>
                          <Td valor={r.motivo || ''} encoge>
                            <span title={r.motivo || ''}>
                              {r.motivo || '—'}
                              {r.autor ? ` · por ${r.autor}` : ''}
                            </span>
                          </Td>
                          <Td>
                            {legacy || !r.id ? (
                              <Chip variante="muted">en .conf</Chip>
                            ) : (
                              <AccionesFila
                                sujeto={r.ip}
                                acciones={[
                                  {
                                    texto: 'Editar exclusión',
                                    icono: Pencil,
                                    onSelect: () => {
                                      setReglaEdit(r)
                                      setModalAbierto(true)
                                    },
                                  },
                                  {
                                    texto: 'Eliminar exclusión',
                                    icono: Trash2,
                                    peligro: true,
                                    onSelect: () => setReglaBorrar(r),
                                  },
                                ]}
                              />
                            )}
                          </Td>
                        </tr>
                      )
                    })}
                  </tbody>
                </Tabla>
                <Paginacion
                  pagina={pagSegura}
                  paginas={paginas}
                  total={reglas.length}
                  tamano={tamano}
                  onPagina={setPagina}
                  onTamano={(t) => {
                    setTamano(t)
                    setPagina(1)
                  }}
                  unidad="exclusiones"
                />
              </>
            )}
          </TarjetaCuerpo>
        </Tarjeta>
      )}

      <Tarjeta>
        <TarjetaCabecera>
          <div>
            <TarjetaTitulo>Nunca bloquear</TarjetaTitulo>
            <p className="mt-0.5 text-xs text-ink-2">
              No es lo mismo que una exclusión: estas IPs se siguen viendo en el panel y en los
              reportes con todas sus alertas, pero jamás van a cuarentena en el MikroTik (ni por
              política ni a mano) ni a la lista para cortar atacantes de internet.
            </p>
          </div>
        </TarjetaCabecera>
        <TarjetaCuerpo>
          <form
            onSubmit={async (e) => {
              e.preventDefault()
              if (!nuncaQuery.data) return
              try {
                const res = await guardarNuncaMut.mutateAsync(nuncaTexto)
                setNuncaTexto(res.texto)
                setAviso({
                  titulo: res.advertencia ? 'Guardado con líneas descartadas' : 'Nunca bloquear guardado',
                  mensaje: res.mensaje,
                  tono: res.advertencia ? 'info' : 'ok',
                })
              } catch (err) {
                setAviso({
                  titulo: 'No se pudo guardar',
                  mensaje: err instanceof Error ? err.message : 'Error inesperado.',
                  tono: 'bad',
                })
              }
            }}
            className="space-y-3"
          >
            <textarea
              rows={4}
              value={nuncaTexto}
              disabled={!nuncaQuery.data}
              onChange={(e) => setNuncaTexto(e.target.value)}
              aria-label="Lista de IPs o redes que nunca se bloquean"
              placeholder={'192.0.2.10\n198.51.100.0/24\np001|192.0.2.5'}
              className="w-full rounded-[8px] border border-line bg-surface p-2.5 font-mono text-xs text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50"
            />
            <p className="text-xs text-ink-2">
              Una IP o CIDR por línea (puedes usar <span className="font-mono">#</span> para
              comentarios). Con el punto delante (<span className="font-mono">p001|192.0.2.5</span>)
              vale solo en ese punto.
            </p>
            {nuncaQuery.isError && !nuncaQuery.data && (
              <p role="alert" className="text-xs font-medium text-bad">
                No se pudo cargar la lista guardada; no se puede editar hasta que cargue. Recarga la
                página para reintentar.
              </p>
            )}
            <Boton type="submit" disabled={!nuncaQuery.data || guardarNuncaMut.isPending}>
              {guardarNuncaMut.isPending ? 'Guardando…' : 'Guardar'}
            </Boton>
          </form>
        </TarjetaCuerpo>
      </Tarjeta>

      <Tarjeta>
        <TarjetaCabecera>
          <div>
            <TarjetaTitulo>Copia de seguridad</TarjetaTitulo>
            <p className="mt-0.5 text-xs text-ink-2">
              Guarda tus exclusiones en un archivo JSON o cárgalas desde uno. Al importar,
              reemplazan todas las exclusiones actuales.
            </p>
          </div>
        </TarjetaCabecera>
        <TarjetaCuerpo>
          <div className="flex flex-wrap items-center gap-3">
            <a
              href="/api/v1/exclusiones/exportar"
              download="exclusiones.json"
              className="inline-flex h-9 items-center gap-2 rounded-[9px] border border-line bg-surface px-4 text-sm font-semibold text-ink transition-colors hover:bg-surface-2"
            >
              <Download className="size-4" />
              Exportar JSON
            </a>

            <span aria-hidden="true" className="hidden h-6 w-px bg-line sm:inline-block" />

            <label className="inline-flex cursor-pointer items-center gap-2 rounded-[9px] border border-dashed border-line bg-surface-2 px-3 py-1.5 text-xs text-ink-2 hover:border-brand">
              <span className="rounded bg-surface px-2 py-1 font-semibold text-ink shadow-xs">
                Elegir archivo
              </span>
              <span className="max-w-[180px] truncate">{archivoNombre}</span>
              <input
                type="file"
                accept="application/json,.json"
                onChange={leerArchivo}
                className="sr-only"
              />
            </label>

            <Boton
              type="button"
              onClick={() => {
                if (!jsonImportar) {
                  setAviso({
                    titulo: 'Falta el archivo',
                    mensaje: 'Elige primero el archivo JSON que quieres importar.',
                    tono: 'info',
                  })
                  return
                }
                setConfirmarImport(true)
              }}
              disabled={importarMut.isPending}
            >
              <Upload className="size-4" />
              Importar
            </Boton>
          </div>
        </TarjetaCuerpo>
      </Tarjeta>

      <ExclusionModal
        abierto={modalAbierto}
        regla={reglaEdit}
        onCerrar={() => {
          setModalAbierto(false)
          setReglaEdit(null)
        }}
        onResultado={(ok, mensaje) =>
          setAviso({
            titulo: ok ? 'Exclusión guardada' : 'Error',
            mensaje,
            tono: ok ? 'ok' : 'bad',
          })
        }
      />

      <Confirmar
        abierto={Boolean(reglaBorrar)}
        onCerrar={() => setReglaBorrar(null)}
        onConfirmar={async () => {
          const id = reglaBorrar?.id
          setReglaBorrar(null)
          if (!id) return
          try {
            const res = await eliminarMut.mutateAsync(id)
            setAviso({ titulo: 'Exclusión eliminada', mensaje: res.mensaje, tono: 'ok' })
          } catch (err) {
            setAviso({
              titulo: 'No se pudo eliminar',
              mensaje: err instanceof Error ? err.message : 'Error inesperado.',
              tono: 'bad',
            })
          }
        }}
        titulo="Eliminar exclusión"
        mensaje={`Las alertas de ${reglaBorrar?.ip || ''} vuelven a contar desde ya (y pueden mandar CPEs a cuarentena).`}
        textoConfirmar="Eliminar"
        peligro
        ocupado={eliminarMut.isPending}
      />

      <Confirmar
        abierto={confirmarImport}
        onCerrar={() => setConfirmarImport(false)}
        onConfirmar={async () => {
          const lista = jsonImportar
          setConfirmarImport(false)
          if (!lista) return
          try {
            const res = await importarMut.mutateAsync(lista)
            setAviso({
              titulo: res.advertencia ? 'Importación parcial' : 'Exclusiones importadas',
              mensaje: res.mensaje,
              tono: res.advertencia ? 'info' : 'ok',
            })
          } catch (err) {
            setAviso({
              titulo: 'No se pudo importar',
              mensaje: err instanceof Error ? err.message : 'Error inesperado.',
              tono: 'bad',
            })
          }
        }}
        titulo="Reemplazar las exclusiones"
        mensaje={`${
          nPropias > 0
            ? `Se borrarán las ${nPropias} exclusión(es) actuales`
            : 'Ahora no hay exclusiones propias'
        } y se cargarán las ${jsonImportar?.length ?? 0} del archivo. No se puede deshacer.`}
        textoConfirmar="Reemplazar"
        peligro
        ocupado={importarMut.isPending}
      />

      <Aviso
        abierto={Boolean(aviso)}
        onCerrar={() => setAviso(null)}
        titulo={aviso?.titulo || ''}
        mensaje={aviso?.mensaje || ''}
        tono={aviso?.tono || 'info'}
      />
    </div>
  )
}
