import * as React from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Globe, Loader2, Pencil, Plus, Trash2 } from 'lucide-react'
import { guardarResolutores, useResolutores, type DetalleResolutor } from '../../api/ajustes'
import { ErrorApi } from '../../api/cliente'
import { useSesion } from '../../contexto/SesionContexto'
import { formatearFechaHoraCorta } from '../../lib/fechas'
import { AccionesFila } from '../ui/AccionesFila'
import { Aviso, type TonoAviso } from '../ui/Aviso'
import { Boton } from '../ui/Boton'
import { Chip } from '../ui/Chip'
import { Confirmar } from '../ui/Confirmar'
import { Copiar } from '../ui/Copiar'
import { Modal } from '../ui/Modal'
import { EstadoVacio, Tabla, Td, Th } from '../ui/Tabla'
import { Tarjeta, TarjetaCabecera, TarjetaCuerpo, TarjetaTitulo } from '../ui/Tarjeta'
import { CabeceraAjuste, SinPermisoAjuste } from './CabeceraAjuste'

/** El mismo guion en todas las celdas vacías. */
const VACIO = '—'
/** Columnas secundarias: en el teléfono se ocultan para que Servidor, Proveedor, Origen y Acciones quepan. */
const SOLO_ANCHA = 'max-md:hidden'

const sinComentario = (linea: string) => linea.split('#', 1)[0].trim()

/** Los servidores de la lista guardada, sin comentarios ni repetidos. */
function servidoresDe(texto: string): string[] {
  return [...new Set(texto.split(/\r?\n/).map(sinComentario).filter(Boolean))]
}

/** IP o CIDR con buena pinta; el panel vuelve a comprobarlo al guardar. */
function esIpORed(valor: string): boolean {
  const [ip, prefijo, ...resto] = valor.split('/')
  if (resto.length > 0) return false
  const v6 = ip.includes(':')
  if (prefijo !== undefined && !(/^\d{1,3}$/.test(prefijo) && Number(prefijo) <= (v6 ? 128 : 32))) {
    return false
  }
  if (v6) return /^[0-9a-f:.]{2,45}$/i.test(ip)
  const octetos = ip.split('.')
  return octetos.length === 4 && octetos.every((o) => /^(0|[1-9]\d{0,2})$/.test(o) && Number(o) <= 255)
}

/** Sub-ruta `/ajustes/dns`: tabla de resolutores DNS conocidos con origen, consultas y nota editable. */
export function AjusteDns() {
  const { puede } = useSesion()
  const queryClient = useQueryClient()
  const permitido = puede('ajustes.dns')

  const consulta = useResolutores(permitido)
  const [nuevo, setNuevo] = React.useState('')
  const [quitar, setQuitar] = React.useState<string | null>(null)
  const [editandoNota, setEditandoNota] = React.useState<{ red: string; nota: string } | null>(null)
  const [aviso, setAviso] = React.useState<{
    titulo: string
    mensaje: string
    tono: TonoAviso
  } | null>(null)

  React.useEffect(() => {
    if (consulta.error) {
      setAviso({
        titulo: 'No se pudieron cargar los resolutores',
        mensaje:
          consulta.error instanceof ErrorApi
            ? consulta.error.mensaje
            : 'Error al consultar los resolutores DNS.',
        tono: 'bad',
      })
    }
  }, [consulta.error])

  const mutGuardar = useMutation({
    mutationFn: (cambio: {
      texto: string
      notas?: Record<string, string>
      titulo: string
      alta: boolean
    }) => guardarResolutores(cambio.texto, cambio.notas),
    onSuccess: async (res, cambio) => {
      await queryClient.invalidateQueries({ queryKey: ['ajustes-dns'] })
      setQuitar(null)
      setEditandoNota(null)
      if (cambio.alta) setNuevo('')
      const esperados = cambio.texto.split('\n').filter((l) => sinComentario(l)).length
      const descartados = esperados - res.cantidad
      setAviso({
        titulo: descartados > 0 ? 'Guardado, con entradas descartadas' : cambio.titulo,
        mensaje:
          descartados > 0
            ? `El panel descartó ${descartados} entrada(s) que no son una IP o un rango válidos. Quedan ${res.cantidad} en la lista.`
            : `Quedan ${res.cantidad} en la lista. Se nota en el próximo reporte.`,
        tono: descartados > 0 ? 'info' : 'ok',
      })
    },
    onError: (err) => {
      setQuitar(null)
      setEditandoNota(null)
      setAviso({
        titulo: 'No se pudo guardar',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al guardar los resolutores DNS.',
        tono: 'bad',
      })
    },
  })

  if (!permitido) {
    return <SinPermisoAjuste permiso="ajustes.dns" />
  }

  const texto = consulta.data?.resolutores ?? ''
  const lineas = texto.split(/\r?\n/).filter((l) => l.trim())
  const servidores = servidoresDe(texto)

  const filas: DetalleResolutor[] = consulta.data?.detalle
    ? consulta.data.detalle
    : servidores.map((s) => ({
        red: s,
        proveedor: '',
        tipo: s.includes('/') ? 'Rango' : 'IP',
        origen: 'manual',
        agregado: null,
        por: '',
        nota: '',
        consultas_24h: 0,
      }))

  const notasActuales = Object.fromEntries(
    filas.filter((f) => f.nota).map((f) => [f.red, f.nota]),
  )

  const alAgregar = (e: React.FormEvent) => {
    e.preventDefault()
    const pedidos = [...new Set(nuevo.split(/[\s,;]+/).filter(Boolean))]
    if (pedidos.length === 0) return
    const malos = pedidos.filter((p) => !esIpORed(p))
    if (malos.length > 0) {
      setAviso({
        titulo: 'IP o rango no válido',
        mensaje: `Revisa: ${malos.join(', ')}. Ejemplos: 203.0.113.53 o 192.0.2.0/24.`,
        tono: 'bad',
      })
      return
    }
    const faltan = pedidos.filter((p) => !servidores.includes(p))
    if (faltan.length === 0) {
      setAviso({ titulo: 'Ya está en la lista', mensaje: pedidos.join(', '), tono: 'info' })
      return
    }
    mutGuardar.mutate({
      texto: [...lineas, ...faltan].join('\n'),
      titulo: faltan.length === 1 ? 'Servidor añadido' : `${faltan.length} servidores añadidos`,
      alta: true,
    })
  }

  const alGuardarNota = (e: React.FormEvent) => {
    e.preventDefault()
    if (!editandoNota) return
    // vaciar una nota manda la clave con '' (si no se manda, el panel deja la nota que tenía)
    const notasNuevas = { ...notasActuales, [editandoNota.red]: editandoNota.nota.trim() }
    mutGuardar.mutate({
      texto,
      notas: notasNuevas,
      titulo: 'Nota guardada',
      alta: false,
    })
  }

  return (
    <div className="space-y-5">
      <CabeceraAjuste
        titulo="DNS resolutores"
        icono={Globe}
        descripcion="Un CPE que consulta un dominio de malware a uno de estos servidores DNS no lo está atacando: lo está usando. Con esta lista, la evidencia recae sobre el CPE (dominio consultado) en lugar de inflar Top destinos con tus resolutores. Vienen de serie los públicos (Cloudflare, Google, Quad9, OpenDNS); añade los de tu red."
      />

      {consulta.isLoading ? (
        <Tarjeta>
          <TarjetaCuerpo className="flex items-center justify-center gap-2 py-12 text-sm text-ink-2">
            <Loader2 className="size-4 animate-spin" aria-hidden="true" />
            Cargando resolutores DNS…
          </TarjetaCuerpo>
        </Tarjeta>
      ) : consulta.data ? (
        <Tarjeta className="overflow-hidden">
          <TarjetaCabecera>
            <TarjetaTitulo>Resolutores conocidos</TarjetaTitulo>
            <Chip variante="default">{filas.length} en lista</Chip>
          </TarjetaCabecera>
          <TarjetaCuerpo className="space-y-2">
            <form onSubmit={alAgregar} className="flex flex-wrap gap-2.5">
              <input
                type="text"
                required
                value={nuevo}
                onChange={(e) => setNuevo(e.target.value)}
                placeholder="IP o rango, ej. 203.0.113.53 o 192.0.2.0/24"
                aria-label="IP o rango del servidor DNS"
                className="h-9 min-w-0 flex-1 basis-64 rounded-[8px] border border-line bg-surface px-3 font-mono text-sm text-ink placeholder:font-sans placeholder:text-ink-3 focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/25"
              />
              <Boton type="submit" disabled={mutGuardar.isPending}>
                <Plus className="size-4" aria-hidden="true" />
                {mutGuardar.isPending ? 'Guardando…' : 'Agregar'}
              </Boton>
            </form>
            <p className="text-xs text-ink-3">
              Puedes pegar varios separados por espacios o comas. Solo cuenta como consulta lo que va al
              puerto 53 o lleva firma DNS: si atacan a uno de estos servidores por otro puerto, sigue
              apareciendo como ataque.
            </p>
          </TarjetaCuerpo>
          {filas.length === 0 ? (
            <EstadoVacio titulo="No hay servidores en la lista" />
          ) : (
            <Tabla pareja id="ajustes-resolutores" aria-label="Resolutores conocidos">
              <thead>
                <tr>
                  <Th peso={1.2}>Servidor</Th>
                  <Th peso={1.1}>Proveedor</Th>
                  <Th peso={0.6} className={SOLO_ANCHA}>Tipo</Th>
                  <Th peso={0.8}>Origen</Th>
                  <Th peso={1.0} className={SOLO_ANCHA}>Agregado</Th>
                  <Th peso={0.8} className={SOLO_ANCHA}>Por</Th>
                  <Th peso={0.9} className={SOLO_ANCHA}>Consultas 24 h</Th>
                  <Th peso={1.4} encoge className={SOLO_ANCHA}>
                    Nota
                  </Th>
                  <Th peso={0.8} sinOrden>
                    Acciones
                  </Th>
                </tr>
              </thead>
              <tbody>
                {filas.map((r) => (
                  <tr key={r.red}>
                    <Td valor={r.red}>
                      <Copiar texto={r.red} flotante className="font-semibold text-ink" />
                    </Td>
                    <Td valor={r.proveedor || ''} className="text-ink-2">
                      {r.proveedor || VACIO}
                    </Td>
                    <Td valor={r.tipo} className={`text-ink-2 ${SOLO_ANCHA}`}>
                      {r.tipo}
                    </Td>
                    <Td valor={r.origen}>
                      <Chip variante={r.origen === 'serie' ? 'muted' : 'nodo'}>
                        {r.origen === 'serie' ? 'De serie' : 'Manual'}
                      </Chip>
                    </Td>
                    <Td valor={r.agregado ?? 0} className={`text-xs text-ink-2 ${SOLO_ANCHA}`}>
                      {r.agregado ? <span className="font-mono">{formatearFechaHoraCorta(r.agregado)}</span> : VACIO}
                    </Td>
                    <Td valor={r.por || ''} className={`text-xs text-ink-2 ${SOLO_ANCHA}`}>
                      {r.por || VACIO}
                    </Td>
                    <Td valor={r.consultas_24h} className={`font-mono text-xs font-semibold ${SOLO_ANCHA}`}>
                      {r.consultas_24h.toLocaleString('es-EC')}
                    </Td>
                    <Td
                      encoge
                      valor={r.nota || ''}
                      title={r.nota || undefined}
                      className={`text-xs text-ink-2 ${SOLO_ANCHA}`}
                    >
                      {r.nota || VACIO}
                    </Td>
                    <Td>
                      <AccionesFila
                        sujeto={r.red}
                        acciones={[
                          // las de serie no llevan nota (el panel no guarda datos de ellas)
                          ...(r.origen === 'serie'
                            ? []
                            : [
                                {
                                  texto: 'Editar nota',
                                  icono: Pencil,
                                  deshabilitada: mutGuardar.isPending,
                                  onSelect: () => setEditandoNota({ red: r.red, nota: r.nota || '' }),
                                },
                              ]),
                          {
                            texto: 'Quitar',
                            icono: Trash2,
                            peligro: true,
                            deshabilitada: mutGuardar.isPending,
                            onSelect: () => setQuitar(r.red),
                          },
                        ]}
                      />
                    </Td>
                  </tr>
                ))}
              </tbody>
            </Tabla>
          )}
        </Tarjeta>
      ) : null}

      <Modal
        abierto={editandoNota !== null}
        onCerrar={() => setEditandoNota(null)}
        titulo="Nota del resolutor"
        descripcion={editandoNota ? `Servidor: ${editandoNota.red}` : undefined}
        tamano="sm"
        pie={
          <>
            <Boton variante="contorno" onClick={() => setEditandoNota(null)} disabled={mutGuardar.isPending}>
              Cancelar
            </Boton>
            <Boton type="submit" form="form-nota-resolutor" disabled={mutGuardar.isPending}>
              {mutGuardar.isPending ? 'Guardando…' : 'Guardar'}
            </Boton>
          </>
        }
      >
        <form id="form-nota-resolutor" onSubmit={alGuardarNota} className="space-y-2">
          <label htmlFor="nota-resolutor-input" className="block text-xs font-semibold text-ink-2">
            Nota
          </label>
          <input
            id="nota-resolutor-input"
            type="text"
            value={editandoNota?.nota ?? ''}
            onChange={(e) =>
              setEditandoNota((prev) => (prev ? { ...prev, nota: e.target.value } : null))
            }
            placeholder="Ej. DNS interno del nodo norte"
            className="h-9 w-full rounded-[8px] border border-line bg-surface px-3 text-sm text-ink placeholder:text-ink-3 focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/25"
          />
        </form>
      </Modal>

      <Confirmar
        abierto={quitar !== null}
        onCerrar={() => setQuitar(null)}
        onConfirmar={() =>
          mutGuardar.mutate({
            texto: lineas.filter((l) => sinComentario(l) !== quitar).join('\n'),
            titulo: 'Servidor quitado',
            alta: false,
          })
        }
        titulo="Quitar servidor DNS"
        mensaje={`Se quitará ${quitar ?? ''} de la lista. Las consultas maliciosas que pasen por él volverán a contar como un ataque a ese servidor.`}
        textoConfirmar="Quitar"
        peligro
        ocupado={mutGuardar.isPending}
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
