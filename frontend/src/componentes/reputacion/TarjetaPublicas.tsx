import * as React from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { Eye, Plus, Radar, RefreshCw, Trash2, X } from 'lucide-react'
import {
  useAgregarEntradaPublica,
  useDetectarPublicas,
  useEstadoRedesPublicas,
  useQuitarEntradaPublica,
  useRedesPublicas,
  useRevisarPublicas,
  type DatosRedReputacion,
  type RespuestaReputacionInicio,
} from '../../api/proteccion'
import { useSesion } from '../../contexto/SesionContexto'
import { Boton } from '../ui/Boton'
import { Chip } from '../ui/Chip'
import { Confirmar } from '../ui/Confirmar'
import { Copiar } from '../ui/Copiar'
import { Tabla, Td, Th } from '../ui/Tabla'
import { Tarjeta, TarjetaCabecera, TarjetaCuerpo } from '../ui/Tarjeta'
import { AnalisisPublica } from './AnalisisPublica'
import { formatearFechaEc, varianteScore } from './FichaIpModal'
import { formatearFechaHoraCorta } from '../../lib/fechas'

export function TarjetaPublicas({
  inicio,
  onVerIp,
  onAviso,
}: {
  inicio: RespuestaReputacionInicio
  onVerIp: (ip: string) => void
  onAviso: (titulo: string, mensaje: string, tono: 'ok' | 'bad' | 'info') => void
}) {
  const { sesion, puede } = useSesion()
  const esAdmin = puede('ajustes.publicas')
  const queryClient = useQueryClient()

  const { data: redesMeta } = useRedesPublicas(esAdmin)
  const [sondearEstado, setSondearEstado] = React.useState(false)
  const { data: estadoData } = useEstadoRedesPublicas(esAdmin, sondearEstado)

  const agregarMut = useAgregarEntradaPublica()
  const quitarMut = useQuitarEntradaPublica()
  const detectarMut = useDetectarPublicas()
  const revisarMut = useRevisarPublicas()

  const [inputs, setInputs] = React.useState<Record<string, string>>({})
  const [marcadas, setMarcadas] = React.useState<Record<string, string[]>>({})
  const [confirmar, setConfirmar] = React.useState<{
    titulo: string
    mensaje: string
    accion: () => Promise<void>
  } | null>(null)

  const revisandoSet = React.useMemo(
    () => new Set(estadoData?.revisando ?? []),
    [estadoData?.revisando],
  )

  React.useEffect(() => {
    if (estadoData?.revisando && estadoData.revisando.length > 0) {
      setSondearEstado(true)
    } else if (sondearEstado && estadoData && estadoData.revisando.length === 0) {
      setSondearEstado(false)
    }
  }, [estadoData, sondearEstado])

  // al acabar una revisión hay historial y listas nuevos que pintar
  const revisandoAntes = React.useRef(0)
  React.useEffect(() => {
    const ahora = revisandoSet.size
    if (ahora < revisandoAntes.current && ahora === 0) {
      void queryClient.invalidateQueries({ queryKey: ['reputacion-inicio'] })
    }
    revisandoAntes.current = ahora
  }, [revisandoSet, queryClient])

  const publicas = inicio.publicas ?? {}
  const origenes = redesMeta?.origen ?? {}
  // quien puede editar ve todos sus puntos: sin eso no habría dónde añadir la primera IP
  const rids = [
    ...new Set([...(esAdmin ? (sesion?.puntos ?? []).map((p) => p.id) : []), ...Object.keys(publicas)]),
  ]
  const nombreNodo = (rid: string) =>
    sesion?.puntos.find((p) => p.id === rid)?.nombre || rid

  if (rids.length === 0 && !esAdmin) return null

  const manejarAgregar = async (e: React.FormEvent, rid: string) => {
    e.preventDefault()
    const entrada = (inputs[rid] || '').trim()
    if (!entrada) return
    try {
      const res = await agregarMut.mutateAsync({ rid, entrada })
      setInputs((prev) => ({ ...prev, [rid]: '' }))
      if (res.nuevas.length > 0) {
        setSondearEstado(true)
        onAviso(
          'Entrada agregada',
          `Agregada: ${res.nuevas.join(', ')}. Revisando sus listas negras y su reputación…`,
          'ok',
        )
      } else {
        onAviso(
          'Sin cambios',
          'Ya estaba declarada (o la cubre un rango ya declarado).',
          'info',
        )
      }
    } catch (err) {
      onAviso(
        'No se agregó',
        err instanceof Error ? err.message : 'Error al agregar la entrada.',
        'bad',
      )
    }
  }

  const manejarDetectar = async (rid: string) => {
    try {
      const res = await detectarMut.mutateAsync(rid)
      if (res.marcar) {
        setMarcadas((prev) => ({ ...prev, ...res.marcar }))
      }
      if (res.nuevas && res.nuevas.length > 0) {
        setSondearEstado(true)
      }
      onAviso('Detección en MikroTik', res.mensaje, 'info')
    } catch (err) {
      onAviso(
        'Error al detectar',
        err instanceof Error ? err.message : 'No se pudo consultar el MikroTik.',
        'bad',
      )
    }
  }

  const manejarRevisar = async () => {
    try {
      await revisarMut.mutateAsync()
      setSondearEstado(true)
      onAviso(
        'Revisión iniciada',
        'Se están revisando las listas negras y la reputación en segundo plano.',
        'ok',
      )
    } catch (err) {
      onAviso(
        'No se pudo revisar',
        err instanceof Error ? err.message : 'Error al iniciar la revisión.',
        'bad',
      )
    }
  }

  const alternarMarca = (rid: string, ent: string, checked: boolean) => {
    setMarcadas((prev) => {
      const actual = prev[rid] ?? []
      const siguiente = checked
        ? [...new Set([...actual, ent])]
        : actual.filter((x) => x !== ent)
      return { ...prev, [rid]: siguiente }
    })
  }

  return (
    <section className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-lg font-bold tracking-tight text-ink">Tus IPs públicas</h2>
          <p className="text-sm text-ink-2">
            El sensor no las ve (el espejo es pre-NAT): decláralas aquí y el panel vigila su
            reputación y sus listas negras.
          </p>
        </div>
        {esAdmin && (
          <Boton
            variante="contorno"
            tamano="sm"
            onClick={manejarRevisar}
            disabled={revisarMut.isPending}
          >
            <RefreshCw className="size-3.5" />
            Revisar ahora
          </Boton>
        )}
      </div>

      {rids.map((rid) => {
        const entradas = publicas[rid] ?? []
        const selRid = marcadas[rid] ?? []
        const orgRid = origenes[rid] ?? {}

        return (
          <Tarjeta key={rid}>
            <TarjetaCabecera>
              <div className="flex items-center gap-2">
                <Chip variante="nodo">{nombreNodo(rid)}</Chip>
                <span className="text-xs text-ink-2">{entradas.length} entrada(s)</span>
              </div>
              {esAdmin && (
                <div className="flex flex-wrap items-center gap-2">
                  <Boton
                    variante="contorno"
                    tamano="sm"
                    onClick={() => manejarDetectar(rid)}
                    disabled={detectarMut.isPending}
                  >
                    <Radar className="size-3.5" />
                    Detectar del MikroTik
                  </Boton>
                  {selRid.length > 0 && (
                    <Boton
                      variante="peligro"
                      tamano="sm"
                      onClick={() =>
                        setConfirmar({
                          titulo: 'Quitar las marcadas',
                          mensaje: `Salen ${selRid.length} entrada(s) de las públicas declaradas de este nodo. El historial de listas negras NO se borra.`,
                          accion: async () => {
                            try {
                              for (const ent of selRid) {
                                await quitarMut.mutateAsync({ rid, entrada: ent })
                              }
                              setMarcadas((prev) => ({ ...prev, [rid]: [] }))
                              onAviso(
                                'Entradas quitadas',
                                `${selRid.length} entrada(s) quitada(s).`,
                                'ok',
                              )
                            } catch (err) {
                              onAviso(
                                'Error al quitar',
                                err instanceof Error ? err.message : 'Error inesperado.',
                                'bad',
                              )
                            }
                          },
                        })
                      }
                    >
                      <Trash2 className="size-3.5" />
                      Quitar marcadas ({selRid.length})
                    </Boton>
                  )}
                </div>
              )}
            </TarjetaCabecera>

            <TarjetaCuerpo className="space-y-4">
              {esAdmin && (
                <div className="space-y-3 rounded-[10px] border border-line bg-surface-2 p-3">
                  {entradas.length > 0 && (
                    <div className="flex flex-wrap items-center gap-2">
                      {entradas.map((ent) => {
                        const esDet = orgRid[ent] === 'mikrotik'
                        const rev = revisandoSet.has(ent)
                        const checked = selRid.includes(ent)
                        return (
                          <span
                            key={ent}
                            className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs ${
                              esDet ? 'border-dashed' : ''
                            } ${
                              checked
                                ? 'border-[#f0c9c9] bg-bad-soft text-bad dark:border-bad/30'
                                : 'border-line bg-surface text-ink'
                            }`}
                          >
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={(e) => alternarMarca(rid, ent, e.target.checked)}
                              aria-label={`Marcar ${ent}`}
                              className="size-3.5 cursor-pointer accent-brand"
                            />
                            <span className="font-mono">{ent}</span>
                            {rev && <span className="text-[11px] font-semibold text-brand">revisando…</span>}
                            <button
                              type="button"
                              aria-label={`Quitar ${ent}`}
                              onClick={() =>
                                setConfirmar({
                                  titulo: 'Quitar entrada pública',
                                  mensaje: `Se quitará ${ent} de las públicas declaradas de ${nombreNodo(rid)}.`,
                                  accion: async () => {
                                    try {
                                      await quitarMut.mutateAsync({ rid, entrada: ent })
                                    } catch (err) {
                                      onAviso(
                                        'No se pudo quitar',
                                        err instanceof Error ? err.message : 'Error inesperado.',
                                        'bad',
                                      )
                                    }
                                  },
                                })
                              }
                              className="cursor-pointer rounded-full p-0.5 text-ink-3 hover:bg-bad-soft hover:text-bad"
                            >
                              <X className="size-3" />
                            </button>
                          </span>
                        )
                      })}
                    </div>
                  )}

                  <form
                    onSubmit={(e) => manejarAgregar(e, rid)}
                    className="flex flex-wrap items-center gap-2"
                  >
                    <input
                      type="text"
                      value={inputs[rid] || ''}
                      onChange={(e) =>
                        setInputs((prev) => ({ ...prev, [rid]: e.target.value }))
                      }
                      placeholder="IP o red (CIDR), ej: 198.51.100.0/24"
                      aria-label={`Agregar IP o red pública a ${nombreNodo(rid)}`}
                      className="h-9 min-w-[210px] flex-1 rounded-[8px] border border-line bg-surface px-3 font-mono text-sm text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50"
                    />
                    <Boton
                      type="submit"
                      tamano="sm"
                      disabled={!(inputs[rid] || '').trim() || agregarMut.isPending}
                    >
                      <Plus className="size-3.5" />
                      Agregar
                    </Boton>
                  </form>
                </div>
              )}

              {entradas.length === 0 ? (
                <p className="text-sm text-ink-2">
                  Todavía no declaraste ninguna IP pública. Decláralas aquí para vigilar su
                  reputación y listas negras.
                </p>
              ) : (
                <div className="space-y-3">
                  {entradas.map((ent) => {
                    const h = inicio.historial[ent]
                    const sc = Number(h?.ultimo_score ?? 0)
                    const visto = formatearFechaHoraCorta(h?.ultimo_ts, { vacio: 'nunca' })
                    const bl = inicio.dnsbl[ent]
                    const dat = inicio.cache[ent]
                    const esRed = dat && dat.tipo === 'red'
                    const redDat = esRed ? (dat as DatosRedReputacion) : null

                    return (
                      <div
                        key={ent}
                        className="space-y-2.5 rounded-[12px] border border-line bg-surface p-3.5"
                      >
                        <div className="flex flex-wrap items-center gap-2 border-b border-line-2 pb-2">
                          <Copiar texto={ent} className="font-bold text-ink" />
                          <Chip variante={varianteScore(sc)}>Abuso {sc}%</Chip>
                          {redDat && (
                            <span className="text-xs text-ink-2">
                              {redDat.n_den.toLocaleString('es-EC')} de{' '}
                              {redDat.hosts.toLocaleString('es-EC')} con denuncias
                            </span>
                          )}
                          <span className="ml-auto text-xs text-ink-3">revisado {visto}</span>
                        </div>

                        {bl?.ts ? (
                          bl.n_listadas && bl.n_listadas > 0 ? (
                            <div className="rounded-[8px] border border-[#f3c4c4] bg-bad-soft p-2.5 text-xs text-bad dark:border-bad/30">
                              <strong>
                                En listas de bloqueo: {bl.n_listadas} dirección(es)
                              </strong>
                            </div>
                          ) : bl.sin_consultar ? null : (
                            <div className="text-xs font-medium text-ok">
                              ✓ Ninguna dirección en listas de bloqueo
                            </div>
                          )
                        ) : (
                          <div className="text-xs text-ink-3">
                            Listas de bloqueo: sin revisar todavía (se revisan cada 6 h).
                          </div>
                        )}

                        <AnalisisPublica analisis={inicio.analisis?.[ent]} dnsbl={bl} onAviso={onAviso} />

                        {redDat && redDat.denunciadas && redDat.denunciadas.length > 0 && (
                          <Tabla pareja id={`publicas-red-${rid}-${ent}`}>
                            <thead>
                              <tr>
                                <Th peso={1.3}>Dirección</Th>
                                <Th peso={0.8}>Abuso</Th>
                                <Th>Denuncias</Th>
                                <Th peso={1.6}>Última</Th>
                                <Th peso={0.7}>País</Th>
                                <Th peso={1.4} sinOrden>Acción</Th>
                              </tr>
                            </thead>
                            <tbody>
                              {redDat.denunciadas.slice(0, 40).map((a) => (
                                <tr key={a[0]}>
                                  <Td valor={a[0]}>
                                    <Copiar texto={a[0]} flotante className="text-ink" />
                                  </Td>
                                  <Td valor={a[1]}>
                                    <Chip variante={varianteScore(a[1])}>{a[1]}%</Chip>
                                  </Td>
                                  <Td valor={a[2]} className="tabular-nums">
                                    {a[2].toLocaleString('es-EC')}
                                  </Td>
                                  <Td valor={a[3]} className="font-mono text-xs">
                                    {formatearFechaEc(a[3])}
                                  </Td>
                                  <Td valor={a[4]}>{a[4] || '—'}</Td>
                                  <Td>
                                    <Boton
                                      variante="contorno"
                                      tamano="sm"
                                      onClick={() => onVerIp(a[0])}
                                    >
                                      <Eye className="size-3.5" />
                                      Ver qué hace
                                    </Boton>
                                  </Td>
                                </tr>
                              ))}
                            </tbody>
                          </Tabla>
                        )}
                      </div>
                    )
                  })}
                </div>
              )}
            </TarjetaCuerpo>
          </Tarjeta>
        )
      })}

      <Confirmar
        abierto={Boolean(confirmar)}
        onCerrar={() => setConfirmar(null)}
        onConfirmar={async () => {
          const actual = confirmar
          setConfirmar(null)
          if (actual) await actual.accion()
        }}
        titulo={confirmar?.titulo || ''}
        mensaje={confirmar?.mensaje || ''}
        textoConfirmar="Quitar"
        peligro
        ocupado={quitarMut.isPending}
      />
    </section>
  )
}
