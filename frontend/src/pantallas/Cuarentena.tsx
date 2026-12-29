import * as React from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { AlertCircle, Eye, Send, ShieldBan, ShieldCheck, Trash2, X } from 'lucide-react'
import { Link } from 'react-router-dom'
import { ErrorApi } from '../api/cliente'
import {
  useCuarentena,
  useEnviarConfirmados,
  useEnviarCuarentena,
  useGestionarDestinoBloqueado,
  useGestionarDestinoConfianza,
  useQuitarCuarentena,
  type CandidatoCuarentena,
  type EnviadoCuarentena,
  type ListaCuarentena,
} from '../api/proteccion'
import { FichaCuarentenaModal } from '../componentes/cuarentena/FichaCuarentenaModal'
import {
  QuitadoMasivoModal,
  type FilaQuitado,
} from '../componentes/cuarentena/QuitadoMasivoModal'
import { SaludSensor } from '../componentes/cuarentena/SaludSensor'
import { AccionesFila } from '../componentes/ui/AccionesFila'
import { Aviso, type TonoAviso } from '../componentes/ui/Aviso'
import { Boton } from '../componentes/ui/Boton'
import { Chip } from '../componentes/ui/Chip'
import { Confirmar } from '../componentes/ui/Confirmar'
import { Copiar } from '../componentes/ui/Copiar'
import { Kpi } from '../componentes/ui/Kpi'
import { EstadoVacio, Paginacion, Tabla, Td, Th } from '../componentes/ui/Tabla'
import { Tarjeta, TarjetaCabecera, TarjetaCuerpo, TarjetaTitulo } from '../componentes/ui/Tarjeta'
import { useSesion } from '../contexto/SesionContexto'
import { formatearFechaHoraCorta } from '../lib/fechas'

function textoVentana(min?: number): string {
  if (!min) return 'Sin datos todavía'
  if (min < 60) return `Últimos ${min} min`
  const horas = min / 60
  return horas === 1 ? 'Última hora' : `Últimas ${horas.toLocaleString('es-EC', { maximumFractionDigits: 1 })} h`
}

function ipDe(clave: string): string {
  const idx = clave.indexOf('|')
  return idx >= 0 ? clave.slice(idx + 1) : clave
}

function ridDe(clave: string): string {
  const idx = clave.indexOf('|')
  return idx >= 0 ? clave.slice(0, idx) : ''
}

function claveCpe(c: CandidatoCuarentena): string {
  return c.router ? `${c.router}|${c.ip}` : c.ip
}

function formatearFechaHora(epochS?: number): string {
  return formatearFechaHoraCorta(epochS)
}

/** Casilla de la cabecera de «Enviados manualmente»: marca o desmarca todas (indeterminada con algunas). */
function CasillaTodas({
  tokens,
  seleccionados,
  onCambiar,
}: {
  tokens: string[]
  seleccionados: string[]
  onCambiar: (siguientes: string[]) => void
}) {
  const ref = React.useRef<HTMLInputElement>(null)
  const marcadas = tokens.filter((t) => seleccionados.includes(t)).length
  const todas = tokens.length > 0 && marcadas === tokens.length
  React.useEffect(() => {
    if (ref.current) ref.current.indeterminate = marcadas > 0 && !todas
  }, [marcadas, todas])
  return (
    <input
      ref={ref}
      type="checkbox"
      aria-label="Seleccionar todas"
      disabled={tokens.length === 0}
      checked={todas}
      onChange={(e) =>
        onCambiar(
          e.target.checked
            ? Array.from(new Set([...seleccionados, ...tokens]))
            : seleccionados.filter((t) => !tokens.includes(t)),
        )
      }
      className="size-4 cursor-pointer accent-brand"
    />
  )
}

type EstadoConfirmacion =
  | null
  | {
      titulo: string
      mensaje: string
      textoConfirmar: string
      peligro?: boolean
      accion: () => Promise<void>
    }

interface FilaManual {
  clave: string
  ip: string
  rid: string
  lista: ListaCuarentena
  etiquetaLista: string
  item: EnviadoCuarentena
}

export function Cuarentena() {
  const { nodoActivo, puede, sesion } = useSesion()
  const { data, isLoading, error } = useCuarentena(nodoActivo)

  const enviarMut = useEnviarCuarentena()
  const quitarMut = useQuitarCuarentena()
  const confirmadosMut = useEnviarConfirmados(nodoActivo)
  const destinoBloqMut = useGestionarDestinoBloqueado()
  const confianzaMut = useGestionarDestinoConfianza()

  const queryClient = useQueryClient()
  const [fichaIp, setFichaIp] = React.useState<string | null>(null)
  const [destinoInput, setDestinoInput] = React.useState('')
  const [seleccionados, setSeleccionados] = React.useState<string[]>([])
  const [quitado, setQuitado] = React.useState<FilaQuitado[] | null>(null)
  const [confirmacion, setConfirmacion] = React.useState<EstadoConfirmacion>(null)
  const [aviso, setAviso] = React.useState<{
    titulo: string
    mensaje: string
    tono: TonoAviso
  } | null>(null)

  const [pagInf, setPagInf] = React.useState(1)
  const [tamInf, setTamInf] = React.useState(20)
  const [pagDns, setPagDns] = React.useState(1)
  const [tamDns, setTamDns] = React.useState(20)
  const [pagDst, setPagDst] = React.useState(1)
  const [tamDst, setTamDst] = React.useState(20)
  const [pagMan, setPagMan] = React.useState(1)
  const [tamMan, setTamMan] = React.useState(20)

  const datos = data?.datos
  const candidatos = datos?.candidatos ?? []
  const dnsCandidatos = datos?.dns_candidatos ?? []
  const umbralDns = datos?.umbral_dns ?? 3
  const listos = React.useMemo(() => new Set(data?.listos ?? []), [data?.listos])
  const enviados = data?.enviados ?? {}
  const enviadosDns = data?.enviados_dns ?? {}
  const enviadosGrad = data?.enviados_graduada ?? {}
  const destinos = data?.destinos ?? []
  const destinosConfianza = data?.destinos_confianza ?? []
  const activo = listos.size > 0
  const estadoEnvio = data?.estado_envio ?? (activo ? 'activo' : 'sugerencia')

  const nombreNodo = (pid: string) =>
    sesion?.puntos.find((p) => p.id === pid)?.nombre || pid || '—'

  const mostrarError = (err: unknown, titulo = 'No se pudo completar la acción') => {
    const msg = err instanceof Error ? err.message : 'Error inesperado.'
    setAviso({ titulo, mensaje: msg, tono: 'bad' })
  }

  const ejecutarEnvioIp = async (
    ip: string,
    score: number | undefined,
    lista: ListaCuarentena,
    confirmarVieja = false,
  ) => {
    try {
      const res = await enviarMut.mutateAsync({
        ip,
        score,
        lista,
        confirmar_vieja: confirmarVieja,
      })
      setAviso({ titulo: 'Cuarentena actualizada', mensaje: res.mensaje, tono: 'ok' })
    } catch (err) {
      if (err instanceof ErrorApi && err.estado === 409 && !confirmarVieja) {
        setConfirmacion({
          titulo: 'Evidencia antigua',
          mensaje: `${err.mensaje} ¿Deseas enviarla de todas formas?`,
          textoConfirmar: 'Enviar de todas formas',
          peligro: true,
          accion: () => ejecutarEnvioIp(ip, score, lista, true),
        })
        return
      }
      mostrarError(err)
    }
  }

  const confirmarEnviar = (c: CandidatoCuarentena, lista: ListaCuarentena) => {
    const k = claveCpe(c)
    setConfirmacion({
      titulo: 'Enviar al MikroTik',
      mensaje: `${c.ip} entra en la lista del MikroTik correspondiente a su categoría.`,
      textoConfirmar: 'Enviar',
      accion: () => ejecutarEnvioIp(k, c.riesgo, lista),
    })
  }

  const confirmarQuitar = (clave: string, lista: ListaCuarentena) => {
    const ip = ipDe(clave)
    setConfirmacion({
      titulo: 'Sacar de la lista',
      mensaje: `${ip} sale de la lista en el MikroTik y vuelve a tener salida.`,
      textoConfirmar: 'Quitar',
      peligro: true,
      accion: async () => {
        try {
          const res = await quitarMut.mutateAsync({ ips: [clave], lista })
          const r = res.resultados[0]
          if (r && !r.ok) {
            setAviso({
              titulo: 'No se pudo quitar',
              mensaje: r.error || `Error al quitar ${ip}.`,
              tono: 'bad',
            })
          } else {
            setAviso({
              titulo: 'IP retirada',
              mensaje: `${ip} salió de la lista.`,
              tono: 'ok',
            })
          }
        } catch (err) {
          mostrarError(err)
        }
      },
    })
  }

  const confirmarEnviarTodos = (lista: 'normal' | 'dns', cantidad: number) => {
    setConfirmacion({
      titulo: 'Enviar los confirmados',
      mensaje: `Entran de golpe ${cantidad} CPE(s) con 2 o más pruebas independientes en la lista ${
        lista === 'dns' ? 'de DNS sospechoso' : 'de cuarentena'
      }.`,
      textoConfirmar: `Enviar ${cantidad}`,
      peligro: true,
      accion: async () => {
        try {
          const res = await confirmadosMut.mutateAsync(lista)
          setAviso({ titulo: 'Envío masivo', mensaje: res.mensaje, tono: 'ok' })
        } catch (err) {
          mostrarError(err)
        }
      },
    })
  }

  const filasManuales: FilaManual[] = React.useMemo(() => {
    const candClaves = new Set(candidatos.map(claveCpe))
    const dnsClaves = new Set(dnsCandidatos.map(claveCpe))
    const out: FilaManual[] = []
    for (const [clave, item] of Object.entries(enviados)) {
      if (!candClaves.has(clave)) {
        out.push({
          clave,
          ip: ipDe(clave),
          rid: ridDe(clave),
          lista: 'normal',
          etiquetaLista: item.lista || 'cuarentena',
          item,
        })
      }
    }
    for (const [clave, item] of Object.entries(enviadosDns)) {
      if (!dnsClaves.has(clave)) {
        out.push({
          clave,
          ip: ipDe(clave),
          rid: ridDe(clave),
          lista: 'dns',
          etiquetaLista: item.lista || 'dns-sospechoso',
          item,
        })
      }
    }
    for (const [clave, item] of Object.entries(enviadosGrad)) {
      out.push({
        clave,
        ip: ipDe(clave),
        rid: ridDe(clave),
        lista: 'graduada',
        etiquetaLista: item.lista || 'graduada',
        item,
      })
    }
    return out
  }, [candidatos, dnsCandidatos, enviados, enviadosDns, enviadosGrad])

  const tokenManual = (f: FilaManual) => `${f.lista}|${f.clave}`

  const puedeQuitarLista = (lista: ListaCuarentena) => {
    if (lista === 'dns') return puede('cuarentena.dns')
    if (lista === 'graduada') return puede('cuarentena.graduada')
    return puede('cuarentena.enviar')
  }

  // «Quitar seleccionados»: la ventana confirma con la lista y las saca una por una con su avance
  const confirmarQuitarVarios = () => {
    if (seleccionados.length === 0) return
    const porToken = new Map(filasManuales.map((f) => [tokenManual(f), f]))
    const filas: FilaQuitado[] = []
    for (const tok of seleccionados) {
      const f = porToken.get(tok)
      if (f) {
        filas.push({ token: tok, clave: f.clave, ip: f.ip, punto: nombreNodo(f.rid), lista: f.lista })
      }
    }
    if (filas.length > 0) setQuitado(filas)
  }

  const quitadoTerminado = (quitadas: string[]) => {
    setSeleccionados((prev) => prev.filter((t) => !quitadas.includes(t)))
    void queryClient.invalidateQueries({ queryKey: ['cuarentena'] })
  }

  const manejarAgregarConfianza = (e: React.FormEvent) => {
    e.preventDefault()
    const dest = destinoInput.trim()
    if (!dest) return
    setConfirmacion({
      titulo: 'Excluir destino y liberar',
      mensaje: `Sus alertas dejan de contar en todos los puntos y salen de la cuarentena los CPEs que entraron por culpa de ${dest}.`,
      textoConfirmar: 'Excluir y liberar',
      peligro: true,
      accion: async () => {
        try {
          const res = await confianzaMut.mutateAsync({ destino: dest, quitar: false })
          setDestinoInput('')
          setAviso({ titulo: 'Destino confiable', mensaje: res.mensaje, tono: 'ok' })
        } catch (err) {
          mostrarError(err)
        }
      },
    })
  }

  const edadMin = datos?.generado
    ? Math.max(0, Math.floor((Date.now() / 1000 - datos.generado) / 60))
    : null

  const renderTablaCandidatos = (
    id: string,
    titulo: string,
    descripcion: string,
    lista: ListaCuarentena,
    items: CandidatoCuarentena[],
    envMap: Record<string, EnviadoCuarentena>,
    permisoLista: string,
    pagina: number,
    setPagina: (p: number) => void,
    tamano: number,
    setTamano: (t: number) => void,
    vacio: string,
  ) => {
    const pendAlta = items.filter(
      (c) => !envMap[claveCpe(c)] && c.confianza === 'alta' && listos.has(c.router || ''),
    )
    const paginas = tamano > 0 ? Math.max(1, Math.ceil(items.length / tamano)) : 1
    const pagSegura = Math.min(pagina, paginas)
    const tramo: [number, number] | undefined =
      tamano > 0 ? [(pagSegura - 1) * tamano, pagSegura * tamano] : undefined

    return (
      <Tarjeta>
        <TarjetaCabecera>
          <div>
            <TarjetaTitulo>{titulo}</TarjetaTitulo>
            <p className="mt-0.5 text-xs text-ink-2">
              {descripcion} · {items.length} candidato(s)
            </p>
          </div>
          {puede(permisoLista) &&
            puede('cuarentena.masivo') &&
            activo &&
            pendAlta.length > 0 &&
            (lista === 'normal' || lista === 'dns') && (
              <Boton
                variante="peligro"
                tamano="sm"
                onClick={() => confirmarEnviarTodos(lista, pendAlta.length)}
              >
                <Send className="size-3.5" />
                Enviar confirmados ({pendAlta.length})
              </Boton>
            )}
        </TarjetaCabecera>
        <TarjetaCuerpo className="p-0">
          {items.length === 0 ? (
            <EstadoVacio titulo={vacio} />
          ) : (
            <>
              <Tabla id={`${id}-v2`} tramo={tramo}>
                <thead>
                  <tr>
                    <Th>CPE (IP origen)</Th>
                    <Th>Punto</Th>
                    <Th>Riesgo</Th>
                    <Th>Confianza</Th>
                    <Th encoge>Motivo y evidencia</Th>
                    <Th>Destinos</Th>
                    <Th>Puertos</Th>
                    <Th>Alertas</Th>
                    <Th sinOrden>Acción</Th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((c) => {
                    const k = claveCpe(c)
                    const enLista = envMap[k]
                    const banda = (c.banda || '').toUpperCase()
                    const varBanda =
                      banda === 'ALTO' ? 'bad' : banda === 'MEDIO' ? 'warn' : 'ok'
                    const puedeActuar = puede(permisoLista) && listos.has(c.router || '')

                    return (
                      <tr key={k}>
                        <Td valor={c.ip}>
                          <Copiar texto={c.ip} flotante className="font-semibold text-ink" />
                        </Td>
                        <Td valor={nombreNodo(c.router || '')}>
                          <Chip variante="nodo">{nombreNodo(c.router || '')}</Chip>
                        </Td>
                        <Td valor={c.riesgo ?? 0}>
                          <Chip variante={varBanda}>
                            {c.riesgo ?? 0} · {c.banda || 'BAJO'}
                          </Chip>
                        </Td>
                        {/* ordena por confirmación y, dentro, por número de pruebas */}
                        <Td valor={c.confianza === 'alta' ? 100 + (c.n_evidencias ?? 0) : c.confianza === 'sospechoso' ? 1 : 0}>
                          {c.confianza === 'alta' ? (
                            <Chip variante="bad">
                              Confirmado{c.n_evidencias ? ` (${c.n_evidencias})` : ''}
                            </Chip>
                          ) : c.confianza === 'sospechoso' ? (
                            <Chip variante="warn">Sin confirmar</Chip>
                          ) : (
                            '—'
                          )}
                        </Td>
                        <Td valor={c.firma || ''} encoge>
                          <span title={c.firma || ''} className="text-ink">
                            {c.firma || '—'}
                          </span>
                        </Td>
                        <Td valor={c.destinos ?? 0} className="tabular-nums">
                          {c.destinos ?? 0}
                        </Td>
                        <Td valor={c.puertos ?? 0} className="tabular-nums">
                          {c.puertos ?? 0}
                        </Td>
                        <Td valor={c.total_alertas ?? 0} className="tabular-nums">
                          {(c.total_alertas ?? 0).toLocaleString('es-EC')}
                        </Td>
                        <Td>
                          <AccionesFila
                            sujeto={c.ip}
                            principal={
                              // ancho fijo: los iconos quedan alineados entre filas
                              <span className="inline-flex w-24 justify-center">
                                {enLista ? (
                                  <Chip variante="bad">En lista</Chip>
                                ) : puedeActuar ? (
                                  <Boton
                                    variante="peligro"
                                    tamano="sm"
                                    onClick={() => confirmarEnviar(c, lista)}
                                  >
                                    Enviar
                                  </Boton>
                                ) : (
                                  <Chip variante="default">Sugerencia</Chip>
                                )}
                              </span>
                            }
                            acciones={[
                              {
                                texto: 'Ver evidencia',
                                icono: Eye,
                                onSelect: () => setFichaIp(k),
                              },
                              ...(enLista && puede(permisoLista)
                                ? [
                                    {
                                      texto: 'Quitar de la lista',
                                      icono: Trash2,
                                      peligro: true,
                                      onSelect: () => confirmarQuitar(k, lista),
                                    },
                                  ]
                                : []),
                            ]}
                          />
                        </Td>
                      </tr>
                    )
                  })}
                </tbody>
              </Tabla>
              <Paginacion
                pagina={pagSegura}
                paginas={paginas}
                total={items.length}
                tamano={tamano}
                onPagina={setPagina}
                onTamano={(t) => {
                  setTamano(t)
                  setPagina(1)
                }}
                unidad="CPEs"
              />
            </>
          )}
        </TarjetaCuerpo>
      </Tarjeta>
    )
  }

  const paginasDst = tamDst > 0 ? Math.max(1, Math.ceil(destinos.length / tamDst)) : 1
  const pagSeguraDst = Math.min(pagDst, paginasDst)
  const paginasMan = tamMan > 0 ? Math.max(1, Math.ceil(filasManuales.length / tamMan)) : 1
  const pagSeguraMan = Math.min(pagMan, paginasMan)

  const ocupada =
    enviarMut.isPending ||
    quitarMut.isPending ||
    confirmadosMut.isPending ||
    destinoBloqMut.isPending ||
    confianzaMut.isPending

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-[22px] font-extrabold tracking-tight text-ink">
          Cuarentena y control de CPEs
        </h2>
        <p className="mt-1 text-sm text-ink-2">
          {textoVentana(datos?.ventana_min)}
          {edadMin !== null ? ` · lista de hace ${edadMin} min` : ''}. Infectados (malware/CnC) y
          DNS sospechoso, cada uno a su address-list del MikroTik.
        </p>
      </div>

      {isLoading && <p className="text-sm text-ink-2">Cargando datos de cuarentena…</p>}
      {error && (
        <Tarjeta>
          <TarjetaCuerpo>
            <p className="text-sm text-bad">
              {error instanceof Error ? error.message : 'No se pudo cargar Cuarentena.'}
            </p>
          </TarjetaCuerpo>
        </Tarjeta>
      )}

      {data && (
        <>
          <SaludSensor sensor={data.sensor} refrescoS={data.refresco_s} />

          {estadoEnvio === 'falta_conexion' && (
            <div
              role="alert"
              className="flex items-start gap-2.5 rounded-[12px] border border-[#f3c4c4] bg-bad-soft p-3.5 text-sm text-bad dark:border-bad/30"
            >
              <AlertCircle className="mt-0.5 size-5 shrink-0" aria-hidden="true" />
              <p>
                <b>Falta configurar la conexión.</b> Marcaste «Permitir enviar», pero aún falta usuario o
                clave de la API del MikroTik. Ve a{' '}
                <Link to="/puntos" className="font-semibold underline-offset-2 hover:underline">
                  Puntos
                </Link>{' '}
                (ficha → API), completa los datos y pulsa «Probar la conexión». Hasta entonces esta sección
                no envía nada.
              </p>
            </div>
          )}

          <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
            <Kpi
              valor={candidatos.length}
              etiqueta="Infectados"
              tono={candidatos.length > 0 ? 'bad' : 'muted'}
            />
            <Kpi
              valor={dnsCandidatos.length}
              etiqueta="DNS sospechoso"
              tono={dnsCandidatos.length > 0 ? 'warn' : 'muted'}
            />
            <Kpi
              valor={
                Object.keys(enviados).length +
                Object.keys(enviadosDns).length +
                Object.keys(enviadosGrad).length
              }
              etiqueta="En la lista"
              tono="brand"
            />
            <Kpi
              valor={
                estadoEnvio === 'activo'
                  ? 'Activo'
                  : estadoEnvio === 'falta_conexion'
                    ? 'Falta configurar'
                    : 'Sugerencia'
              }
              etiqueta={
                estadoEnvio === 'activo'
                  ? 'Se envía al MikroTik'
                  : estadoEnvio === 'falta_conexion'
                    ? 'Falta usuario o clave de la API'
                    : 'Modo de prueba: no se envía nada'
              }
              tono={estadoEnvio === 'activo' ? 'ok' : estadoEnvio === 'falta_conexion' ? 'bad' : 'warn'}
            />
          </div>

          {puede('cuarentena.confianza') && (
            <Tarjeta>
              <TarjetaCabecera>
                <div>
                  <TarjetaTitulo>Excluir destino (falso positivo)</TarjetaTitulo>
                  <p className="mt-0.5 text-xs text-ink-2">
                    Si una IP destino (p.ej. un DNS) dispara falsos positivos en muchos CPEs, márcala
                    como confiable: sus alertas dejan de contar y se liberan los CPEs afectados.
                  </p>
                </div>
              </TarjetaCabecera>
              <TarjetaCuerpo className="space-y-3">
                <form onSubmit={manejarAgregarConfianza} className="flex flex-wrap gap-2">
                  <input
                    type="text"
                    value={destinoInput}
                    onChange={(e) => setDestinoInput(e.target.value)}
                    placeholder="203.0.113.53"
                    aria-label="IP destino confiable"
                    className="h-9 min-w-[200px] flex-1 rounded-[8px] border border-line bg-surface px-3 font-mono text-sm text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50"
                  />
                  <Boton type="submit" disabled={!destinoInput.trim()}>
                    Excluir y liberar
                  </Boton>
                </form>
                <div className="flex flex-wrap items-center gap-2 text-xs text-ink-2">
                  <span>Destinos confiables:</span>
                  {destinosConfianza.length === 0 ? (
                    <span className="text-ink-3">ninguno todavía</span>
                  ) : (
                    destinosConfianza.map((dp) => (
                      <Chip key={dp} variante="nodo" className="gap-1 pr-1.5 font-mono">
                        <span>{dp}</span>
                        <button
                          type="button"
                          aria-label={`Quitar ${dp} de confiables`}
                          onClick={() =>
                            setConfirmacion({
                              titulo: 'Quitar de confiables',
                              mensaje: `${dp} vuelve a contar: sus alertas pueden mandar CPEs a cuarentena otra vez.`,
                              textoConfirmar: 'Quitar',
                              peligro: true,
                              accion: async () => {
                                try {
                                  const res = await confianzaMut.mutateAsync({
                                    destino: dp,
                                    quitar: true,
                                  })
                                  setAviso({
                                    titulo: 'Destino retirado',
                                    mensaje: res.mensaje,
                                    tono: 'ok',
                                  })
                                } catch (err) {
                                  mostrarError(err)
                                }
                              },
                            })
                          }
                          className="cursor-pointer rounded-full p-0.5 text-ink-2 hover:bg-bad-soft hover:text-bad"
                        >
                          <X className="size-3" />
                        </button>
                      </Chip>
                    ))
                  )}
                </div>
              </TarjetaCuerpo>
            </Tarjeta>
          )}

          {renderTablaCandidatos(
            'cuarentena-infectados',
            'Infectados (malware / CnC)',
            'Confirmado = ≥2 pruebas independientes. Sin confirmar = una sola pista (vigilar).',
            'normal',
            candidatos,
            enviados,
            'cuarentena.enviar',
            pagInf,
            setPagInf,
            tamInf,
            setTamInf,
            'Sin CPEs con alertas de CnC en la ventana.',
          )}

          {renderTablaCandidatos(
            'cuarentena-dns',
            'DNS sospechoso',
            `Consultas DNS a dominios maliciosos (≥${umbralDns} alertas DNS o ≥2 firmas).`,
            'dns',
            dnsCandidatos,
            enviadosDns,
            'cuarentena.dns',
            pagDns,
            setPagDns,
            tamDns,
            setTamDns,
            'Sin CPEs consultando dominios maliciosos en la ventana.',
          )}

          {destinos.length > 0 && (
            <Tarjeta>
              <TarjetaCabecera>
                <div>
                  <TarjetaTitulo>Destinos de mala reputación</TarjetaTitulo>
                  <p className="mt-0.5 text-xs text-ink-2">
                    Infraestructura pública fichada a la que tus CPEs están saliendo. Cortar el
                    destino vale para todos los abonados a la vez.
                  </p>
                </div>
              </TarjetaCabecera>
              <TarjetaCuerpo className="p-0">
                <Tabla
                  id="cuarentena-destinos"
                  tramo={
                    tamDst > 0
                      ? [(pagSeguraDst - 1) * tamDst, pagSeguraDst * tamDst]
                      : undefined
                  }
                >
                  <thead>
                    <tr>
                      <Th>Destino</Th>
                      <Th encoge>Por qué</Th>
                      <Th>CPEs</Th>
                      <Th>Alertas</Th>
                      <Th sinOrden>Acción</Th>
                    </tr>
                  </thead>
                  <tbody>
                    {destinos.map((d) => (
                      <tr key={d.ip}>
                        <Td valor={d.ip}>
                          <div className="flex items-center justify-center gap-1.5">
                            <Copiar texto={d.ip} flotante className="font-semibold text-ink" />
                            {d.pais && <Chip variante="muted">{d.pais}</Chip>}
                          </div>
                        </Td>
                        <Td valor={d.categoria || d.fuente || ''} encoge>
                          <span className="font-semibold text-ink">
                            {d.categoria || 'fichada'}
                          </span>
                          {d.fuente ? ` · ${d.fuente}` : ''}
                        </Td>
                        <Td valor={d.cpes} className="tabular-nums">
                          {d.cpes.toLocaleString('es-EC')}
                        </Td>
                        <Td valor={d.alertas} className="tabular-nums">
                          {d.alertas.toLocaleString('es-EC')}
                        </Td>
                        <Td>
                          {puede('cuarentena.destinos') && activo ? (
                            <AccionesFila
                              sujeto={d.ip}
                              principal={
                                d.enviado ? <Chip variante="bad">Bloqueado</Chip> : undefined
                              }
                              acciones={[
                                d.enviado
                                  ? {
                                      texto: 'Desbloquear destino',
                                      icono: ShieldCheck,
                                      onSelect: () =>
                                        setConfirmacion({
                                          titulo: 'Desbloquear destino',
                                          mensaje: `Se quitará ${d.ip} de la lista de destinos bloqueados.`,
                                          textoConfirmar: 'Desbloquear',
                                          accion: async () => {
                                            try {
                                              const res = await destinoBloqMut.mutateAsync({
                                                ip: d.ip,
                                                quitar: true,
                                              })
                                              setAviso({
                                                titulo: 'Destino desbloqueado',
                                                mensaje: res.mensaje,
                                                tono: 'ok',
                                              })
                                            } catch (err) {
                                              mostrarError(err)
                                            }
                                          },
                                        }),
                                    }
                                  : {
                                      texto: 'Bloquear destino',
                                      icono: ShieldBan,
                                      peligro: true,
                                      onSelect: () =>
                                        setConfirmacion({
                                          titulo: 'Bloquear el destino',
                                          mensaje: `Se corta la salida hacia ${d.ip} para todos los abonados a la vez.`,
                                          textoConfirmar: 'Bloquear',
                                          peligro: true,
                                          accion: async () => {
                                            try {
                                              const res = await destinoBloqMut.mutateAsync({
                                                ip: d.ip,
                                                quitar: false,
                                              })
                                              setAviso({
                                                titulo: 'Destino bloqueado',
                                                mensaje: res.mensaje,
                                                tono: 'ok',
                                              })
                                            } catch (err) {
                                              mostrarError(err)
                                            }
                                          },
                                        }),
                                    },
                              ]}
                            />
                          ) : (
                            <Chip variante={d.enviado ? 'bad' : 'default'}>
                              {d.enviado ? 'Bloqueado' : 'Sugerencia'}
                            </Chip>
                          )}
                        </Td>
                      </tr>
                    ))}
                  </tbody>
                </Tabla>
                <Paginacion
                  pagina={pagSeguraDst}
                  paginas={paginasDst}
                  total={destinos.length}
                  tamano={tamDst}
                  onPagina={setPagDst}
                  onTamano={(t) => {
                    setTamDst(t)
                    setPagDst(1)
                  }}
                  unidad="destinos"
                />
              </TarjetaCuerpo>
            </Tarjeta>
          )}

          {filasManuales.length > 0 && (
            <Tarjeta>
              <TarjetaCabecera>
                <div>
                  <TarjetaTitulo>Enviados manualmente</TarjetaTitulo>
                  <p className="mt-0.5 text-xs text-ink-2">
                    IPs enviadas a mano o por política que no están entre los candidatos actuales.
                  </p>
                </div>
                {seleccionados.length > 0 && (
                  <Boton variante="peligro" tamano="sm" onClick={confirmarQuitarVarios}>
                    <Trash2 className="size-3.5" />
                    Quitar seleccionados ({seleccionados.length})
                  </Boton>
                )}
              </TarjetaCabecera>
              <TarjetaCuerpo className="p-0">
                <Tabla
                  id="cuarentena-manuales"
                  tramo={
                    tamMan > 0
                      ? [(pagSeguraMan - 1) * tamMan, pagSeguraMan * tamMan]
                      : undefined
                  }
                >
                  <thead>
                    <tr>
                      <Th sinOrden title="Seleccionar todas">
                        <span className="sr-only">Sel.</span>
                        <CasillaTodas
                          tokens={filasManuales
                            .filter((f) => puedeQuitarLista(f.lista))
                            .map(tokenManual)}
                          seleccionados={seleccionados}
                          onCambiar={setSeleccionados}
                        />
                      </Th>
                      <Th>CPE</Th>
                      <Th>Punto</Th>
                      <Th>Lista</Th>
                      <Th encoge>Motivo</Th>
                      <Th>Por</Th>
                      <Th>Enviado</Th>
                      <Th sinOrden>Acción</Th>
                    </tr>
                  </thead>
                  <tbody>
                    {filasManuales.map((f) => {
                      const tok = tokenManual(f)
                      const marcado = seleccionados.includes(tok)
                      const permiso = puedeQuitarLista(f.lista)
                      const motivoTxt =
                        f.item.motivo?.firma ||
                        f.item.motivo?.conteo ||
                        f.item.motivo?.tipo ||
                        'Sin motivo registrado'

                      return (
                        <tr key={tok}>
                          <Td>
                            <input
                              type="checkbox"
                              disabled={!permiso}
                              checked={marcado}
                              aria-label={`Seleccionar ${f.ip}`}
                              onChange={(e) => {
                                if (e.target.checked) {
                                  setSeleccionados((prev) => [...prev, tok])
                                } else {
                                  setSeleccionados((prev) => prev.filter((x) => x !== tok))
                                }
                              }}
                              className="size-4 cursor-pointer accent-brand"
                            />
                          </Td>
                          <Td valor={f.ip}>
                            <Copiar texto={f.ip} flotante className="font-semibold text-ink" />
                          </Td>
                          <Td valor={nombreNodo(f.rid)}>
                            <Chip variante="nodo">{nombreNodo(f.rid)}</Chip>
                          </Td>
                          <Td valor={f.etiquetaLista} className="font-mono text-xs">
                            {f.etiquetaLista}
                          </Td>
                          <Td valor={motivoTxt} encoge>
                            <span title={motivoTxt}>{motivoTxt}</span>
                          </Td>
                          <Td valor={f.item.por || '?'}>{f.item.por || '?'}</Td>
                          <Td valor={f.item.cuando ?? 0} className="font-mono text-xs">
                            {formatearFechaHora(f.item.cuando)}
                          </Td>
                          <Td>
                            <AccionesFila
                              sujeto={f.ip}
                              acciones={[
                                {
                                  texto: 'Ver evidencia',
                                  icono: Eye,
                                  onSelect: () => setFichaIp(f.clave),
                                },
                                ...(permiso
                                  ? [
                                      {
                                        texto: 'Quitar de la lista',
                                        icono: Trash2,
                                        peligro: true,
                                        onSelect: () => confirmarQuitar(f.clave, f.lista),
                                      },
                                    ]
                                  : []),
                              ]}
                            />
                          </Td>
                        </tr>
                      )
                    })}
                  </tbody>
                </Tabla>
                <Paginacion
                  pagina={pagSeguraMan}
                  paginas={paginasMan}
                  total={filasManuales.length}
                  tamano={tamMan}
                  onPagina={setPagMan}
                  onTamano={(t) => {
                    setTamMan(t)
                    setPagMan(1)
                  }}
                  unidad="IPs"
                />
              </TarjetaCuerpo>
            </Tarjeta>
          )}
        </>
      )}

      <QuitadoMasivoModal
        filas={quitado}
        onCerrar={() => setQuitado(null)}
        onTerminado={quitadoTerminado}
      />

      <FichaCuarentenaModal
        ip={fichaIp}
        onCerrar={() => setFichaIp(null)}
        onSeleccionarIp={(nueva) => setFichaIp(nueva)}
      />

      <Confirmar
        abierto={Boolean(confirmacion)}
        onCerrar={() => setConfirmacion(null)}
        onConfirmar={async () => {
          const actual = confirmacion
          setConfirmacion(null)
          if (actual) await actual.accion()
        }}
        titulo={confirmacion?.titulo || ''}
        mensaje={confirmacion?.mensaje || ''}
        textoConfirmar={confirmacion?.textoConfirmar}
        peligro={confirmacion?.peligro}
        ocupado={ocupada}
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
