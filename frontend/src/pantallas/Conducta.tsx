import * as React from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Download,
  Eye,
  FileDown,
  Loader2,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldCheck,
} from 'lucide-react'
import { useSearchParams } from 'react-router-dom'
import { agregarNuncaDnsIds } from '../api/ajustes'
import { descargarApi, ErrorApi } from '../api/cliente'
import {
  obtenerConducta,
  regenerarConducta,
  urlConductaCsv,
  urlInformePdf,
  type TipoInforme,
  type ConductaFila,
  type VeredictoIa,
  type VictimaPhishing,
} from '../api/lectura'
import { TarjetaDnsConducta } from '../componentes/conducta/TarjetaDnsConducta'
import { AccionesFila } from '../componentes/ui/AccionesFila'
import { Aviso, type TonoAviso } from '../componentes/ui/Aviso'
import { Boton } from '../componentes/ui/Boton'
import { BarraValor } from '../componentes/graficos/comun'
import { Chip, type VarianteChip } from '../componentes/ui/Chip'
import { Confirmar } from '../componentes/ui/Confirmar'
import { Copiar } from '../componentes/ui/Copiar'
import { Kpi } from '../componentes/ui/Kpi'
import { Modal } from '../componentes/ui/Modal'
import { AvisoSinActualizar } from '../componentes/ui/AvisoSinActualizar'
import { EstadoVacio, Paginacion, Tabla, Td, Th } from '../componentes/ui/Tabla'
import { Tarjeta, TarjetaCabecera, TarjetaCuerpo, TarjetaTitulo } from '../componentes/ui/Tarjeta'
import { COLOR_NIVEL } from '../lib/niveles'
import { useSesion } from '../contexto/SesionContexto'
import { formatearFechaHoraCorta } from '../lib/fechas'

const OPCIONES_POR_PAGINA = [10, 25, 50, 100]
const DIAS_INFORME = [1, 3, 7, 30]

const CATEGORIAS_INFO: Record<
  string,
  { nombre: string; nivel: string; variante: VarianteChip; descripcion: string }
> = {
  botnet: {
    nombre: 'Botnet / C2',
    nivel: 'Crítico',
    variante: 'bad',
    descripcion: 'Equipos con comunicación a servidores de control o malware activo.',
  },
  escaneo: {
    nombre: 'Escaneo',
    nivel: 'Alto',
    variante: 'bad',
    descripcion: 'Equipos sondeando puertos o servicios hacia internet.',
  },
  fuerza: {
    nombre: 'Fuerza bruta',
    nivel: 'Alto',
    variante: 'bad',
    descripcion: 'Intentos repetidos de contraseña contra servicios remotos.',
  },
  spam: {
    nombre: 'Spam',
    nivel: 'Medio',
    variante: 'warn',
    descripcion: 'Envío masivo de correo que puede ensuciar tus IPs públicas.',
  },
  dns: {
    nombre: 'DNS sospechoso',
    nivel: 'Medio',
    variante: 'warn',
    descripcion: 'Consultas repetidas a dominios de malware o C2.',
  },
  minado: {
    nombre: 'Criptominado',
    nivel: 'Medio',
    variante: 'warn',
    descripcion: 'Tráfico compatible con minería de criptomonedas.',
  },
  p2p: {
    nombre: 'P2P',
    nivel: 'Bajo',
    variante: 'muted',
    descripcion: 'Intercambio de archivos; consume enlace pero no ensucia reputación.',
  },
  otros: {
    nombre: 'Otros',
    nivel: 'Informativo',
    variante: 'muted',
    descripcion: 'Otras alertas registradas en el periodo.',
  },
}

function formatearFechaHora(epochS: number): string {
  return formatearFechaHoraCorta(epochS)
}

const ETIQUETA_IA: Record<string, { texto: string; variante: VarianteChip }> = {
  malicioso: { texto: 'Malicioso', variante: 'bad' },
  legitimo: { texto: 'Parece legítimo', variante: 'warn' },
  dudoso: { texto: 'Dudoso', variante: 'muted' },
}

function resumirIaVictima(v: VictimaPhishing): {
  principal: { texto: string; variante: VarianteChip }
  titulo: string
  legitimo?: { dominio: string; motivo: string }
} | null {
  const mapa = v.ia
  if (!mapa) return null
  const ordenados: [string, VeredictoIa][] = []
  const vistos = new Set<string>()
  for (const [dom] of v.dominios) {
    if (mapa[dom]) {
      ordenados.push([dom, mapa[dom]])
      vistos.add(dom)
    }
  }
  for (const [dom, ver] of Object.entries(mapa)) {
    if (!vistos.has(dom) && ver) ordenados.push([dom, ver])
  }
  if (ordenados.length === 0) return null

  const prioridad = ['malicioso', 'legitimo', 'dudoso']
  const elegido =
    prioridad
      .map((tipo) => ordenados.find(([, ver]) => ver.veredicto === tipo))
      .find(Boolean) ?? ordenados[0]

  const info = ETIQUETA_IA[elegido[1].veredicto] ?? {
    texto: elegido[1].veredicto,
    variante: 'muted' as VarianteChip,
  }
  const legitimoEntry = ordenados.find(([, ver]) => ver.veredicto === 'legitimo')
  const titulo = ordenados
    .map(([dom, ver]) => (ver.motivo ? `${dom}: ${ver.motivo}` : dom))
    .join(' · ')

  return {
    principal: info,
    titulo,
    legitimo: legitimoEntry
      ? { dominio: legitimoEntry[0], motivo: legitimoEntry[1].motivo }
      : undefined,
  }
}

function MiniBarras({
  titulo,
  datos,
  vacio,
}: {
  titulo: string
  datos: [string | number, number][] | undefined
  vacio: string
}) {
  const items = (datos ?? []).slice(0, 6)
  const maxVal = items.reduce((m, [, v]) => (v > m ? v : m), 0) || 1
  return (
    <div className="space-y-2">
      <h4 className="text-xs font-bold uppercase tracking-wider text-ink-2">{titulo}</h4>
      {items.length === 0 ? (
        <p className="text-xs text-ink-3">{vacio}</p>
      ) : (
        <ul className="space-y-1.5">
          {items.map(([k, v], i) => (
            <li key={`${String(k)}-${i}`} className="grid grid-cols-[1fr_auto] items-center gap-2 text-xs">
              <span className="truncate text-ink" title={String(k)}>
                {String(k)}
              </span>
              <span className="font-mono font-semibold text-ink-2">
                {v.toLocaleString('es-EC')}
              </span>
              <div className="col-span-2 h-2 overflow-hidden rounded-full bg-surface-2">
                <div
                  className="h-full rounded-full bg-brand"
                  style={{ width: `${Math.max(4, Math.round((v / maxVal) * 100))}%` }}
                />
              </div>
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}

/** «Dominios más consultados» del detalle: ranking en dos columnas con su barra, la cifra con miles y la
 *  marca «sospechoso» si el dominio también está entre los sospechosos del abonado. Clic copia el dominio. */
function DominiosConsultados({
  datos,
  sospechosos,
}: {
  datos: [string, number][]
  sospechosos: [string, number][] | undefined
}) {
  const items = datos.slice(0, 10)
  const maxVal = items.reduce((m, [, v]) => (v > m ? v : m), 0) || 1
  const malos = new Set((sospechosos ?? []).map(([d]) => d.toLowerCase()))
  return (
    <div className="space-y-2 border-t border-line-2 pt-3">
      <h4 className="text-xs font-bold uppercase tracking-wider text-ink-2">
        Dominios más consultados
        <span className="ml-1.5 font-normal normal-case tracking-normal text-ink-3">
          (los {items.length} primeros, en consultas DNS)
        </span>
      </h4>
      <ol className="grid gap-x-6 gap-y-1.5 sm:grid-cols-2">
        {items.map(([d, v], i) => (
          <li key={`${d}-${i}`} className="grid grid-cols-[1.25rem_1fr_auto] items-center gap-x-2 text-xs">
            <span className="text-right font-mono text-ink-3">{i + 1}</span>
            <span className="flex min-w-0 items-center gap-1.5" title={d}>
              <Copiar texto={d} truncar className="text-ink" />
              {malos.has(d.toLowerCase()) && <Chip variante="warn">sospechoso</Chip>}
            </span>
            <span className="font-mono font-semibold tabular-nums text-ink-2">{v.toLocaleString('es-EC')}</span>
            <div className="col-start-2 col-end-4 h-1.5 overflow-hidden rounded-full bg-surface-2">
              <div
                className={`h-full rounded-full ${malos.has(d.toLowerCase()) ? 'bg-warn' : 'bg-brand'}`}
                style={{ width: `${Math.max(4, Math.round((v / maxVal) * 100))}%` }}
              />
            </div>
          </li>
        ))}
      </ol>
    </div>
  )
}

/** Color por gravedad; lo informativo queda en gris. */
const COLOR_GRAVEDAD: Record<string, string> = {
  Crítico: COLOR_NIVEL.alto,
  Alto: COLOR_NIVEL.alto,
  Medio: COLOR_NIVEL.medio,
  Bajo: COLOR_NIVEL.bajo,
}

/** Cuántos abonados tiene cada problema; al pulsar baja a su tabla. */
function ProblemasAbonados({ categorias, cuantos }: { categorias: string[]; cuantos: Record<string, number> }) {
  const filas = categorias.filter((c) => (cuantos[c] ?? 0) > 0)
  if (filas.length === 0) return null
  const max = Math.max(...filas.map((c) => cuantos[c]))
  return (
    <section aria-label="Abonados por tipo de problema" className="border-t border-line-2 pt-3">
      <h3 className="mb-1.5 text-xs font-semibold text-ink-2">Abonados por tipo de problema, de más a menos grave</h3>
      <ul className="grid gap-x-8 lg:grid-cols-2">
        {filas.map((c) => {
          const info = CATEGORIAS_INFO[c] ?? CATEGORIAS_INFO.otros
          return (
            <li key={c}>
              <a
                href={`#cat-${c}`}
                className="flex items-center gap-3 rounded-[8px] px-2 py-1.5 text-xs no-underline hover:bg-surface-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50"
              >
                <span className="w-28 shrink-0 truncate font-medium text-ink">{info.nombre}</span>
                <span className="flex min-w-0 flex-1 items-center gap-2">
                  <span
                    aria-hidden="true"
                    className="barra-crece h-3 shrink-0 rounded-r-[4px]"
                    style={{
                      width: `${Math.max(2, (cuantos[c] / max) * 85)}%`,
                      backgroundColor: COLOR_GRAVEDAD[info.nivel] ?? 'var(--ids-ink-3)',
                    }}
                  />
                  <b className="tabular-nums text-ink">{cuantos[c].toLocaleString('es-EC')}</b>
                </span>
                <span className="w-20 shrink-0 text-right text-ink-2">{info.nivel}</span>
              </a>
            </li>
          )
        })}
      </ul>
    </section>
  )
}

/** Pantalla «Conducta / Reporte»: informe por categoría de abuso, búsqueda, CSV, PDF y regeneración. */
export function Conducta() {
  const { sesion, nodoActivo, puede } = useSesion()
  const queryClient = useQueryClient()
  const [searchParams, setSearchParams] = useSearchParams()

  const qUrl = searchParams.get('q') ?? ''
  const pUrl = Math.max(1, Number(searchParams.get('p') ?? '1') || 1)
  const nRaw = Number(searchParams.get('n') ?? '10')
  const nUrl = OPCIONES_POR_PAGINA.includes(nRaw) ? nRaw : 10

  const [busqueda, setBusqueda] = React.useState(qUrl)
  const [diasPdf, setDiasPdf] = React.useState(7)
  const [tipoPdf, setTipoPdf] = React.useState<TipoInforme>('ejecutivo')
  const [detalleCpe, setDetalleCpe] = React.useState<ConductaFila | null>(null)
  const [nuncaCandidato, setNuncaCandidato] = React.useState<{
    dominio: string
    motivo: string
  } | null>(null)
  const [aviso, setAviso] = React.useState<{
    titulo: string
    mensaje: string
    tono: TonoAviso
  } | null>(null)

  React.useEffect(() => {
    setBusqueda(qUrl)
  }, [qUrl])

  const mutInforme = useMutation({
    mutationFn: async (dias: number) => {
      const { archivo, nombre } = await descargarApi(
        urlInformePdf(dias, nodoActivo || undefined, tipoPdf),
      )
      const url = URL.createObjectURL(archivo)
      const enlace = document.createElement('a')
      enlace.href = url
      enlace.download = nombre ?? 'informe.pdf'
      document.body.appendChild(enlace)
      enlace.click()
      enlace.remove()
      // el navegador aún está leyendo la URL justo después del clic
      window.setTimeout(() => URL.revokeObjectURL(url), 60_000)
    },
    onError: (error) => {
      const sinRespuesta = error instanceof ErrorApi && error.noDisponible
      setAviso({
        titulo: 'No se pudo generar el informe',
        mensaje: sinRespuesta
          ? `${error.message}. Prueba con un solo punto o con menos días.`
          : error.message,
        tono: 'bad',
      })
    },
  })

  const [pedido, setPedido] = React.useState<{ antes?: number; hasta: number } | null>(null)

  const consulta = useQuery({
    queryKey: ['conducta', nodoActivo, qUrl, pUrl, nUrl],
    queryFn: () => obtenerConducta({ q: qUrl || undefined, p: pUrl, n: nUrl }, nodoActivo || undefined),
    // tras «Generar ahora» el informe tarda minutos: se consulta hasta que cambie (15 min como mucho)
    refetchInterval: (query) => {
      if (!pedido || Date.now() > pedido.hasta) return false
      const d = query.state.data
      return !d || d.pendiente || d.reporte.generado === pedido.antes ? 15_000 : false
    },
  })

  const mutRegenerar = useMutation({
    mutationFn: () => regenerarConducta(nodoActivo || undefined),
    onSuccess: () => {
      const d = consulta.data
      setPedido({ antes: d && !d.pendiente ? d.reporte.generado : undefined, hasta: Date.now() + 15 * 60_000 })
      setAviso({
        titulo: 'Generación solicitada',
        mensaje:
          'Se adelantó la generación del reporte de conducta. Puede tardar unos minutos mientras recorre los logs.',
        tono: 'ok',
      })
      void queryClient.invalidateQueries({ queryKey: ['conducta', nodoActivo] })
    },
    onError: (err) => {
      setAviso({
        titulo: 'No se pudo regenerar el reporte',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al solicitar la regeneración.',
        tono: 'bad',
      })
    },
  })

  const mutAgregarNunca = useMutation({
    mutationFn: ({ dominio, nota }: { dominio: string; nota: string }) =>
      agregarNuncaDnsIds(dominio, nota),
    onSuccess: (_res, vars) => {
      setNuncaCandidato(null)
      void queryClient.invalidateQueries({ queryKey: ['conducta'] })
      void queryClient.invalidateQueries({ queryKey: ['ajustes-dns-ids'] })
      setAviso({
        titulo: 'Dominio agregado a nunca bloquear',
        mensaje: `Se excluyó «${vars.dominio}» del DNS del IDS y de las víctimas de phishing.`,
        tono: 'ok',
      })
    },
    onError: (err) => {
      setNuncaCandidato(null)
      setAviso({
        titulo: 'No se pudo agregar a nunca bloquear',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al excluir el dominio.',
        tono: 'bad',
      })
    },
  })

  const actualizarUrl = (cambios: { q?: string; p?: number; n?: number }) => {
    const siguientes = new URLSearchParams(searchParams)
    if (cambios.q !== undefined) {
      if (cambios.q.trim()) siguientes.set('q', cambios.q.trim())
      else siguientes.delete('q')
    }
    if (cambios.p !== undefined) {
      if (cambios.p > 1) siguientes.set('p', String(cambios.p))
      else siguientes.delete('p')
    }
    if (cambios.n !== undefined) {
      if (cambios.n !== 10) siguientes.set('n', String(cambios.n))
      else siguientes.delete('n')
    }
    setSearchParams(siguientes)
  }

  const nombresPuntos = React.useMemo(() => {
    const mapa = new Map<string, string>()
    for (const p of sesion?.puntos ?? []) mapa.set(p.id, p.nombre)
    return mapa
  }, [sesion?.puntos])

  const data = consulta.data
  const esTodos = !nodoActivo || nodoActivo === '_todos'
  const puedeNunca = puede('ajustes.dnsids')
  const victimasPhishing = data && !data.pendiente ? (data.victimas_phishing ?? []) : []

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-[22px] font-extrabold tracking-tight text-ink">
            Reporte de conducta por abonado
          </h2>
          <p className="mt-1 text-xs text-ink-2">
            Abonados ordenados por gravedad de abuso, firmas ruidosas y exportación CSV/PDF.
          </p>
        </div>

        {puede('resumen.conducta_generar') && (
          <Boton
            variante="contorno"
            tamano="sm"
            disabled={mutRegenerar.isPending}
            onClick={() => mutRegenerar.mutate()}
          >
            <RefreshCw
              className={mutRegenerar.isPending ? 'size-3.5 animate-spin' : 'size-3.5'}
              aria-hidden="true"
            />
            Generar ahora
          </Boton>
        )}
      </div>

      {consulta.isError && data && <AvisoSinActualizar error={consulta.error} />}

      {consulta.isLoading ? (
        <Tarjeta>
          <TarjetaCuerpo className="flex items-center justify-center gap-2 py-12 text-sm text-ink-2">
            <Loader2 className="size-4 animate-spin" aria-hidden="true" />
            Cargando reporte de conducta…
          </TarjetaCuerpo>
        </Tarjeta>
      ) : consulta.isError && !data ? (
        <Tarjeta>
          <TarjetaCuerpo>
            <EstadoVacio
              titulo="No se pudo cargar el reporte"
              descripcion={
                consulta.error instanceof ErrorApi
                  ? consulta.error.mensaje
                  : 'Error al consultar la API.'
              }
            />
          </TarjetaCuerpo>
        </Tarjeta>
      ) : !data || data.pendiente ? (
        <Tarjeta>
          <TarjetaCuerpo className="space-y-3 py-8 text-center">
            <EstadoVacio
              titulo="Todavía no se ha generado el informe"
              descripcion="Se arma automáticamente cada pocas horas recorriendo los logs recientes. Puedes adelantarlo si tienes permiso."
            />
            {puede('resumen.conducta_generar') && (
              <div className="flex justify-center">
                <Boton
                  variante="primario"
                  disabled={mutRegenerar.isPending}
                  onClick={() => mutRegenerar.mutate()}
                >
                  Generar ahora
                </Boton>
              </div>
            )}
          </TarjetaCuerpo>
        </Tarjeta>
      ) : (
        <>
          <Tarjeta>
            <TarjetaCuerpo className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-ink-2">
                <span>
                  Periodo: {data.reporte.dias ?? 7} días ·{' '}
                  {(data.reporte.lineas ?? 0).toLocaleString('es-EC')} líneas de log analizadas
                </span>
                {data.reporte.generado && (
                  <span>Generado: {formatearFechaHora(data.reporte.generado)}</span>
                )}
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <Kpi
                  valor={data.total.toLocaleString('es-EC')}
                  etiqueta="Abonados con alertas"
                  tono="brand"
                />
                <Kpi
                  valor={data.alertas.toLocaleString('es-EC')}
                  etiqueta="Alertas en el periodo (sin ruido)"
                  tono="warn"
                />
                <Kpi
                  valor={data.graves.toLocaleString('es-EC')}
                  etiqueta="Para cortar (botnet, escaneo, fuerza bruta)"
                  tono="bad"
                />
              </div>

              <ProblemasAbonados categorias={data.categorias} cuantos={data.por_categoria} />

              <div className="flex flex-wrap items-center justify-between gap-3 border-t border-line-2 pt-3">
                <form
                  onSubmit={(e) => {
                    e.preventDefault()
                    actualizarUrl({ q: busqueda, p: 1 })
                  }}
                  className="flex flex-wrap items-center gap-2"
                >
                  <input
                    type="search"
                    aria-label="Filtrar por IP o firma"
                    value={busqueda}
                    onChange={(e) => setBusqueda(e.target.value)}
                    placeholder="Filtrar por IP o firma…"
                    className="h-9 w-60 rounded-[8px] border border-line bg-surface px-3 text-sm text-ink placeholder:text-ink-3 focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/25"
                  />
                  <Boton type="submit" tamano="sm" variante="secundario">
                    <Search className="size-3.5" aria-hidden="true" />
                    Filtrar
                  </Boton>
                  {qUrl && (
                    <Boton
                      type="button"
                      tamano="sm"
                      variante="contorno"
                      onClick={() => {
                        setBusqueda('')
                        actualizarUrl({ q: '', p: 1 })
                      }}
                    >
                      <RotateCcw className="size-3.5" aria-hidden="true" />
                      Limpiar
                    </Boton>
                  )}
                </form>

                <div className="flex flex-wrap items-center gap-2">
                  <a
                    href={urlConductaCsv(nodoActivo || undefined)}
                    download
                    className="inline-flex h-8 items-center gap-1.5 rounded-[8px] border border-line bg-surface px-3 text-xs font-semibold text-ink transition-colors hover:bg-surface-2"
                  >
                    <Download className="size-3.5" aria-hidden="true" />
                    Descargar CSV
                  </a>

                  {puede('resumen.informe') && (
                    <div className="flex flex-wrap items-center gap-1.5">
                      <select
                        aria-label="Tipo de informe PDF"
                        value={tipoPdf}
                        onChange={(e) => setTipoPdf(e.target.value as TipoInforme)}
                        className="h-8 rounded-[8px] border border-line bg-surface px-2 text-xs font-medium text-ink focus:outline-none focus:ring-2 focus:ring-brand/40"
                      >
                        <option value="ejecutivo">Ejecutivo (1 hoja)</option>
                        <option value="detallado">Detallado</option>
                      </select>
                      <select
                        aria-label="Periodo del informe PDF"
                        value={diasPdf}
                        onChange={(e) => setDiasPdf(Number(e.target.value))}
                        className="h-8 rounded-[8px] border border-line bg-surface px-2 text-xs font-medium text-ink focus:outline-none focus:ring-2 focus:ring-brand/40"
                      >
                        {DIAS_INFORME.map((d) => (
                          <option key={d} value={d}>
                            {d === 1 ? '1 día' : `${d} días`}
                          </option>
                        ))}
                      </select>
                      <button
                        type="button"
                        disabled={mutInforme.isPending}
                        onClick={() => mutInforme.mutate(diasPdf)}
                        className="inline-flex h-8 items-center gap-1.5 rounded-[8px] bg-gradient-to-b from-[#3a8af0] to-[#2a78d6] px-3 text-xs font-semibold text-white shadow-sm hover:from-[#2a78d6] hover:to-[#1c5cab] disabled:cursor-wait disabled:opacity-70"
                      >
                        {mutInforme.isPending ? (
                          <Loader2 className="size-3.5 animate-spin" aria-hidden="true" />
                        ) : (
                          <FileDown className="size-3.5" aria-hidden="true" />
                        )}
                        {mutInforme.isPending ? 'Generando informe…' : 'Generar informe PDF'}
                      </button>
                    </div>
                  )}
                </div>
              </div>
            </TarjetaCuerpo>
          </Tarjeta>

          {data.actividad.length > 0 && (
            <Tarjeta className="overflow-hidden">
              <TarjetaCabecera>
                <div>
                  <TarjetaTitulo>Abonados con más actividad sospechosa</TarjetaTitulo>
                  <p className="mt-0.5 text-xs text-ink-2">
                    Los {Math.min(10, data.actividad.length)} primeros en el periodo del reporte.
                  </p>
                </div>
              </TarjetaCabecera>
              {/* mismas columnas y anchos que las tablas de cada categoría: quedan alineadas */}
              <Tabla pareja id="conducta-actividad" aria-label="Abonados con más actividad sospechosa">
                <thead>
                  <tr>
                    <Th peso={1.3}>Abonado</Th>
                    <Th peso={1.9}>Punto</Th>
                    <Th peso={0.8}>Alertas</Th>
                    <Th>Días activo</Th>
                    <Th peso={1.4}>Última vez</Th>
                    <Th peso={3}>Lo más repetido</Th>
                    <Th peso={0.8} sinOrden>
                      Detalle
                    </Th>
                  </tr>
                </thead>
                <tbody>
                  {data.actividad.slice(0, 10).map((f, idx) => (
                    <tr key={`${f.ip}-${f.nodo ?? ''}-${idx}`}>
                      <Td valor={f.ip}>
                        <Copiar texto={f.ip} flotante />
                      </Td>
                      <Td valor={f.nodo ?? ''}>
                        {f.nodo ? <Chip variante="nodo">{nombresPuntos.get(f.nodo) ?? f.nodo}</Chip> : '—'}
                      </Td>
                      <Td className="font-mono font-semibold" valor={f.alertas}>
                        <BarraValor valor={f.alertas} max={Math.max(...data.actividad.slice(0, 10).map((a) => a.alertas))}>
                          {f.alertas.toLocaleString('es-EC')}
                        </BarraValor>
                      </Td>
                      <Td className="font-mono" valor={f.dias}>
                        {f.dias}
                      </Td>
                      <Td className="font-mono text-xs text-ink-2" valor={f.ultima}>
                        {formatearFechaHora(f.ultima)}
                      </Td>
                      <Td encoge title={f.firmas?.[0]?.[0] ?? ''}>
                        {f.firmas?.[0]?.[0] ?? '—'}
                      </Td>
                      <Td>
                        <AccionesFila
                          sujeto={f.ip}
                          acciones={[{ texto: 'Ver detalle', icono: Eye, onSelect: () => setDetalleCpe(f) }]}
                        />
                      </Td>
                    </tr>
                  ))}
                </tbody>
              </Tabla>
            </Tarjeta>
          )}

          {data.firmas_ruidosas.length > 0 && (
            <Tarjeta className="overflow-hidden">
              <TarjetaCabecera>
                <div>
                  <TarjetaTitulo>Firmas que aparecen en demasiados abonados</TarjetaTitulo>
                  <p className="mt-0.5 text-xs text-ink-2">
                    Cuando una firma dispara en muchos abonados a la vez, conviene revisarla antes de cortar.
                  </p>
                </div>
              </TarjetaCabecera>
              <Tabla pareja id="conducta-ruidosas">
                <thead>
                  <tr>
                    <Th peso={4}>Firma</Th>
                    <Th>Abonados</Th>
                    <Th>Del total</Th>
                  </tr>
                </thead>
                <tbody>
                  {data.firmas_ruidosas.map((r) => (
                    <tr key={r.firma}>
                      <Td encoge title={r.firma}>
                        {r.firma}
                      </Td>
                      <Td className="font-mono" valor={r.cpes}>
                        {r.cpes} de {r.total}
                      </Td>
                      <Td valor={r.pct}>
                        <Chip variante={r.nivel === 'alto' ? 'bad' : 'warn'}>{r.pct}%</Chip>
                      </Td>
                    </tr>
                  ))}
                </tbody>
              </Tabla>
            </Tarjeta>
          )}

          {data.filas.length === 0 ? (
            <Tarjeta>
              <TarjetaCuerpo>
                <EstadoVacio
                  titulo="Ningún abonado coincide con el filtro"
                  descripcion="Prueba con otra IP, firma o limpia el filtro."
                />
              </TarjetaCuerpo>
            </Tarjeta>
          ) : (
            data.categorias.map((cat) => {
              const grupo = data.filas.filter((f) => (f._cat || 'otros') === cat)
              if (grupo.length === 0) return null
              const info = CATEGORIAS_INFO[cat] ?? CATEGORIAS_INFO.otros
              const totalCat = data.por_categoria[cat] ?? grupo.length
              const maxCat = Math.max(...grupo.map((f) => f.alertas))

              return (
                <Tarjeta key={cat} id={`cat-${cat}`} className="overflow-hidden">
                  <TarjetaCabecera>
                    <div className="space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <TarjetaTitulo>{info.nombre}</TarjetaTitulo>
                        <Chip variante={info.variante}>{info.nivel}</Chip>
                        <Chip variante="muted">{totalCat.toLocaleString('es-EC')} abonados</Chip>
                      </div>
                      <p className="text-xs text-ink-2">{info.descripcion}</p>
                    </div>
                  </TarjetaCabecera>

                  <Tabla pareja id={`conducta-${cat}`}>
                    <thead>
                      <tr>
                        <Th peso={1.3}>Abonado</Th>
                        <Th peso={1.9}>Punto</Th>
                        <Th peso={0.8}>Alertas</Th>
                        <Th>Días activo</Th>
                        <Th peso={1.4}>Última vez</Th>
                        <Th peso={3}>Lo más repetido</Th>
                        <Th peso={0.8} sinOrden>
                          Detalle
                        </Th>
                      </tr>
                    </thead>
                    <tbody>
                      {grupo.map((f, idx) => (
                        <tr key={`${f.ip}-${f.nodo ?? ''}-${idx}`}>
                          <Td valor={f.ip}>
                            <Copiar texto={f.ip} flotante />
                          </Td>
                          <Td valor={f.nodo ?? ''}>
                            {f.nodo ? (
                              <Chip variante="nodo">{nombresPuntos.get(f.nodo) ?? f.nodo}</Chip>
                            ) : (
                              '—'
                            )}
                          </Td>
                          <Td className="font-mono font-semibold" valor={f.alertas}>
                            <BarraValor valor={f.alertas} max={maxCat}>
                              {f.alertas.toLocaleString('es-EC')}
                            </BarraValor>
                          </Td>
                          <Td className="font-mono" valor={f.dias}>
                            {f.dias}
                          </Td>
                          <Td className="font-mono text-xs text-ink-2" valor={f.ultima}>
                            {formatearFechaHora(f.ultima)}
                          </Td>
                          <Td encoge title={f.firmas?.[0]?.[0] ?? ''}>
                            {f.firmas?.[0]?.[0] ?? '—'}
                          </Td>
                          <Td>
                            <AccionesFila
                              sujeto={f.ip}
                              acciones={[
                                {
                                  texto: 'Ver detalle',
                                  icono: Eye,
                                  onSelect: () => setDetalleCpe(f),
                                },
                              ]}
                            />
                          </Td>
                        </tr>
                      ))}
                    </tbody>
                  </Tabla>
                </Tarjeta>
              )
            })
          )}

          <Tarjeta>
            <Paginacion
              pagina={data.pagina}
              paginas={data.paginas}
              total={data.total}
              tamano={data.por_pagina}
              onPagina={(p) => actualizarUrl({ p })}
              onTamano={(n) => actualizarUrl({ n, p: 1 })}
              tamanos={OPCIONES_POR_PAGINA}
              unidad="abonados"
            />
          </Tarjeta>

          <Tarjeta id="victimas-phishing" className="overflow-hidden">
            <TarjetaCabecera>
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <TarjetaTitulo>Víctimas de phishing</TarjetaTitulo>
                  <Chip variante={victimasPhishing.length > 0 ? 'warn' : 'muted'}>
                    {victimasPhishing.length.toLocaleString('es-EC')}
                  </Chip>
                </div>
                <p className="text-xs text-ink-2">
                  Visitaron un sitio de phishing: son víctimas, no infectados. No cuentan para cuarentena; conviene avisar al cliente.
                </p>
              </div>
            </TarjetaCabecera>

            {victimasPhishing.length === 0 ? (
              <TarjetaCuerpo>
                <EstadoVacio titulo="Sin víctimas de phishing en la ventana del reporte" />
              </TarjetaCuerpo>
            ) : (
              <Tabla pareja id="conducta-victimas-phishing" aria-label="Víctimas de phishing">
                <thead>
                  <tr>
                    {esTodos && <Th peso={1.0}>Punto</Th>}
                    <Th peso={1.0}>IP</Th>
                    <Th peso={1.0} encoge>
                      Cliente
                    </Th>
                    <Th peso={1.35} encoge>
                      Dominios
                    </Th>
                    <Th peso={1.15}>Visitas</Th>
                    <Th peso={0.9}>Primera</Th>
                    <Th peso={0.9}>Última</Th>
                    <Th peso={1.15} sinOrden>
                      Origen
                    </Th>
                    <Th peso={1.1}>IA</Th>
                    {puedeNunca && (
                      <Th peso={0.75} sinOrden>
                        Acciones
                      </Th>
                    )}
                  </tr>
                </thead>
                <tbody>
                  {victimasPhishing.map((v, idx) => {
                    const primerDominio = v.dominios[0]?.[0] ?? '—'
                    const extraDominios = v.dominios.length > 1 ? v.dominios.length - 1 : 0
                    const todosDominios = v.dominios
                      .map(([d, n]) => `${d} (${n.toLocaleString('es-EC')})`)
                      .join(', ')
                    const iaResumen = resumirIaVictima(v)
                    return (
                      <tr key={`${v.pid}-${v.ip}-${idx}`}>
                        {esTodos && (
                          <Td valor={v.pid}>
                            <Chip variante="nodo">{nombresPuntos.get(v.pid) ?? v.pid}</Chip>
                          </Td>
                        )}
                        <Td valor={v.ip}>
                          <Copiar texto={v.ip} flotante />
                        </Td>
                        <Td encoge valor={v.cliente || ''} title={v.cliente || undefined} className="text-ink-2">
                          {v.cliente || '—'}
                        </Td>
                        <Td encoge valor={primerDominio} title={todosDominios || undefined}>
                          <span className="inline-flex max-w-full items-center gap-1.5">
                            <span className="truncate font-mono text-xs text-ink">{primerDominio}</span>
                            {extraDominios > 0 && (
                              <Chip variante="muted">+{extraDominios}</Chip>
                            )}
                          </span>
                        </Td>
                        <Td className="font-mono font-semibold" valor={v.visitas}>
                          {v.visitas.toLocaleString('es-EC')}
                        </Td>
                        <Td className="font-mono text-xs text-ink-2" valor={v.primera}>
                          {formatearFechaHora(v.primera)}
                        </Td>
                        <Td className="font-mono text-xs text-ink-2" valor={v.ultima}>
                          {formatearFechaHora(v.ultima)}
                        </Td>
                        <Td>
                          <div className="flex flex-nowrap items-center justify-center gap-1">
                            {v.origen.map((orig) => (
                              <Chip
                                key={orig}
                                variante={orig === 'firma' ? 'warn' : 'nodo'}
                              >
                                {orig === 'firma' ? 'Firma' : orig === 'dns' ? 'DNS' : orig}
                              </Chip>
                            ))}
                          </div>
                        </Td>
                        <Td valor={iaResumen?.principal.texto ?? ''} title={iaResumen?.titulo || undefined}>
                          {iaResumen ? (
                            <Chip variante={iaResumen.principal.variante}>
                              {iaResumen.principal.texto}
                            </Chip>
                          ) : (
                            <span className="text-xs text-ink-3">—</span>
                          )}
                        </Td>
                        {puedeNunca && (
                          <Td>
                            {iaResumen?.legitimo ? (
                              <AccionesFila
                                sujeto={iaResumen.legitimo.dominio}
                                acciones={[
                                  {
                                    texto: 'Agregar a nunca bloquear',
                                    icono: ShieldCheck,
                                    deshabilitada: mutAgregarNunca.isPending,
                                    onSelect: () => {
                                      if (iaResumen.legitimo) setNuncaCandidato(iaResumen.legitimo)
                                    },
                                  },
                                ]}
                              />
                            ) : (
                              <span className="text-xs text-ink-3">—</span>
                            )}
                          </Td>
                        )}
                      </tr>
                    )
                  })}
                </tbody>
              </Tabla>
            )}
          </Tarjeta>

          <TarjetaDnsConducta
            dns={data.reporte.dns}
            dias={data.reporte.dias}
            esTodos={esTodos}
            nombresPuntos={nombresPuntos}
          />
        </>
      )}

      <Modal
        abierto={detalleCpe !== null}
        onCerrar={() => setDetalleCpe(null)}
        titulo={detalleCpe ? `Conducta de ${detalleCpe.ip}` : ''}
        descripcion={
          detalleCpe
            ? `${detalleCpe.alertas.toLocaleString('es-EC')} alertas en ${detalleCpe.dias} día(s) · ${detalleCpe.destinos_n} destino(s) distinto(s)`
            : undefined
        }
        tamano="xl"
        pie={
          <Boton variante="contorno" onClick={() => setDetalleCpe(null)}>
            Cerrar
          </Boton>
        }
      >
        {detalleCpe && (
          <div className="space-y-4">
            <div className="grid gap-4 sm:grid-cols-2">
              <MiniBarras
                titulo="Qué hizo (firmas)"
                datos={detalleCpe.firmas}
                vacio="Sin firmas destacadas."
              />
              <MiniBarras
                titulo="Puertos usados"
                datos={detalleCpe.puertos}
                vacio="Sin puertos destacados."
              />
              <MiniBarras
                titulo="Dominios sospechosos"
                datos={detalleCpe.malos}
                vacio="Sin dominios sospechosos."
              />
              <MiniBarras
                titulo="Destinos principales"
                datos={detalleCpe.destinos}
                vacio="Sin destinos registrados."
              />
            </div>

            {detalleCpe.dominios && detalleCpe.dominios.length > 0 && (
              <DominiosConsultados datos={detalleCpe.dominios} sospechosos={detalleCpe.malos} />
            )}
          </div>
        )}
      </Modal>

      <Confirmar
        abierto={nuncaCandidato !== null}
        onCerrar={() => setNuncaCandidato(null)}
        onConfirmar={() => {
          if (!nuncaCandidato) return
          const nota = `IA: ${nuncaCandidato.motivo}`.trim().slice(0, 200)
          mutAgregarNunca.mutate({ dominio: nuncaCandidato.dominio, nota })
        }}
        titulo="Agregar a nunca bloquear"
        mensaje={
          nuncaCandidato
            ? `Se excluirá «${nuncaCandidato.dominio}» (y sus subdominios) del DNS del IDS y de las víctimas de phishing con la nota «${`IA: ${nuncaCandidato.motivo}`.trim().slice(0, 200)}». La IA solo recomienda; tú decides.`
            : ''
        }
        textoConfirmar="Agregar a nunca bloquear"
        ocupado={mutAgregarNunca.isPending}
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
