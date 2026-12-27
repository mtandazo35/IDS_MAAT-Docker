import * as React from 'react'
import { useQuery } from '@tanstack/react-query'
import { AlertTriangle, Loader2, Server } from 'lucide-react'
import { Link } from 'react-router-dom'
import { ErrorApi } from '../api/cliente'
import { obtenerEstadoDns, type MuestraSerieDns, type PuntoDnsEstado, type SondasDns } from '../api/dns'
import { Chip, type VarianteChip } from '../componentes/ui/Chip'
import { Copiar } from '../componentes/ui/Copiar'
import { Kpi } from '../componentes/ui/Kpi'
import { Punto } from '../componentes/ui/Punto'
import { EstadoVacio } from '../componentes/ui/Tabla'
import { Tarjeta, TarjetaCabecera, TarjetaCuerpo, TarjetaTitulo } from '../componentes/ui/Tarjeta'
import { useSesion } from '../contexto/SesionContexto'
import { formatearFechaHoraCorta, formatearHora } from '../lib/fechas'
import { marcasEje } from '../lib/niveles'

function estadoPuntoChip(estado: string): { variante: VarianteChip; texto: string; tono: 'ok' | 'warn' | 'bad' | 'muted' } {
  switch (estado) {
    case 'encendido':
      return { variante: 'ok', texto: 'Encendido', tono: 'ok' }
    case 'apagado':
      return { variante: 'muted', texto: 'Apagado', tono: 'muted' }
    case 'sin-datos':
      return { variante: 'warn', texto: 'Sin datos', tono: 'warn' }
    case 'error':
      return { variante: 'bad', texto: 'Con error', tono: 'bad' }
    default:
      return { variante: 'muted', texto: estado || '—', tono: 'muted' }
  }
}

function formatearUptime(seg: number | null): string {
  if (seg === null || !Number.isFinite(seg) || seg < 0) return '—'
  if (seg < 60) return `${Math.floor(seg)} s`
  if (seg < 3600) return `${Math.floor(seg / 60)} min`
  if (seg < 86400) return `${Math.floor(seg / 3600)} h`
  const dias = Math.floor(seg / 86400)
  const horas = Math.floor((seg % 86400) / 3600)
  return horas > 0 ? `${dias} d ${horas} h` : `${dias} d`
}

function formatearQps(v: number): string {
  return v.toLocaleString('es-EC', { maximumFractionDigits: v >= 100 ? 0 : 1 })
}

const ALTO_GRAFICA = 190
const ARRIBA = 18
const ABAJO = 4
const DERECHA = 8
const COLOR_PETICIONES = '#2a78d6'
const COLOR_BLOQUEADAS = '#e34948'

/**
 * Gráfica de 24 h para un punto DNS, con el mismo estilo que En vivo: peticiones/s en barras (eje de la
 * izquierda) y bloqueadas/s en una línea roja encima con su propio eje a la derecha (son cientos de veces
 * menos y en el mismo eje no se verían).
 */
function GraficaDns({ serie, nombre }: { serie: MuestraSerieDns[]; nombre: string }) {
  const wrapRef = React.useRef<HTMLDivElement>(null)
  const [activa, setActiva] = React.useState<number | null>(null)
  const [ancho, setAncho] = React.useState(680)

  React.useEffect(() => {
    const el = wrapRef.current
    if (!el || typeof ResizeObserver === 'undefined') return
    const medir = () => {
      const w = el.getBoundingClientRect().width
      if (w > 0) setAncho(Math.round(w))
    }
    medir()
    const ro = new ResizeObserver(medir)
    ro.observe(el)
    return () => ro.disconnect()
  }, [])

  if (serie.length === 0) {
    return (
      <div className="rounded-[10px] border border-dashed border-line px-4 py-6 text-center text-xs text-ink-3">
        Todavía no hay muestras de 24 h para este punto.
      </div>
    )
  }

  const n = serie.length
  const maximo = Math.max(1, ...serie.map((m) => m[1]))
  const guias = marcasEje(maximo)
  const tope = guias[guias.length - 1]
  const maximoBloq = Math.max(0, ...serie.map((m) => m[2]))
  const guiasBloq = maximoBloq > 0 ? marcasEje(maximoBloq) : []
  const topeBloq = guiasBloq.length > 0 ? guiasBloq[guiasBloq.length - 1] : 1
  const izquierda = Math.max(28, tope.toLocaleString('es-EC').length * 7 + 12)
  const derecha =
    guiasBloq.length > 0 ? Math.max(28, topeBloq.toLocaleString('es-EC').length * 7 + 14) : DERECHA
  const base = ALTO_GRAFICA - ABAJO
  const y = (v: number) => base - ((base - ARRIBA) * v) / tope
  const yBloq = (v: number) => base - ((base - ARRIBA) * v) / topeBloq
  const paso = Math.max(1, ancho - izquierda - derecha) / n
  const centro = (i: number) => izquierda + i * paso + paso / 2
  const anchoBarra = Math.max(1, Math.min(10, paso * 0.72))

  const maxMarcas = Math.max(2, Math.min(8, Math.floor((ancho - izquierda) / 72)))
  const cada = Math.max(1, Math.ceil(n / maxMarcas))
  const marcas = serie.map((_, i) => i).filter((i) => (n - 1 - i) % cada === 0)

  const alMover = (e: React.MouseEvent<SVGSVGElement>) => {
    const r = e.currentTarget.getBoundingClientRect()
    const i = Math.floor((e.clientX - r.left - izquierda) / paso)
    setActiva(i >= 0 && i < n ? i : null)
  }

  return (
    <div className="space-y-2">
      <div ref={wrapRef} className="relative">
        <svg
          width={ancho}
          height={ALTO_GRAFICA}
          viewBox={`0 0 ${ancho} ${ALTO_GRAFICA}`}
          className="block max-w-full touch-pan-y"
          role="img"
          aria-label={`Tráfico DNS de 24 h en ${nombre}`}
          onMouseMove={alMover}
          onClick={alMover}
          onMouseLeave={() => setActiva(null)}
        >
          {guias.map((g) => (
            <g key={g}>
              <line
                x1={izquierda}
                x2={ancho - derecha}
                y1={y(g)}
                y2={y(g)}
                className={g === 0 ? 'stroke-ink-3/60' : 'stroke-line'}
              />
              <text
                x={izquierda - 8}
                y={y(g)}
                dy={g === 0 ? 0 : 4}
                textAnchor="end"
                className="fill-ink-2 text-[11px] tabular-nums"
              >
                {g.toLocaleString('es-EC')}
              </text>
            </g>
          ))}
          {activa !== null && (
            <rect
              x={izquierda + activa * paso}
              y={ARRIBA}
              width={paso}
              height={base - ARRIBA}
              className="fill-ink/[0.06]"
            />
          )}
          {guiasBloq.map((g) => (
            <text
              key={`b-${g}`}
              x={ancho - derecha + 6}
              y={yBloq(g)}
              dy={g === 0 ? 0 : 4}
              textAnchor="start"
              fill={COLOR_BLOQUEADAS}
              className="text-[11px] tabular-nums"
            >
              {g.toLocaleString('es-EC')}
            </text>
          ))}
          {serie.map((m, i) => {
            const qps = m[1]
            const x = centro(i) - anchoBarra / 2
            const hQps = qps > 0 ? Math.max(1.5, base - y(qps)) : 0
            return hQps > 0 ? (
              <rect
                key={m[0]}
                x={x}
                y={base - hQps}
                width={anchoBarra}
                height={hQps}
                rx={1.5}
                fill={COLOR_PETICIONES}
                fillOpacity={0.55}
              />
            ) : null
          })}
          {maximoBloq > 0 && (
            <g data-serie="bloqueadas">
              <polyline
                points={serie.map((m, i) => `${centro(i)},${yBloq(m[2])}`).join(' ')}
                fill="none"
                stroke={COLOR_BLOQUEADAS}
                strokeWidth={2.25}
                strokeLinejoin="round"
                strokeLinecap="round"
              />
              {n <= 96 &&
                serie.map((m, i) => (
                  <circle
                    key={m[0]}
                    cx={centro(i)}
                    cy={yBloq(m[2])}
                    r={2.5}
                    fill={COLOR_BLOQUEADAS}
                    className="stroke-surface"
                    strokeWidth={1}
                  />
                ))}
            </g>
          )}
        </svg>

        <div className="relative mt-1 h-4 text-[11px] leading-4 text-ink-2" aria-hidden="true">
          {marcas.map((i) => {
            const c = centro(i)
            const enBorde = c > ancho - 20
            return (
              <span
                key={i}
                style={{ left: enBorde ? ancho : c }}
                className={`absolute top-0 whitespace-nowrap tabular-nums ${
                  enBorde ? '-translate-x-full' : '-translate-x-1/2'
                }`}
              >
                {formatearHora(serie[i][0])}
              </span>
            )
          })}
        </div>

        {activa !== null && (
          <div
            style={{ left: Math.min(ancho - 92, Math.max(92, centro(activa))), top: 0 }}
            className="pointer-events-none absolute z-10 w-44 -translate-x-1/2 rounded-[10px] border border-line bg-surface px-3 py-2 text-xs text-ink-2 shadow-[var(--ids-shadow-2)]"
          >
            <p className="font-semibold tabular-nums text-ink">{formatearHora(serie[activa][0])}</p>
            <p className="tabular-nums">
              Peticiones: <b className="text-ink">{formatearQps(serie[activa][1])} /s</b>
            </p>
            <p className="tabular-nums">
              Bloqueadas: <b className="text-bad">{formatearQps(serie[activa][2])} /s</b>
            </p>
            <p className="tabular-nums">
              Caché: <b className="text-ink">{serie[activa][4].toLocaleString('es-EC', { maximumFractionDigits: 1 })} %</b>
            </p>
          </div>
        )}
      </div>

      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-ink-2">
        <span className="inline-flex items-center gap-1.5">
          <span aria-hidden="true" className="size-2.5 rounded-[3px] bg-[#2a78d6]" />
          Peticiones / s (eje izquierdo)
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span aria-hidden="true" className="h-0.5 w-3.5 rounded-full bg-[#e34948]" />
          Bloqueadas / s (eje derecho, en rojo)
        </span>
      </div>
    </div>
  )
}

function estadoSondasChip(s: SondasDns): { variante: VarianteChip; texto: string; tono: 'ok' | 'warn' | 'bad' | 'muted' } {
  if (s.estado === 'caido') return { variante: 'bad', texto: 'No responde', tono: 'bad' }
  if (s.estado === 'sin-datos') return { variante: 'muted', texto: 'Sin ronda reciente', tono: 'muted' }
  if (s.estado !== 'ok') return { variante: 'muted', texto: 'Comprobando…', tono: 'muted' }
  if (s.lenta === 'critico') return { variante: 'bad', texto: 'Muy lento', tono: 'bad' }
  if (s.lenta === 'aviso' || s.fallidas.length > 0) return { variante: 'warn', texto: 'Con fallos', tono: 'warn' }
  return { variante: 'ok', texto: 'Responde bien', tono: 'ok' }
}

function formatearMs(v: number | null): string {
  return v === null || v === undefined ? '—' : `${v.toLocaleString('es-EC', { maximumFractionDigits: 1 })} ms`
}

const VARIANTE_PRUEBA: Record<string, VarianteChip> = { ok: 'ok', fallo: 'bad', inconcluso: 'muted' }
const TEXTO_PRUEBA: Record<string, string> = { ok: 'bien', fallo: 'falla', inconcluso: 'inconcluso' }

/** Sondas activas: el orquestador pregunta al Unbound del punto cada 30 s (issue #15). */
function SondasPuntoDns({ s }: { s: SondasDns }) {
  const est = estadoSondasChip(s)
  return (
    <div className="space-y-2 border-t border-line-2 pt-3 text-xs" data-testid="sondas-dns">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-semibold text-ink-2">Sondas (cada 30 s):</span>
        <Chip variante={est.variante}>
          <Punto tono={est.tono} />
          {est.texto}
        </Chip>
        <span className="text-ink-2">
          p50 <b className="font-mono text-ink">{formatearMs(s.p50_ms)}</b> · p95{' '}
          <b className={`font-mono ${s.lenta ? 'text-bad' : 'text-ink'}`}>{formatearMs(s.p95_ms)}</b>
        </span>
        <span className="text-ink-3">
          Último acierto: {s.ultimo_acierto ? formatearHora(s.ultimo_acierto, { segundos: true }) : '—'}
          {s.estado === 'caido' && s.desde ? ` · sin responder desde ${formatearFechaHoraCorta(s.desde)}` : ''}
        </span>
      </div>
      {s.pruebas.length > 0 && (
        <div className="flex flex-wrap gap-1.5">
          {s.pruebas.map((x) => (
            <Chip
              key={x.clave}
              variante={VARIANTE_PRUEBA[x.r] ?? 'muted'}
              title={x.detalle || undefined}
            >
              {x.nombre}: {TEXTO_PRUEBA[x.r] ?? x.r}
              {x.r !== 'ok' && x.detalle ? ` (${x.detalle})` : ''}
            </Chip>
          ))}
        </div>
      )}
    </div>
  )
}

function TarjetaPuntoDns({ p }: { p: PuntoDnsEstado }) {
  const est = estadoPuntoChip(p.estado)
  return (
    <Tarjeta>
      <TarjetaCabecera>
        <div className="flex flex-wrap items-center gap-2.5">
          <TarjetaTitulo>{p.nombre}</TarjetaTitulo>
          <Chip variante="nodo">
            <Copiar texto={p.ip} className="text-xs" />
          </Chip>
          <Chip variante={est.variante}>
            <Punto tono={est.tono} />
            {est.texto}
          </Chip>
        </div>
        <span className="text-xs text-ink-2">
          Activo: <b className="font-mono text-ink">{formatearUptime(p.uptime_s)}</b>
        </span>
      </TarjetaCabecera>

      <TarjetaCuerpo className="space-y-4">
        {p.ataque.activo && (
          <div className="flex items-start gap-2.5 rounded-[10px] border border-[#f3c4c4] bg-bad-soft px-3.5 py-2.5 text-xs text-bad dark:border-bad/30">
            <AlertTriangle className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
            <div>
              <strong className="font-bold">
                Posible ataque desde {formatearFechaHoraCorta(p.ataque.desde)}:
              </strong>{' '}
              <span>{p.ataque.motivo || 'Tráfico fuera de lo normal'}</span>
              <span> · {Math.round(p.qps).toLocaleString('es-EC')} peticiones/s</span>
            </div>
          </div>
        )}

        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4 lg:grid-cols-8">
          <div>
            <div className="text-[11px] font-medium text-ink-3">Peticiones / s</div>
            <div className="mt-0.5 font-mono text-sm font-bold text-ink">{formatearQps(p.qps)}</div>
          </div>
          <div>
            <div className="text-[11px] font-medium text-ink-3">Máx. 24 h</div>
            <div className="mt-0.5 font-mono text-sm font-semibold text-ink">
              {formatearQps(p.qps_max_24h)} /s
            </div>
          </div>
          <div>
            <div className="text-[11px] font-medium text-ink-3">Peticiones 24 h</div>
            <div className="mt-0.5 font-mono text-sm font-semibold text-ink">
              {p.peticiones_24h.toLocaleString('es-EC')}
            </div>
          </div>
          <div>
            <div className="text-[11px] font-medium text-ink-3">Bloqueadas 24 h</div>
            <div className="mt-0.5 font-mono text-sm font-semibold text-bad">
              {p.bloqueadas_24h.toLocaleString('es-EC')}
            </div>
          </div>
          <div>
            <div className="text-[11px] font-medium text-ink-3">NXDOMAIN 24 h</div>
            <div className="mt-0.5 font-mono text-sm font-semibold text-ink">
              {p.nxdomain_24h.toLocaleString('es-EC')}
            </div>
          </div>
          <div>
            <div className="text-[11px] font-medium text-ink-3">% caché</div>
            <div className="mt-0.5 font-mono text-sm font-semibold text-ink">
              {p.cache_pct.toLocaleString('es-EC', { maximumFractionDigits: 1 })} %
            </div>
          </div>
          <div>
            <div className="text-[11px] font-medium text-ink-3">Tiempo medio</div>
            <div className="mt-0.5 font-mono text-sm font-semibold text-ink">
              {p.tiempo_medio_ms !== null
                ? `${p.tiempo_medio_ms.toLocaleString('es-EC', { maximumFractionDigits: 1 })} ms`
                : '—'}
            </div>
          </div>
          <div>
            <div className="text-[11px] font-medium text-ink-3">Descartadas 24 h</div>
            <div className="mt-0.5 font-mono text-sm font-semibold text-ink">
              {p.descartadas_24h.toLocaleString('es-EC')}
            </div>
          </div>
        </div>

        <GraficaDns serie={p.serie} nombre={p.nombre} />

        {p.sondas && <SondasPuntoDns s={p.sondas} />}

        {p.tipos.length > 0 && (
          <div className="flex flex-wrap items-center gap-2 border-t border-line-2 pt-3 text-xs">
            <span className="font-semibold text-ink-2">Tipos de consulta (24 h):</span>
            {p.tipos.map(([tipo, cantidad]) => (
              <Chip key={tipo} variante="muted" className="font-mono">
                {tipo}: {cantidad.toLocaleString('es-EC')}
              </Chip>
            ))}
          </div>
        )}
      </TarjetaCuerpo>
    </Tarjeta>
  )
}

/** Pantalla «DNS» (`/dns`): KPIs, estado por punto, gráfica 24 h y avisos de posible ataque. */
export function Dns() {
  const { nodoActivo, puede } = useSesion()
  const puedeVer = puede('dns.ver')
  const puedeAjustar = puede('ajustes.dnsids')

  const consulta = useQuery({
    queryKey: ['dns-estado', nodoActivo],
    queryFn: () => obtenerEstadoDns(nodoActivo || undefined),
    enabled: puedeVer,
    refetchInterval: 30_000,
    refetchIntervalInBackground: false,
  })

  if (!puedeVer) {
    return (
      <Tarjeta className="p-6">
        <h2 className="text-lg font-bold text-ink">Sin permiso</h2>
        <p className="mt-1 text-sm text-ink-2">
          Tus permisos no incluyen el apartado de DNS. Si lo necesitas, pídeselo a un administrador.
        </p>
      </Tarjeta>
    )
  }

  const datos = consulta.data
  const puntos = datos?.puntos ?? []
  const qpsTotal = puntos.reduce((s, p) => s + p.qps, 0)
  const peticiones24h = puntos.reduce((s, p) => s + p.peticiones_24h, 0)
  const bloqueadas24h = puntos.reduce((s, p) => s + p.bloqueadas_24h, 0)
  // % caché de todos: ponderado por las peticiones de cada punto (un punto pequeño no pesa lo mismo que uno grande)
  const cacheMedia =
    peticiones24h > 0 ? puntos.reduce((s, p) => s + p.cache_pct * p.peticiones_24h, 0) / peticiones24h : 0
  const sinSaber = datos?.activo === null
  const enAtaque = puntos.filter((p) => p.ataque.activo).length

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex flex-wrap items-center gap-2.5">
            <h2 className="text-[22px] font-extrabold tracking-tight text-ink">DNS del IDS</h2>
            <Chip variante="default">
              <Server className="size-3.5" aria-hidden="true" />
              Unbound
            </Chip>
          </div>
          <p className="mt-0.5 text-xs text-ink-2">
            Estadísticas del resolutor por punto (actualización cada 30 s)
            {datos?.generado ? ` · medido ${formatearFechaHoraCorta(datos.generado)}` : ''}.
          </p>
        </div>
        {consulta.isFetching && !consulta.isLoading && (
          <span className="inline-flex items-center gap-1.5 text-xs text-ink-3">
            <Loader2 className="size-3.5 animate-spin" aria-hidden="true" />
            Actualizando…
          </span>
        )}
      </div>

      {consulta.isLoading ? (
        <Tarjeta>
          <TarjetaCuerpo className="flex items-center justify-center gap-2 py-12 text-sm text-ink-2">
            <Loader2 className="size-4 animate-spin" aria-hidden="true" />
            Cargando estadísticas DNS…
          </TarjetaCuerpo>
        </Tarjeta>
      ) : consulta.isError ? (
        <Tarjeta>
          <TarjetaCuerpo className="py-8 text-center text-sm text-bad">
            {consulta.error instanceof ErrorApi
              ? consulta.error.mensaje
              : 'No se pudo cargar el estado del DNS.'}
          </TarjetaCuerpo>
        </Tarjeta>
      ) : sinSaber && puntos.length === 0 ? (
        <Tarjeta>
          <TarjetaCuerpo>
            <EstadoVacio
              icono={AlertTriangle}
              titulo="No se pudo saber el estado del DNS"
              descripcion="El orquestador no respondió. Se vuelve a intentar cada 30 s; si sigue, revisa el servicio ids-orq en el servidor."
            />
          </TarjetaCuerpo>
        </Tarjeta>
      ) : !datos || datos.activo === false ? (
        <Tarjeta>
          <TarjetaCuerpo>
            <EstadoVacio
              titulo="El DNS del IDS está apagado"
              descripcion={
                puedeAjustar ? (
                  <>
                    No hay ningún punto con el resolutor encendido.{' '}
                    <Link to="/ajustes/dns-ids" className="font-semibold text-brand-ink hover:underline">
                      Enciéndelo en Ajustes → DNS del IDS
                    </Link>
                    .
                  </>
                ) : (
                  'Enciéndelo en Ajustes → DNS del IDS para empezar a ver estadísticas.'
                )
              }
            />
          </TarjetaCuerpo>
        </Tarjeta>
      ) : (
        <>
          {sinSaber && (
            <div className="flex items-start gap-2.5 rounded-[12px] border border-[#f2d3ad] bg-warn-soft px-4 py-3 text-xs text-warn dark:border-warn/30">
              <AlertTriangle className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
              <p>No se pudo saber el estado del DNS: el orquestador no respondió. Se muestran las últimas estadísticas.</p>
            </div>
          )}
          <section
            aria-label="Indicadores DNS"
            className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5"
          >
            <Kpi
              valor={formatearQps(qpsTotal)}
              etiqueta="Peticiones / s ahora"
              tono="brand"
            />
            <Kpi
              valor={peticiones24h.toLocaleString('es-EC')}
              etiqueta="Peticiones 24 h"
              tono="muted"
            />
            <Kpi
              valor={bloqueadas24h.toLocaleString('es-EC')}
              etiqueta="Bloqueadas 24 h"
              tono="warn"
            />
            <Kpi
              valor={`${cacheMedia.toLocaleString('es-EC', { maximumFractionDigits: 1 })} %`}
              etiqueta="% caché"
              tono="ok"
            />
            <Kpi
              valor={enAtaque.toLocaleString('es-EC')}
              etiqueta="Puntos con posible ataque"
              tono={enAtaque > 0 ? 'bad' : 'ok'}
            />
          </section>

          {puntos.length === 0 ? (
            <Tarjeta>
              <TarjetaCuerpo>
                <EstadoVacio titulo="Sin puntos visibles con DNS" />
              </TarjetaCuerpo>
            </Tarjeta>
          ) : (
            <div className="space-y-4">
              {puntos.map((p) => (
                <TarjetaPuntoDns key={p.pid} p={p} />
              ))}
            </div>
          )}
        </>
      )}
    </div>
  )
}
