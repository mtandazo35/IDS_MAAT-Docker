import { useQuery } from '@tanstack/react-query'
import { AlertTriangle, Loader2, Server } from 'lucide-react'
import { Link } from 'react-router-dom'
import { ErrorApi } from '../api/cliente'
import { obtenerEstadoDns, type MuestraSerieDns, type PuntoDnsEstado, type SondasDns } from '../api/dns'
import { AZUL, ROJO } from '../componentes/graficos/comun'
import { GraficaPaneles } from '../componentes/graficos/GraficaPaneles'
import { Chip, type VarianteChip } from '../componentes/ui/Chip'
import { AvisoSinActualizar } from '../componentes/ui/AvisoSinActualizar'
import { Copiar } from '../componentes/ui/Copiar'
import { Kpi } from '../componentes/ui/Kpi'
import { Punto } from '../componentes/ui/Punto'
import { EstadoVacio } from '../componentes/ui/Tabla'
import { Tarjeta, TarjetaCabecera, TarjetaCuerpo, TarjetaTitulo } from '../componentes/ui/Tarjeta'
import { useSesion } from '../contexto/SesionContexto'
import { formatearFechaHoraCorta, formatearHora } from '../lib/fechas'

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

function formatearPct(v: number): string {
  return `${v.toLocaleString('es-EC', { maximumFractionDigits: 1 })} %`
}

function formatearQps(v: number): string {
  return v.toLocaleString('es-EC', { maximumFractionDigits: v >= 100 ? 0 : 1 })
}

/** Peticiones y bloqueadas de 24 h: cada una con su eje, una debajo de otra (las bloqueadas son muchas menos). */
function GraficaDns({ serie, nombre }: { serie: MuestraSerieDns[]; nombre: string }) {
  if (serie.length === 0) {
    return (
      <div className="rounded-[10px] border border-dashed border-line px-4 py-6 text-center text-xs text-ink-3">
        Todavía no hay muestras de 24 h para este punto.
      </div>
    )
  }
  const media = serie.reduce((s, m) => s + m[1], 0) / serie.length
  return (
    <div className="space-y-2">
      <GraficaPaneles
        etiqueta={`Tráfico DNS de 24 h en ${nombre}`}
        eje={serie.map((m) => formatearHora(m[0]))}
        paneles={[
          {
            titulo: 'Peticiones por segundo',
            valores: serie.map((m) => m[1]),
            color: AZUL,
            tipo: 'barras',
            alto: 130,
            promedio: media,
            pico: true,
          },
          {
            titulo: 'Bloqueadas por segundo',
            valores: serie.map((m) => m[2]),
            color: ROJO,
            tipo: 'linea',
            alto: 56,
          },
        ]}
        detalle={(i) => {
          const [ts, qps, bloqueadas, nx, cache] = serie[i]
          return (
            <>
              <p className="font-semibold tabular-nums text-ink">{formatearHora(ts)}</p>
              {(
                [
                  ['Peticiones', `${formatearQps(qps)} /s`],
                  [
                    'Bloqueadas',
                    `${formatearQps(bloqueadas)} /s${qps > 0 ? ` (${formatearPct((bloqueadas * 100) / qps)})` : ''}`,
                  ],
                  ['No existen', `${formatearQps(nx)} /s`],
                  ['Caché', formatearPct(cache)],
                ] as const
              ).map(([k, v]) => (
                <p key={k} className="flex justify-between gap-4">
                  {k} <b className="tabular-nums text-ink">{v}</b>
                </p>
              ))}
            </>
          )
        }}
      />
      <p className="flex items-center gap-1.5 text-xs text-ink-2">
        <span aria-hidden="true" className="w-4 border-t-2 border-dashed border-ink-2" />
        Promedio: {formatearQps(media)} peticiones/s
      </p>
    </div>
  )
}

const NOMBRE_TIPO: Record<string, string> = {
  A: 'dirección IPv4',
  AAAA: 'dirección IPv6',
  HTTPS: 'web segura',
  PTR: 'nombre de una IP',
  MX: 'correo',
  TXT: 'texto',
  NS: 'servidores del dominio',
  SRV: 'servicios',
  ANY: 'todo (usado en ataques)',
}

/** Qué se pregunta al DNS: los 6 tipos con más consultas, y el resto junto. */
function TiposDns({ tipos }: { tipos: [string, number][] }) {
  const orden = [...tipos].sort((a, b) => b[1] - a[1])
  const total = orden.reduce((s, [, v]) => s + v, 0)
  const resto = orden.slice(6).reduce((s, [, v]) => s + v, 0)
  const filas = resto > 0 ? [...orden.slice(0, 6), ['Otros', resto] as [string, number]] : orden
  const max = Math.max(...filas.map(([, v]) => v))
  return (
    <div className="border-t border-line-2 pt-3 text-xs">
      <p className="mb-2 font-semibold text-ink-2">Tipos de consulta (24 h)</p>
      <ul className="grid gap-x-8 gap-y-1.5 lg:grid-cols-2">
        {filas.map(([tipo, v]) => (
          <li key={tipo} className="flex items-center gap-2">
            <span className="w-32 shrink-0 truncate sm:w-44" title={NOMBRE_TIPO[tipo]}>
              <b className="font-mono text-ink">{tipo}</b>
              {NOMBRE_TIPO[tipo] && <span className="ml-1.5 text-ink-2">{NOMBRE_TIPO[tipo]}</span>}
            </span>
            <span className="h-2 min-w-0 flex-1" aria-hidden="true">
              <span
                className="barra-crece block h-full rounded-r-[4px] bg-brand"
                style={{ width: `${Math.max(1, (v / max) * 100)}%` }}
              />
            </span>
            <span className="w-32 shrink-0 text-right tabular-nums text-ink">
              {v.toLocaleString('es-EC')}
              <span className="ml-1.5 inline-block w-12 text-ink-2">{formatearPct((v * 100) / total)}</span>
            </span>
          </li>
        ))}
      </ul>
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
              {p.peticiones_24h > 0 && (
                <span className="ml-1.5 text-xs font-normal text-ink-2">
                  {formatearPct((p.bloqueadas_24h * 100) / p.peticiones_24h)}
                </span>
              )}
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

        {p.tipos.some(([, v]) => v > 0) && <TiposDns tipos={p.tipos} />}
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

      {consulta.isError && datos && <AvisoSinActualizar error={consulta.error} />}

      {consulta.isLoading ? (
        <Tarjeta>
          <TarjetaCuerpo className="flex items-center justify-center gap-2 py-12 text-sm text-ink-2">
            <Loader2 className="size-4 animate-spin" aria-hidden="true" />
            Cargando estadísticas DNS…
          </TarjetaCuerpo>
        </Tarjeta>
      ) : consulta.isError && !datos ? (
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
