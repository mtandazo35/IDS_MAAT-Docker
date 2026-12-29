import * as React from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Loader2, Send } from 'lucide-react'
import { Link, useSearchParams } from 'react-router-dom'
import { ErrorApi } from '../api/cliente'
import {
  enviarAtacantesMikrotik,
  obtenerDuenos,
  obtenerHistorico,
  type AtacanteBorde,
  type EnRouterAtacante,
  type MetricaDia,
} from '../api/lectura'
import { AZUL, BarraValor } from '../componentes/graficos/comun'
import { GraficaPaneles } from '../componentes/graficos/GraficaPaneles'
import { LeyendaNiveles } from '../componentes/graficos/LeyendaNiveles'
import { MapaCalor } from '../componentes/graficos/MapaCalor'
import { Aviso, type TonoAviso } from '../componentes/ui/Aviso'
import { AvisoSinActualizar } from '../componentes/ui/AvisoSinActualizar'
import { Boton } from '../componentes/ui/Boton'
import { Chip } from '../componentes/ui/Chip'
import { ChipsPuntos } from '../componentes/ui/ChipsPuntos'
import { Confirmar } from '../componentes/ui/Confirmar'
import { Copiar } from '../componentes/ui/Copiar'
import { Kpi } from '../componentes/ui/Kpi'
import { EstadoVacio, Paginacion, Tabla, Td, Th } from '../componentes/ui/Tabla'
import { Tarjeta, TarjetaCabecera, TarjetaCuerpo, TarjetaTitulo } from '../componentes/ui/Tarjeta'
import { useSesion } from '../contexto/SesionContexto'
import { COLOR_NIVEL, nivelRelativo } from '../lib/niveles'
import { porSemanas, servicioPuerto } from '../lib/graficos'
import { formatearDiaMes, formatearFechaHoraCorta, formatearHora } from '../lib/fechas'

const PERIODOS: (7 | 30 | 90 | 365)[] = [7, 30, 90, 365]

function parsearPeriodo(valor: string | null): 7 | 30 | 90 | 365 {
  const n = Number(valor)
  if (n === 30 || n === 90 || n === 365) return n
  return 7
}

function ddmm(fecha: string): string {
  return formatearDiaMes(fecha)
}

function formatearHace(epochS?: number): string {
  if (!epochS) return '—'
  const s = Math.max(0, Math.floor(Date.now() / 1000 - epochS))
  if (s < 60) return 'hace un momento'
  if (s < 3600) return `hace ${Math.floor(s / 60)} min`
  if (s < 86400) return `hace ${Math.floor(s / 3600)} h`
  const d = Math.floor(s / 86400)
  return `hace ${d} día${d === 1 ? '' : 's'}`
}

function hostDe(url: string): string {
  try {
    return new URL(url).host
  } catch {
    return url
  }
}

function valorEnRouter(estado: EnRouterAtacante | null | undefined): number {
  if (!estado) return 0
  if (estado.estado === 'no_va') return 1
  if (estado.estado === 'pendiente') return 2
  return 3 + estado.ts / 1e10
}

/** «En el router»: si el panel ya la mandó al MikroTik de los puntos que se miran con «Cortar atacantes». */
function CeldaEnRouter({ estado, lista }: { estado?: EnRouterAtacante | null; lista?: string }) {
  if (!estado) {
    return (
      <span
        className="text-ink-3"
        title="Ningún punto de los que miras tiene activado «Cortar atacantes de internet» (ficha del punto)"
      >
        —
      </span>
    )
  }
  if (estado.estado === 'no_va') {
    return (
      <span
        className="text-xs text-ink-3"
        title="No se manda al MikroTik: «Nunca bloquear», la IP de un MikroTik de los puntos o del panel, no es IPv4 o queda fuera del tope de 500"
      >
        no va
      </span>
    )
  }
  if (estado.estado === 'pendiente') {
    return (
      <Chip variante="warn" title="Todavía no está en el MikroTik: va en el próximo envío">
        pendiente
      </Chip>
    )
  }
  const parcial = estado.va > 1 || estado.en < estado.va ? ` (${estado.en}/${estado.va})` : ''
  return (
    <Chip
      variante="ok"
      title={`En la lista ${lista || 'de atacantes'} del MikroTik hasta el ${formatearFechaHoraCorta(estado.hasta)}`}
    >
      ✔ {formatearHora(estado.ts)}
      {parcial}
    </Chip>
  )
}

function agregarCampo(
  serie: [string, MetricaDia | null][],
  campo: 'cats' | 'puertos',
): { nombre: string; alertas: number; pct: number }[] {
  const acc = new Map<string, number>()
  for (const [, d] of serie) {
    const mapa = d?.[campo]
    if (!mapa) continue
    for (const [k, v] of Object.entries(mapa)) {
      acc.set(k, (acc.get(k) ?? 0) + Number(v))
    }
  }
  const total = Array.from(acc.values()).reduce((s, v) => s + v, 0) || 1
  return Array.from(acc.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 8)
    .map(([nombre, alertas]) => ({
      nombre,
      alertas,
      pct: Math.round((alertas * 100) / total),
    }))
}

/** Un día sin medir llega vacío (o nulo): no es un día con cero ataques. */
function sinMedir(d: MetricaDia | null): boolean {
  return !d || Object.keys(d).length === 0
}

const PUESTAS = ['ENVIADO', 'POLITICA-ENVIADO', 'POLITICA-RAPIDA']

function cuarentenasDe(acciones: Record<string, Record<string, number>> | undefined, fecha: string): number {
  return PUESTAS.reduce((s, a) => s + Number(acciones?.[fecha]?.[a] ?? 0), 0)
}

/** Ataques y abonados de cada día, con el promedio, el día más alto y los días en que se puso gente en cuarentena. */
function GraficoSerie({
  serie,
  acciones,
  media,
}: {
  serie: [string, MetricaDia | null][]
  acciones?: Record<string, Record<string, number>>
  media: number
}) {
  const conCuarentena = new Set(
    serie.map(([f], i) => (cuarentenasDe(acciones, f) > 0 ? i : -1)).filter((i) => i >= 0),
  )
  const maximo = Math.max(1, ...serie.map(([, d]) => Number(d?.sal ?? 0)))
  const haySinDatos = serie.some(([, d]) => sinMedir(d))
  const hayIncompletos = serie.some(([, d]) => d?.hueco)
  const total = serie.reduce((s, [, d]) => s + Number(d?.sal ?? 0), 0)

  return (
    <div className="space-y-3">
      <GraficaPaneles
        etiqueta={`Ataques salientes y abonados atacando por día: ${total.toLocaleString('es-EC')} ataques en ${serie.length} días`}
        eje={serie.map(([f]) => ddmm(f))}
        marcas={conCuarentena}
        sinDatos={(i) => sinMedir(serie[i][1])}
        paneles={[
          {
            titulo: 'Ataques por día',
            valores: serie.map(([, d]) => Number(d?.sal ?? 0)),
            color: AZUL,
            tipo: 'barras',
            alto: 170,
            promedio: media,
            pico: true,
            colorDe: (i) =>
              serie[i][1]?.hueco
                ? 'color-mix(in srgb, var(--ids-ink-3) 50%, transparent)'
                : COLOR_NIVEL[nivelRelativo(Number(serie[i][1]?.sal ?? 0) / maximo)],
          },
          {
            titulo: 'Abonados distintos atacando',
            valores: serie.map(([, d]) => Number(d?.cpes_n ?? 0)),
            color: AZUL,
            tipo: 'linea',
            alto: 60,
          },
        ]}
        detalle={(i) => {
          const [fecha, d] = serie[i]
          const puestas = cuarentenasDe(acciones, fecha)
          const tipos = Object.entries(d?.cats ?? {})
            .sort((a, b) => b[1] - a[1])
            .slice(0, 3)
          return (
            <>
              <p className="font-semibold tabular-nums text-ink">{ddmm(fecha)}</p>
              {d && !sinMedir(d) ? (
                <>
                  <p>
                    <b className="tabular-nums text-ink">{Number(d.sal ?? 0).toLocaleString('es-EC')}</b> ataques ·{' '}
                    <b className="tabular-nums text-ink">{Number(d.cpes_n ?? 0).toLocaleString('es-EC')}</b> abonados
                  </p>
                  {tipos.map(([nombre, v]) => (
                    <p key={nombre} className="flex justify-between gap-4">
                      <span className="truncate">{nombre}</span>
                      <span className="tabular-nums text-ink">{Number(v).toLocaleString('es-EC')}</span>
                    </p>
                  ))}
                </>
              ) : (
                <p>Sin datos ese día</p>
              )}
              {puestas > 0 && <p className="text-ok">{puestas.toLocaleString('es-EC')} a cuarentena</p>}
              {d?.hueco && <p>Datos incompletos</p>}
            </>
          )
        }}
      />
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-ink-2">
        <LeyendaNiveles />
        <span className="inline-flex items-center gap-1.5">
          <span aria-hidden="true" className="w-4 border-t-2 border-dashed border-ink-2" />
          Media diaria: {media.toLocaleString('es-EC')}
        </span>
        {hayIncompletos && (
          <span className="inline-flex items-center gap-1.5">
            <span className="inline-block size-2.5 rounded-[3px] bg-ink-3/50" aria-hidden="true" />
            Día con datos incompletos
          </span>
        )}
        {haySinDatos && (
          <span className="inline-flex items-center gap-1.5">
            <span className="inline-block size-2.5 rounded-[3px] bg-ink/10" aria-hidden="true" />
            Día sin medir
          </span>
        )}
        {conCuarentena.size > 0 && (
          <span className="inline-flex items-center gap-1.5">
            <span className="inline-block size-2 rotate-45 bg-ok" aria-hidden="true" />
            Día en que se puso alguien en cuarentena
          </span>
        )}
      </div>
    </div>
  )
}

/** Qué tipo de ataque hubo cada día (hasta un mes) o cada semana (periodos más largos). */
function CalorTipos({ serie, tipos }: { serie: [string, MetricaDia | null][]; tipos: string[] }) {
  const grupos = serie.length > 31 ? porSemanas(serie) : serie.map((d) => [d])
  return (
    <MapaCalor
      etiqueta="Alertas de cada tipo de ataque a lo largo del periodo"
      columnas={grupos.map((g) => {
        const [desde, hasta] = [ddmm(g[0][0]), ddmm(g[g.length - 1][0])]
        return { corto: desde, largo: g.length > 1 ? `del ${desde} al ${hasta}` : desde }
      })}
      filas={tipos.map((nombre) => ({
        nombre,
        valores: grupos.map((g) =>
          g.some(([, d]) => !sinMedir(d)) ? g.reduce((s, [, d]) => s + Number(d?.cats?.[nombre] ?? 0), 0) : null,
        ),
      }))}
    />
  )
}

function textoTendencia(
  mediaActual: number,
  mediaAnterior: number,
  diasPrev: number,
): string {
  if (diasPrev === 0 || mediaAnterior <= 0) return '—'
  const pct = Math.round(((mediaActual - mediaAnterior) / mediaAnterior) * 100)
  if (pct > 0) return `+${pct}%`
  return `${pct}%`
}

/** Pantalla «Histórico»: evolución diaria del abuso saliente y atacantes externos. */
export function Historico() {
  const { nodoActivo, puede, sesion } = useSesion()
  const nombrePunto = (pid: string) => sesion?.puntos.find((p) => p.id === pid)?.nombre || pid
  const [searchParams, setSearchParams] = useSearchParams()
  const dias = parsearPeriodo(searchParams.get('d'))
  const queryClient = useQueryClient()

  const [paginaAtac, setPaginaAtac] = React.useState(1)
  const [tamanoAtac, setTamanoAtac] = React.useState(10)
  const [confirmarEnviar, setConfirmarEnviar] = React.useState(false)
  const [duenos, setDuenos] = React.useState<
    Record<string, { org: string; legit: boolean; via: string }>
  >({})
  const [aviso, setAviso] = React.useState<{
    titulo: string
    mensaje: string
    tono: TonoAviso
  } | null>(null)

  const consulta = useQuery({
    queryKey: ['historico', dias, nodoActivo],
    queryFn: () => obtenerHistorico(dias, nodoActivo || undefined),
  })

  const data = consulta.data

  React.useEffect(() => {
    setPaginaAtac(1)
  }, [dias, nodoActivo])

  React.useEffect(() => {
    const lista = data?.atacantes ?? []
    const faltantes = lista
      .slice(0, 40)
      .map((a) => a.ip)
      .filter((ip) => !duenos[ip])
    if (faltantes.length === 0) return
    let cancelado = false
    void obtenerDuenos(faltantes)
      .then((res) => {
        if (!cancelado && res.duenos && Object.keys(res.duenos).length > 0) {
          setDuenos((prev) => ({ ...prev, ...res.duenos }))
        }
      })
      .catch(() => {
        // Si no hay dueños disponibles, se mantiene el fallback sin bloquear la tabla.
      })
    return () => {
      cancelado = true
    }
  }, [data?.atacantes, duenos])

  const mutEnviar = useMutation({
    mutationFn: () => enviarAtacantesMikrotik(nodoActivo || undefined),
    onSuccess: (res) => {
      setConfirmarEnviar(false)
      // cambia la columna «En el router»
      void queryClient.invalidateQueries({ queryKey: ['historico'] })
      setAviso({
        titulo: 'Atacantes enviados',
        mensaje: res.mensaje || 'Lista de atacantes enviada al MikroTik.',
        tono: 'ok',
      })
    },
    onError: (err) => {
      setConfirmarEnviar(false)
      setAviso({
        titulo: 'No se pudo enviar al MikroTik',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al enviar los atacantes.',
        tono: 'bad',
      })
    },
  })

  const cambiarPeriodo = (nuevo: 7 | 30 | 90 | 365) => {
    const siguientes = new URLSearchParams(searchParams)
    siguientes.set('d', String(nuevo))
    setSearchParams(siguientes, { replace: true })
  }

  const categorias = React.useMemo(
    () => (data ? agregarCampo(data.serie, 'cats') : []),
    [data],
  )
  const puertos = React.useMemo(
    () => (data ? agregarCampo(data.serie, 'puertos') : []),
    [data],
  )

  const mediaDiaria = React.useMemo(() => {
    if (!data || data.con_datos.length === 0) return 0
    const suma = data.con_datos.reduce((s, [, d]) => s + Number(d?.sal ?? 0), 0)
    return Math.round(suma / data.con_datos.length)
  }, [data])

  const atacantes: AtacanteBorde[] = data?.atacantes ?? []
  const cortar = data?.cortar
  const minAlertas = cortar?.min_alertas ?? 20
  const minDestinos = cortar?.min_destinos ?? 3
  const feeds = React.useMemo(
    () => new Map((data?.cortar?.feeds ?? []).map((f) => [f.id, f])),
    [data?.cortar?.feeds],
  )
  const leyenda = data?.cortar?.feeds ?? []
  const paginasAtac =
    tamanoAtac > 0 ? Math.max(1, Math.ceil(atacantes.length / tamanoAtac)) : 1
  const paginaAtacSegura = Math.min(paginaAtac, paginasAtac)
  const tramoAtac: [number, number] | undefined =
    tamanoAtac > 0
      ? [(paginaAtacSegura - 1) * tamanoAtac, paginaAtacSegura * tamanoAtac]
      : undefined

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-[22px] font-extrabold tracking-tight text-ink">Abuso saliente</h2>
          <p className="mt-1 text-xs text-ink-2">
            Cuántos ataques salen de tu red hacia internet día a día. Contadores diarios persistentes.
          </p>
        </div>

        <div className="flex flex-wrap gap-1.5" role="group" aria-label="Periodo del histórico">
          {PERIODOS.map((p) => (
            <Boton
              key={p}
              tamano="sm"
              variante={dias === p ? 'primario' : 'contorno'}
              onClick={() => cambiarPeriodo(p)}
            >
              {p} días
            </Boton>
          ))}
        </div>
      </div>

      {consulta.isLoading ? (
        <Tarjeta>
          <TarjetaCuerpo className="flex items-center justify-center gap-2 py-12 text-sm text-ink-2">
            <Loader2 className="size-4 animate-spin" aria-hidden="true" />
            Cargando histórico…
          </TarjetaCuerpo>
        </Tarjeta>
      ) : consulta.isError && !data ? (
        <Tarjeta>
          <TarjetaCuerpo>
            <EstadoVacio
              titulo="No se pudo cargar el histórico"
              descripcion={
                consulta.error instanceof ErrorApi
                  ? consulta.error.mensaje
                  : 'Error al consultar la API.'
              }
            />
          </TarjetaCuerpo>
        </Tarjeta>
      ) : !data ? null : (
        <>
          {consulta.isError && <AvisoSinActualizar error={consulta.error} />}
          {!data.hay && (
            <Tarjeta className="border-[#f2d3ad] bg-warn-soft/50 dark:border-warn/30">
              <TarjetaCuerpo className="text-sm text-warn">
                Todavía no hay histórico. Los contadores empiezan a acumularse con la primera corrida del
                generador y la tendencia se vuelve útil a partir de los 14 días.
              </TarjetaCuerpo>
            </Tarjeta>
          )}

          <section
            aria-label="Indicadores del histórico"
            className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6"
          >
            <Kpi
              valor={data.total.toLocaleString('es-EC')}
              etiqueta={`Ataques en ${dias} días`}
              tono="bad"
              ayuda={
                data.serie.length > 0
                  ? `Del ${ddmm(data.serie[0][0])} al ${ddmm(data.hoy)}${data.incompletos ? ` · ${data.incompletos} día(s) incompleto(s)` : ''}`
                  : undefined
              }
            />
            <Kpi
              valor={mediaDiaria.toLocaleString('es-EC')}
              etiqueta={
                data.con_datos.length >= dias
                  ? `Media diaria (${dias} días)`
                  : `Media diaria (${data.con_datos.length} días)`
              }
              tono="brand"
            />
            <Kpi
              valor={textoTendencia(
                data.media_actual,
                data.media_anterior,
                data.dias_completos_anterior,
              )}
              etiqueta={`Tendencia (${dias}d vs ${dias}d)`}
              tono="warn"
              ayuda={data.tendencia_detalle || undefined}
            />
            <Kpi
              valor={data.cpes_pico.toLocaleString('es-EC')}
              etiqueta="CPEs distintos atacando"
              ayuda="Máximo diario en el periodo"
            />
            <Kpi
              valor={data.ruido.toLocaleString('es-EC')}
              etiqueta="No abusivo"
              tono="muted"
              ayuda="P2P y chequeos de conectividad: no banean"
            />
            <Kpi
              valor={data.enviados.toLocaleString('es-EC')}
              etiqueta="Puestos en cuarentena"
              tono="ok"
              ayuda={`Liberados en el periodo: ${data.liberados.toLocaleString('es-EC')}`}
            />
          </section>

          <Tarjeta>
            <TarjetaCabecera>
              <div>
                <TarjetaTitulo>Ataques salientes por día</TarjetaTitulo>
                <p className="mt-0.5 text-xs text-ink-2">
                  {data.total.toLocaleString('es-EC')} en los últimos {dias} días. Pasa el ratón o toca un
                  día para ver qué ataques hubo.
                </p>
              </div>
            </TarjetaCabecera>
            <TarjetaCuerpo>
              <GraficoSerie serie={data.serie} acciones={data.acciones} media={mediaDiaria} />
            </TarjetaCuerpo>
          </Tarjeta>

          {categorias.length > 0 && (
            <Tarjeta>
              <TarjetaCabecera>
                <div>
                  <TarjetaTitulo>Qué tipo de ataque hubo cada {dias > 31 ? 'semana' : 'día'}</TarjetaTitulo>
                  <p className="mt-0.5 text-xs text-ink-2">
                    Una fila que pasa de verde a rojo es un ataque que está creciendo; una casilla suelta, un brote puntual.
                  </p>
                </div>
              </TarjetaCabecera>
              <TarjetaCuerpo>
                <CalorTipos serie={data.serie} tipos={categorias.map((c) => c.nombre)} />
              </TarjetaCuerpo>
            </Tarjeta>
          )}

          {(categorias.length > 0 || puertos.length > 0) && (
            <section className="grid gap-4 lg:grid-cols-2">
              {categorias.length > 0 && (
                <Tarjeta className="overflow-hidden">
                  <TarjetaCabecera>
                    <TarjetaTitulo>Por qué atacan</TarjetaTitulo>
                  </TarjetaCabecera>
                  <Tabla pareja id="historico-categorias">
                    <thead>
                      <tr>
                        <Th peso={3.2}>Categoría</Th>
                        <Th>Alertas</Th>
                        <Th>%</Th>
                      </tr>
                    </thead>
                    <tbody>
                      {categorias.map((c) => (
                        <tr key={c.nombre}>
                          <Td encoge title={c.nombre}>
                            {c.nombre}
                          </Td>
                          <Td className="font-mono" valor={c.alertas}>
                            <BarraValor valor={c.alertas} max={categorias[0].alertas}>
                              {c.alertas.toLocaleString('es-EC')}
                            </BarraValor>
                          </Td>
                          <Td className="font-mono text-ink-2" valor={c.pct}>
                            {c.pct} %
                          </Td>
                        </tr>
                      ))}
                    </tbody>
                  </Tabla>
                </Tarjeta>
              )}

              {puertos.length > 0 && (
                <Tarjeta className="overflow-hidden">
                  <TarjetaCabecera>
                    <TarjetaTitulo>Por qué puerto salen</TarjetaTitulo>
                  </TarjetaCabecera>
                  <Tabla pareja id="historico-puertos">
                    <thead>
                      <tr>
                        <Th peso={3.2}>Puerto</Th>
                        <Th>Alertas</Th>
                        <Th>%</Th>
                      </tr>
                    </thead>
                    <tbody>
                      {puertos.map((p) => (
                        <tr key={p.nombre}>
                          <Td valor={p.nombre}>
                            <span className="font-mono">{p.nombre}</span>
                            {servicioPuerto(p.nombre) && (
                              <span className="ml-2 text-xs text-ink-2">{servicioPuerto(p.nombre)}</span>
                            )}
                          </Td>
                          <Td className="font-mono" valor={p.alertas}>
                            <BarraValor valor={p.alertas} max={puertos[0].alertas}>
                              {p.alertas.toLocaleString('es-EC')}
                            </BarraValor>
                          </Td>
                          <Td className="font-mono text-ink-2" valor={p.pct}>
                            {p.pct} %
                          </Td>
                        </tr>
                      ))}
                    </tbody>
                  </Tabla>
                </Tarjeta>
              )}
            </section>
          )}

          {atacantes.length > 0 && (
            <Tarjeta className="overflow-hidden">
              <TarjetaCabecera>
                <div>
                  <TarjetaTitulo>Cortar a los que te atacan desde internet</TarjetaTitulo>
                  <p className="mt-0.5 text-xs text-ink-2">
                    {atacantes.length.toLocaleString('es-EC')} IPs de internet están atacando tu red.
                    Cortarlas en el borde detiene infecciones nuevas.
                  </p>
                </div>
                {puede('puntos.atacantes') && (
                  <Boton
                    variante="primario"
                    tamano="sm"
                    onClick={() => setConfirmarEnviar(true)}
                  >
                    <Send className="size-3.5" aria-hidden="true" />
                    Enviar al MikroTik ahora
                  </Boton>
                )}
              </TarjetaCabecera>

              <Tabla id="historico-atacantes-v2" tramo={tramoAtac}>
                <thead>
                  <tr>
                    <Th>IP</Th>
                    <Th>Dueño</Th>
                    <Th>País</Th>
                    <Th>Qué hizo</Th>
                    <Th>Alertas</Th>
                    <Th>Destinos</Th>
                    <Th>Última vez</Th>
                    <Th>Feed</Th>
                    <Th>Cliente</Th>
                    <Th>En el router</Th>
                  </tr>
                </thead>
                <tbody>
                  {atacantes.map((x) => {
                    const dueno = duenos[x.ip]
                    const fuentes = x.fuentes?.length ? x.fuentes : x.fuente ? [x.fuente] : []
                    const puertosTxt = x.puertos?.length
                      ? `${x.puertos.slice(0, 4).join(', ')}${x.puertos.length > 4 ? ` +${x.puertos.length - 4}` : ''}`
                      : ''
                    return (
                      <tr key={x.ip}>
                        <Td valor={x.ip}>
                          <Copiar texto={x.ip} flotante />
                        </Td>
                        <Td valor={dueno?.org ?? ''}>
                          {dueno && dueno.org && dueno.org !== '-' ? (
                            <Chip variante={dueno.legit ? 'ok' : 'warn'} title={dueno.org} className="max-w-[13rem]">
                              <span className="truncate">{dueno.org}</span>
                            </Chip>
                          ) : (
                            <span className="text-ink-3">—</span>
                          )}
                        </Td>
                        <Td>{x.pais || '—'}</Td>
                        <Td encoge title={`${x.firma || ''} ${puertosTxt}`.trim()}>
                          {x.firma || puertosTxt || '—'}
                        </Td>
                        <Td className="font-mono font-semibold" valor={x.alertas}>
                          {x.alertas.toLocaleString('es-EC')}
                        </Td>
                        <Td className="font-mono" valor={x.destinos}>
                          {x.destinos.toLocaleString('es-EC')}
                        </Td>
                        <Td className="text-xs text-ink-2" valor={x.ultima ?? 0}>
                          {formatearHace(x.ultima)}
                        </Td>
                        <Td>
                          {fuentes.length > 0 ? (
                            <span className="inline-flex flex-wrap justify-center gap-1">
                              {fuentes.map((f) => {
                                const info = feeds.get(f)
                                return (
                                  <Chip
                                    key={f}
                                    variante={info?.contexto ? 'muted' : 'bad'}
                                    title={info ? `${info.nombre}${info.que ? `: ${info.que}` : ''}` : f}
                                  >
                                    {info?.nombre || f}
                                  </Chip>
                                )
                              })}
                            </span>
                          ) : (
                            <Chip
                              variante="muted"
                              title={`No está en ningún feed: entra por lo que hizo (${minAlertas} alertas o más contra ${minDestinos} equipos tuyos o más)`}
                            >
                              ninguno
                            </Chip>
                          )}
                        </Td>
                        <Td valor={(x.puntos ?? []).map((p) => nombrePunto(p.pid)).join(', ')}>
                          <ChipsPuntos
                            nombres={(x.puntos ?? []).map((p) => nombrePunto(p.pid))}
                            detalle={(x.puntos ?? [])
                              .map((p) => `${nombrePunto(p.pid)}: ${p.alertas.toLocaleString('es-EC')} alertas`)
                              .join('\n')}
                          />
                        </Td>
                        <Td valor={valorEnRouter(x.en_router)}>
                          <CeldaEnRouter estado={x.en_router} lista={data?.cortar?.lista} />
                        </Td>
                      </tr>
                    )
                  })}
                </tbody>
              </Tabla>
              <Paginacion
                pagina={paginaAtacSegura}
                paginas={paginasAtac}
                total={atacantes.length}
                tamano={tamanoAtac}
                onPagina={setPaginaAtac}
                onTamano={(t) => {
                  setTamanoAtac(t)
                  setPaginaAtac(1)
                }}
                unidad="atacantes"
              />
              <div className="space-y-2 border-t border-line-2 px-4 py-3 text-xs text-ink-2">
                {puede('puntos.atacantes') &&
                  (cortar && cortar.activos > 0 ? (
                    <p>
                      {cortar.auto > 0
                        ? `El panel las manda solo cada 15 min a ${cortar.auto} punto(s); `
                        : ''}
                      a la lista <code className="font-mono">{cortar.lista}</code>, con caducidad de 1 día (la que
                      deja de atacar sale sola).
                    </p>
                  ) : (
                    <p>
                      Para que el panel las mande solo al MikroTik,{' '}
                      {puede('ajustes.mikrotik') ? (
                        <>
                          actívalo en{' '}
                          <Link to="/ajustes/mikrotik" className="font-semibold text-brand hover:underline">
                            Ajustes → MikroTik → Atacantes de internet por punto
                          </Link>{' '}
                          (o en la ficha del punto).
                        </>
                      ) : (
                        <>activa «Cortar atacantes de internet» en la ficha del punto (Puntos).</>
                      )}
                    </p>
                  ))}
                {leyenda.length > 0 && (
                  <div>
                    <p className="mb-1 font-semibold text-ink">Qué es cada feed de la tabla:</p>
                    <ul className="list-disc space-y-0.5 pl-5" aria-label="Qué es cada feed de la tabla">
                      {leyenda.map((f) => (
                        <li key={f.id}>
                          <b className="text-ink">{f.nombre}</b>
                          {f.que ? `: ${f.que}` : ''}
                          {f.ips > 0 || f.bajada
                            ? ` (${[
                                f.ips > 0 ? `${f.ips.toLocaleString('es-EC')} IPs en su lista` : '',
                                f.bajada ? `bajada ${formatearHace(f.bajada)}` : '',
                              ]
                                .filter(Boolean)
                                .join('; ')})`
                            : ''}
                          {f.url && (
                            <>
                              {' · '}
                              <a
                                href={f.url}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="text-brand hover:underline"
                              >
                                {hostDe(f.url)}
                              </a>
                            </>
                          )}
                        </li>
                      ))}
                      {atacantes.some((x) => !(x.fuentes?.length || x.fuente)) && (
                        <li>
                          <b className="text-ink">ninguno</b>: no está en ningún feed; entra en la lista por lo
                          que hizo, {minAlertas} alertas o más contra {minDestinos} equipos tuyos o más.
                        </li>
                      )}
                    </ul>
                  </div>
                )}
              </div>
            </Tarjeta>
          )}
        </>
      )}

      <Confirmar
        abierto={confirmarEnviar}
        onCerrar={() => setConfirmarEnviar(false)}
        onConfirmar={() => mutEnviar.mutate()}
        titulo="Enviar atacantes al MikroTik"
        mensaje="¿Enviar ahora la lista actual de atacantes externos a los routers MikroTik configurados?"
        textoConfirmar="Enviar ahora"
        ocupado={mutEnviar.isPending}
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
