import * as React from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Loader2 } from 'lucide-react'
import { ErrorApi } from '../api/cliente'
import {
  cambiarVentanaResumen,
  obtenerEstadoResumen,
  obtenerResumen,
  obtenerTop,
  type EtiquetaBarra,
  type ParBarra,
  type TopOrigen,
} from '../api/resumen'
import { MapaDestinos } from '../componentes/envivo/MapaDestinos'
import { Aviso } from '../componentes/ui/Aviso'
import { Chip } from '../componentes/ui/Chip'
import { Copiar } from '../componentes/ui/Copiar'
import { Kpi } from '../componentes/ui/Kpi'
import { Punto } from '../componentes/ui/Punto'
import { EstadoVacio, Tabla, Td, Th } from '../componentes/ui/Tabla'
import { Tarjeta, TarjetaCabecera, TarjetaCuerpo, TarjetaTitulo } from '../componentes/ui/Tarjeta'
import { useSesion } from '../contexto/SesionContexto'

const VENTANAS_OPCIONES = [
  { min: 30, etiqueta: '30 min' },
  { min: 60, etiqueta: '1 h' },
  { min: 180, etiqueta: '3 h' },
  { min: 360, etiqueta: '6 h' },
  { min: 720, etiqueta: '12 h' },
  { min: 1440, etiqueta: '24 h' },
]

function colorIntensidad(f: number): string {
  const t = Math.max(0, Math.min(1, f))
  if (t < 0.35) return '#1baf7a'
  if (t < 0.65) return '#eda100'
  if (t < 0.85) return '#eb6834'
  return '#e34948'
}

function formatearHora(epochS: number): string {
  const d = new Date(epochS * 1000)
  return d.toLocaleTimeString('es-EC', {
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
    timeZone: 'America/Guayaquil',
  })
}

function formatearFechaHora(iso: string): string {
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toLocaleString('es-EC', {
    dateStyle: 'short',
    timeStyle: 'short',
    timeZone: 'America/Guayaquil',
  })
}

function etiquetaVentana(min: number): string {
  const encontrada = VENTANAS_OPCIONES.find((v) => v.min === min)
  if (encontrada) return encontrada.etiqueta
  return min < 60 ? `${min} min` : `${Math.round(min / 60)} h`
}

function LineaTiempoSvg({
  intervalos,
  intervaloS,
  ventanaMin,
  cobertura,
}: {
  intervalos: [number, number][]
  intervaloS: number
  ventanaMin: number
  cobertura: string
}) {
  const [tip, setTip] = React.useState<{ texto: string; x: number; y: number } | null>(null)
  const wrapRef = React.useRef<HTMLDivElement>(null)

  const bucket = intervaloS > 0 ? intervaloS : 1800
  const nBarras = Math.max(1, Math.floor((ventanaMin * 60) / bucket))
  const mapaVals = React.useMemo(() => new Map(intervalos), [intervalos])

  const ultimoBucket = React.useMemo(() => {
    if (intervalos.length > 0) return intervalos[intervalos.length - 1][0]
    return Math.floor(Date.now() / 1000 / bucket)
  }, [intervalos, bucket])

  const inicioBucket = ultimoBucket - (nBarras - 1)
  const valores = React.useMemo(
    () => Array.from({ length: nBarras }, (_, i) => mapaVals.get(inicioBucket + i) ?? 0),
    [nBarras, mapaVals, inicioBucket],
  )

  const maxReal = Math.max(0, ...valores)
  const mx = maxReal || 1
  const W = 1120
  const H = 190
  const pad = 30
  const bw = (W - 2 * pad) / nBarras
  const tickCada = Math.max(1, Math.floor(nBarras / 8))
  const primeraAnclada = (nBarras - 1) % tickCada
  const tapaBorde = primeraAnclada > 0 && primeraAnclada * bw < 48

  const idxPico = valores.indexOf(maxReal)
  const horaPico = maxReal > 0 ? formatearHora((inicioBucket + idxPico) * bucket) : '—'

  return (
    <Tarjeta>
      <TarjetaCabecera>
        <TarjetaTitulo>Ataques por hora y minuto ({cobertura})</TarjetaTitulo>
      </TarjetaCabecera>
      <TarjetaCuerpo>
        <div ref={wrapRef} className="relative">
          {tip && (
            <div
              style={{ left: tip.x, top: tip.y }}
              className="pointer-events-none absolute z-10 -translate-x-1/2 -translate-y-full rounded-md bg-ink px-2.5 py-1 text-xs font-semibold whitespace-nowrap text-surface shadow"
            >
              {tip.texto}
            </div>
          )}
          <svg
            viewBox={`0 0 ${W} ${H}`}
            className="w-full"
            role="img"
            aria-label="Alertas por intervalo de tiempo"
            onMouseLeave={() => setTip(null)}
          >
            <line x1={pad} y1={H - pad} x2={W - pad} y2={H - pad} stroke="var(--ids-line)" />
            {valores.map((v, i) => {
              const x = pad + i * bw
              const bh = ((H - 2 * pad) * v) / mx
              const t0 = formatearHora((inicioBucket + i) * bucket)
              const t1 = formatearHora((inicioBucket + i + 1) * bucket)
              const texto = `${t0}–${t1} · ${v.toLocaleString('es-EC')} alertas`
              const anclada = (nBarras - 1 - i) % tickCada === 0 && !(tapaBorde && i === primeraAnclada)

              return (
                <g key={i}>
                  <rect
                    className="tl-bar cursor-pointer transition-[filter] hover:brightness-110"
                    x={x}
                    y={H - pad - bh}
                    width={Math.max(1.5, bw - 1.5)}
                    height={Math.max(v > 0 ? 2 : 0, bh)}
                    rx={1.5}
                    fill={colorIntensidad(v / mx)}
                    style={{ animationDelay: `${Math.min(i, 40) * 10}ms` }}
                    onMouseMove={(e) => {
                      if (!wrapRef.current) return
                      const r = wrapRef.current.getBoundingClientRect()
                      setTip({ texto, x: e.clientX - r.left, y: e.clientY - r.top - 8 })
                    }}
                  >
                    <title>{texto}</title>
                  </rect>
                  {(i === 0 || anclada) && (
                    <text
                      x={x + bw / 2}
                      y={H - pad + 15}
                      textAnchor="middle"
                      className="fill-ink-2 text-[11px]"
                    >
                      {t0}
                    </text>
                  )}
                </g>
              )
            })}
          </svg>
        </div>
        <p className="mt-2 text-xs text-ink-2">
          1 barra cada {Math.round(bucket / 60)} min · pasa el ratón por una barra para ver el detalle · pico:{' '}
          <span className="font-semibold text-ink">{maxReal.toLocaleString('es-EC')}</span> alertas a las {horaPico}
        </p>
      </TarjetaCuerpo>
    </Tarjeta>
  )
}

function formatearEtiquetaBarra(etq: EtiquetaBarra): { principal: string; secundaria: string } {
  if (typeof etq === 'string') {
    return { principal: etq, secundaria: '' }
  }
  const [ip, nodo, puerto, extra, flecha] = etq
  const partesIzq = [ip, nodo].filter(Boolean).join(' · ')
  const conFlecha = puerto ? `${flecha ?? '→'} ${puerto}` : ''
  const sec = [conFlecha, extra].filter(Boolean).join(' ')
  return { principal: partesIzq, secundaria: sec }
}

function BarrasHorizontalesSvg({
  titulo,
  datos,
  vacioTexto = 'Sin datos en esta ventana.',
}: {
  titulo: string
  datos: ParBarra[]
  vacioTexto?: string
}) {
  const filas = datos.slice(0, 10)
  const maxVal = filas.reduce((m, [, v]) => (v > m ? v : m), 0) || 1
  const W = 620
  const rowH = 28
  const gap = 7
  const lblW = 240
  const barMaxW = 300
  const H = Math.max(40, filas.length * (rowH + gap) + 8)

  return (
    <Tarjeta className="flex flex-col">
      <TarjetaCabecera>
        <TarjetaTitulo>{titulo}</TarjetaTitulo>
      </TarjetaCabecera>
      <TarjetaCuerpo className="flex-1">
        {filas.length === 0 ? (
          <p className="py-6 text-center text-sm text-ink-2">{vacioTexto}</p>
        ) : (
          <svg viewBox={`0 0 ${W} ${H}`} className="w-full" role="img" aria-label={titulo}>
            {filas.map(([etq, valor], i) => {
              const y = i * (rowH + gap) + 4
              const w = Math.max(4, Math.round((valor / maxVal) * barMaxW))
              const { principal, secundaria } = formatearEtiquetaBarra(etq)
              const textoCompleto = secundaria ? `${principal} ${secundaria}` : principal
              const textoCorto =
                textoCompleto.length > 34 ? `${textoCompleto.slice(0, 33)}…` : textoCompleto
              return (
                <g key={`${textoCompleto}-${i}`}>
                  <title>{`${textoCompleto}: ${valor.toLocaleString('es-EC')} alertas`}</title>
                  <text
                    x={lblW - 10}
                    y={y + rowH * 0.66}
                    textAnchor="end"
                    className="fill-ink text-[12px] font-medium"
                  >
                    {textoCorto}
                  </text>
                  <rect
                    x={lblW}
                    y={y + 3}
                    width={w}
                    height={rowH - 6}
                    rx={4}
                    fill={colorIntensidad(valor / maxVal)}
                  />
                  <text
                    x={lblW + w + 8}
                    y={y + rowH * 0.66}
                    className="fill-ink font-mono text-[12px] font-bold"
                  >
                    {valor.toLocaleString('es-EC')}
                  </text>
                </g>
              )
            })}
          </svg>
        )}
      </TarjetaCuerpo>
    </Tarjeta>
  )
}

function TarjetaTopOrigen({ origen, puesto }: { origen: TopOrigen; puesto: number }) {
  const varianteRiesgo =
    origen.riesgo >= 70 ? 'bad' : origen.riesgo >= 40 ? 'warn' : 'ok'

  return (
    <Tarjeta className="overflow-hidden">
      <div className="flex flex-wrap items-center gap-2.5 border-b border-line bg-surface-2 px-4 py-3">
        <span className="text-sm font-extrabold text-brand">#{puesto}</span>
        <Copiar texto={origen.ip} className="text-sm font-bold text-ink" />
        {origen.punto && <Chip variante="nodo">{origen.punto}</Chip>}
        <Chip variante={varianteRiesgo}>
          Riesgo {origen.riesgo} · {origen.banda}
        </Chip>
        <Chip variante="bad">{origen.alertas.toLocaleString('es-EC')} alertas</Chip>
        {origen.cuarentena && <Chip variante="ok">✓ En cuarentena</Chip>}
        <span className="ml-auto text-xs text-ink-2">
          → {origen.destinos.toLocaleString('es-EC')} IP destino ·{' '}
          {origen.puertos.toLocaleString('es-EC')} puertos
        </span>
      </div>
      <Tabla id={`envivo-top-${puesto}`}>
        <thead>
          <tr>
            <Th>Puerto origen</Th>
            <Th>IP destino</Th>
            <Th>Dueño / organización</Th>
            <Th>Puerto destino</Th>
            <Th>Protocolo</Th>
            <Th className="text-right">Peticiones</Th>
          </tr>
        </thead>
        <tbody>
          {origen.filas.map((f, idx) => (
            <tr key={`${f.destino}-${f.puerto_destino}-${idx}`}>
              <Td className="font-mono text-ink-2">{f.puerto_origen || '—'}</Td>
              <Td>
                <Copiar texto={f.destino} className="text-brand-ink" />
              </Td>
              <Td>
                {f.dueno.fuente ? (
                  <Chip variante="bad">⚠ {f.dueno.fuente}</Chip>
                ) : f.dueno.org && f.dueno.org !== '-' && f.dueno.org !== 'sin PTR' ? (
                  <Chip variante={f.dueno.legit ? 'ok' : 'warn'}>{f.dueno.org}</Chip>
                ) : (
                  <Chip variante="muted">{f.dueno.org || 'sin PTR'}</Chip>
                )}
              </Td>
              <Td className="font-mono">{f.puerto_destino || '—'}</Td>
              <Td className="font-mono uppercase">{f.protocolo || '—'}</Td>
              <Td className="text-right font-mono font-semibold">
                {f.alertas.toLocaleString('es-EC')}
              </Td>
            </tr>
          ))}
        </tbody>
      </Tabla>
    </Tarjeta>
  )
}

/** Pantalla principal «En vivo» con KPIs, línea de tiempo, mapa, tops y sondeo cada 20 s. */
export function EnVivo() {
  const { nodoActivo, puede } = useSesion()
  const queryClient = useQueryClient()
  const [avisoError, setAvisoError] = React.useState<string | null>(null)
  const versionVistaRef = React.useRef<string | null>(null)

  const consultaResumen = useQuery({
    queryKey: ['resumen', nodoActivo],
    queryFn: () => obtenerResumen(nodoActivo || undefined),
  })

  const consultaTop = useQuery({
    queryKey: ['top', nodoActivo],
    queryFn: () => obtenerTop(nodoActivo || undefined),
  })

  const consultaEstado = useQuery({
    queryKey: ['resumen-estado', nodoActivo],
    queryFn: () => obtenerEstadoResumen(nodoActivo || undefined),
    refetchInterval: 20_000,
    refetchIntervalInBackground: false,
  })

  const resumenData = consultaResumen.data
  const versionActual =
    resumenData && !resumenData.pendiente ? resumenData.version : null

  React.useEffect(() => {
    if (versionActual) {
      versionVistaRef.current = versionActual
    }
  }, [versionActual])

  React.useEffect(() => {
    const nuevaV = consultaEstado.data?.v
    if (nuevaV && versionVistaRef.current && nuevaV !== versionVistaRef.current) {
      void queryClient.invalidateQueries({ queryKey: ['resumen', nodoActivo] })
      void queryClient.invalidateQueries({ queryKey: ['top', nodoActivo] })
    }
  }, [consultaEstado.data?.v, nodoActivo, queryClient])

  const mutVentana = useMutation({
    mutationFn: (min: number) => cambiarVentanaResumen(min),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['resumen-estado', nodoActivo] })
      void queryClient.invalidateQueries({ queryKey: ['resumen', nodoActivo] })
    },
    onError: (err) => {
      setAvisoError(err instanceof ErrorApi ? err.mensaje : 'No se pudo cambiar la ventana.')
    },
  })

  const estado = consultaEstado.data ?? (resumenData && !resumenData.pendiente ? resumenData.estado : undefined)
  const ventanaActual = resumenData && !resumenData.pendiente ? resumenData.ventana : (estado?.elegida ?? 1440)
  const mostrandoOtro =
    Boolean(estado?.pendiente) &&
    estado?.generada !== undefined &&
    estado?.elegida !== undefined &&
    estado.generada !== estado.elegida

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex flex-wrap items-center gap-2.5">
            <h2 className="text-[22px] font-extrabold tracking-tight text-ink">
              {resumenData && !resumenData.pendiente ? resumenData.nombre : 'Resumen en vivo'}
            </h2>
            <Chip variante="envivo">
              <Punto tono="bad" late />
              EN VIVO
            </Chip>
            {estado?.pendiente && (
              <Chip variante="warn">
                <Loader2 className="size-3 animate-spin" aria-hidden="true" />
                {mostrandoOtro
                  ? `Generando… (mostrando ${etiquetaVentana(estado.generada!)}) · ${estado.listos ?? 0} de ${estado.total ?? 0}`
                  : 'Generando…'}
              </Chip>
            )}
          </div>
          {resumenData && !resumenData.pendiente && (
            <p className="mt-0.5 text-xs text-ink-2">
              {resumenData.cobertura} · {resumenData.resumen.alertas.toLocaleString('es-EC')} alertas graves · generado{' '}
              {formatearFechaHora(resumenData.generado)}
            </p>
          )}
        </div>

        {puede('ajustes.ventana') && (
          <div className="flex items-center gap-2">
            <label htmlFor="selector-ventana" className="text-xs font-semibold text-ink-2">
              Ventana
            </label>
            <select
              id="selector-ventana"
              aria-label="Ventana de tiempo"
              value={ventanaActual}
              disabled={mutVentana.isPending}
              onChange={(e) => mutVentana.mutate(Number(e.target.value))}
              className="h-9 cursor-pointer rounded-[8px] border border-line bg-surface px-2.5 text-sm font-medium text-ink focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/25 disabled:opacity-50"
            >
              {VENTANAS_OPCIONES.map((v) => (
                <option key={v.min} value={v.min}>
                  {v.etiqueta}
                </option>
              ))}
            </select>
          </div>
        )}
      </div>

      {consultaResumen.isLoading ? (
        <Tarjeta>
          <TarjetaCuerpo className="flex items-center justify-center gap-2 py-12 text-sm text-ink-2">
            <Loader2 className="size-4 animate-spin" aria-hidden="true" />
            Cargando resumen…
          </TarjetaCuerpo>
        </Tarjeta>
      ) : !resumenData || resumenData.pendiente ? (
        <Tarjeta>
          <TarjetaCuerpo>
            <EstadoVacio
              titulo="Generando…"
              descripcion="El resumen de este punto se está calculando. Se actualizará automáticamente en cuanto esté listo."
            />
          </TarjetaCuerpo>
        </Tarjeta>
      ) : (
        <>
          <section
            aria-label="Indicadores principales"
            className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5"
          >
            <Kpi
              valor={resumenData.resumen.alertas.toLocaleString('es-EC')}
              etiqueta="Alertas graves"
              ayuda={`Total de alertas en ${resumenData.cobertura}, excluyendo ruido informativo.`}
            />
            <Kpi
              valor={resumenData.resumen.origenes.toLocaleString('es-EC')}
              etiqueta="IPs origen (atacantes)"
              tono="bad"
              ayuda="IPs de origen distintas que dispararon al menos una alerta en la ventana."
            />
            <Kpi
              valor={resumenData.resumen.destinos.toLocaleString('es-EC')}
              etiqueta="IPs destino (objetivos)"
              tono="warn"
              ayuda="IPs de destino distintas hacia donde se dirigió el tráfico alertado."
            />
            <Kpi
              valor={`${resumenData.resumen.ips_vistas.toLocaleString('es-EC')}${resumenData.resumen.ips_vistas_limite ? '+' : ''}`}
              etiqueta="IPs únicas vistas"
              tono="brand"
              ayuda="Todas las IPs distintas vistas por el sensor en todo el tráfico."
            />
            <Kpi
              valor={resumenData.resumen.puertos.toLocaleString('es-EC')}
              etiqueta="Puertos destino distintos"
              tono="warn"
              ayuda="Puertos de destino distintos que aparecieron en las alertas."
            />
          </section>

          <LineaTiempoSvg
            intervalos={resumenData.resumen.intervalos}
            intervaloS={resumenData.resumen.intervalo_s}
            ventanaMin={resumenData.ventana_min}
            cobertura={resumenData.cobertura}
          />

          <MapaDestinos mapa={resumenData.resumen.mapa} />

          <section aria-label="Gráficas de distribución" className="grid gap-4 lg:grid-cols-2">
            <BarrasHorizontalesSvg
              titulo="Atacantes por puerto"
              datos={resumenData.resumen.atacantes_puerto}
            />
            <BarrasHorizontalesSvg
              titulo="IPs origen (atacantes)"
              datos={resumenData.resumen.origenes_top}
            />
            <BarrasHorizontalesSvg
              titulo="IPs destino (objetivos)"
              datos={resumenData.resumen.destinos_top}
            />
            <BarrasHorizontalesSvg
              titulo="Firmas más frecuentes"
              datos={resumenData.resumen.firmas_top}
            />
          </section>

          <section aria-label="Top 5 de orígenes" className="space-y-3">
            <div>
              <h3 className="text-base font-bold text-ink">Top 5 IPs origen que más peticionan</h3>
              <p className="text-xs text-ink-2">
                Desglose por puerto origen, IP destino, organización y protocolo.
              </p>
            </div>
            {consultaTop.data && !consultaTop.data.pendiente && consultaTop.data.filas.length > 0 ? (
              <div className="space-y-3">
                {consultaTop.data.filas.slice(0, 5).map((origen, i) => (
                  <TarjetaTopOrigen key={origen.identidad} origen={origen} puesto={i + 1} />
                ))}
              </div>
            ) : (
              <Tarjeta>
                <TarjetaCuerpo>
                  <EstadoVacio titulo="Sin orígenes destacados en la ventana" />
                </TarjetaCuerpo>
              </Tarjeta>
            )}
          </section>
        </>
      )}

      <Aviso
        abierto={avisoError !== null}
        onCerrar={() => setAvisoError(null)}
        titulo="No se pudo cambiar la ventana"
        mensaje={avisoError}
        tono="bad"
      />
    </div>
  )
}
