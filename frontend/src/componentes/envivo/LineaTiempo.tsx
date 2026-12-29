import * as React from 'react'
import { aFecha, formatearHora } from '../../lib/fechas'
import { umbralAnormal } from '../../lib/graficos'
import { marcasEje } from '../../lib/niveles'
import { AZUL, ROJO, trazoBarra } from '../graficos/comun'
import { Tarjeta, TarjetaCabecera, TarjetaCuerpo, TarjetaTitulo } from '../ui/Tarjeta'

const ALTO = 230
const ARRIBA = 24
const ABAJO = 4
const DERECHA = 8

function Dato({ etiqueta, valor, nota }: { etiqueta: string; valor: string; nota?: string }) {
  return (
    <div className="flex items-baseline gap-1.5">
      <dt className="text-xs text-ink-2">{etiqueta}</dt>
      <dd className="text-sm font-bold tabular-nums text-ink">
        {valor}
        {nota && <span className="ml-1 text-xs font-normal text-ink-2">{nota}</span>}
      </dd>
    </div>
  )
}

/** Alertas por intervalo de tiempo: barras con eje, promedio, pico y detalle al pasar el ratón. */
export function LineaTiempo({
  intervalos,
  intervaloS,
  ventanaMin,
  cobertura,
  generado,
}: {
  intervalos: [number, number][]
  intervaloS: number
  ventanaMin: number
  cobertura: string
  generado?: string
}) {
  const wrapRef = React.useRef<HTMLDivElement>(null)
  const [activa, setActiva] = React.useState<number | null>(null)
  // se dibuja en píxeles reales: los textos y el grosor no cambian con el ancho de la pantalla
  const [ancho, setAncho] = React.useState(1120)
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

  const bucket = intervaloS > 0 ? intervaloS : 1800
  const nBarras = Math.max(1, Math.floor((ventanaMin * 60) / bucket))
  const instante = aFecha(generado)
  // la ventana acaba cuando se generó el reporte, no en el último intervalo que tuvo alertas
  const conDatos = intervalos.length > 0 ? intervalos[intervalos.length - 1][0] : 0
  // el intervalo que empieza justo al generar no tiene nada dentro: no se pinta
  const fin = instante ? instante.getTime() : conDatos ? 0 : Date.now()
  const ultimo = Math.max(conDatos, Math.ceil(fin / 1000 / bucket) - 1)
  const inicio = ultimo - (nBarras - 1)
  const valores = React.useMemo(() => {
    const m = new Map(intervalos)
    return Array.from({ length: nBarras }, (_, i) => m.get(inicio + i) ?? 0)
  }, [intervalos, nBarras, inicio])

  // el último intervalo aún no ha terminado: su barra va atenuada y no cuenta para el promedio
  const enCurso = nBarras > 1 && instante !== null && (ultimo + 1) * bucket > instante.getTime() / 1000

  const maximo = Math.max(0, ...valores)
  const total = valores.reduce((s, v) => s + v, 0)
  const cerradas = enCurso ? valores.slice(0, -1) : valores
  const promedio = cerradas.reduce((s, v) => s + v, 0) / cerradas.length
  const pico = maximo > 0 ? valores.indexOf(maximo) : -1

  // rojo solo lo que se sale de lo normal: con el tráfico parejo, antes salía todo en rojo
  const umbral = umbralAnormal(cerradas)
  const colorDe = (v: number) => (umbral !== null && v >= umbral ? ROJO : AZUL)
  const altos = umbral === null ? 0 : valores.filter((v) => v >= umbral).length
  const comparado = (v: number) => {
    if (promedio <= 0) return ''
    const pct = Math.round((v / promedio - 1) * 100)
    return pct === 0 ? 'igual que el promedio' : `${Math.abs(pct)} % ${pct > 0 ? 'más' : 'menos'} que el promedio`
  }

  const guias = marcasEje(maximo)
  const tope = guias[guias.length - 1]
  const izquierda = Math.max(28, tope.toLocaleString('es-EC').length * 7 + 12)
  const base = ALTO - ABAJO
  const y = (v: number) => base - ((base - ARRIBA) * v) / tope
  const paso = Math.max(1, ancho - izquierda - DERECHA) / nBarras
  const anchoBarra = Math.max(1.5, Math.min(36, paso - Math.max(2, paso * 0.22)))
  const centro = (i: number) => izquierda + i * paso + paso / 2
  const hora = (i: number) => formatearHora((inicio + i) * bucket)

  // una hora del eje ocupa ~40 px: como mucho una marca cada 64 px, y nunca más de 12
  const maxMarcas = Math.max(2, Math.min(12, Math.floor((ancho - izquierda) / 64)))
  const cada = Math.max(1, Math.ceil(nBarras / maxMarcas))
  const marcas = valores.map((_, i) => i).filter((i) => (nBarras - 1 - i) % cada === 0)

  const alMover = (e: React.MouseEvent<SVGSVGElement>) => {
    const r = e.currentTarget.getBoundingClientRect()
    const i = Math.floor((e.clientX - r.left - izquierda) / paso)
    setActiva(i >= 0 && i < nBarras ? i : null)
  }

  const yProm = y(promedio)
  const xPico = pico >= 0 ? Math.min(ancho - 46, Math.max(izquierda + 40, centro(pico))) : 0

  return (
    <Tarjeta>
      <TarjetaCabecera>
        <TarjetaTitulo>Ataques por hora y minuto ({cobertura})</TarjetaTitulo>
        <dl className="flex flex-wrap items-baseline gap-x-5 gap-y-1">
          <Dato etiqueta="Total" valor={total.toLocaleString('es-EC')} />
          <Dato
            etiqueta="Promedio"
            valor={Math.round(promedio).toLocaleString('es-EC')}
            nota={`cada ${Math.round(bucket / 60)} min`}
          />
          <Dato
            etiqueta="Pico"
            valor={maximo.toLocaleString('es-EC')}
            nota={pico >= 0 ? `a las ${hora(pico)}` : undefined}
          />
        </dl>
      </TarjetaCabecera>
      <TarjetaCuerpo>
        <div ref={wrapRef} className="relative">
          <svg
            width={ancho}
            height={ALTO}
            viewBox={`0 0 ${ancho} ${ALTO}`}
            className="block max-w-full touch-pan-y"
            role="img"
            aria-label={`Alertas por intervalo de tiempo: ${total.toLocaleString('es-EC')} en total, pico de ${maximo.toLocaleString('es-EC')}${pico >= 0 ? ` a las ${hora(pico)}` : ''}`}
            onMouseMove={alMover}
            onClick={alMover}
            onMouseLeave={() => setActiva(null)}
          >
            {guias.map((g) => (
              <g key={g}>
                <line
                  x1={izquierda}
                  x2={ancho - DERECHA}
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
            {valores.map((v, i) => {
              if (v <= 0) return null
              const h = Math.max(2, base - y(v))
              return (
                <path
                  key={i}
                  className="tl-bar"
                  d={trazoBarra(centro(i) - anchoBarra / 2, base - h, anchoBarra, h)}
                  fill={colorDe(v)}
                  fillOpacity={enCurso && i === nBarras - 1 ? 0.45 : 1}
                  style={{ animationDelay: `${Math.min(i, 40) * 10}ms` }}
                />
              )
            })}
            {promedio > 0 && (
              <line
                x1={izquierda}
                x2={ancho - DERECHA}
                y1={yProm}
                y2={yProm}
                strokeDasharray="5 4"
                strokeWidth={1.5}
                className="stroke-ink-2"
              />
            )}
            {pico >= 0 && (
              <text
                x={xPico}
                y={y(maximo) - 7}
                textAnchor="middle"
                className="fill-ink text-[11px] font-bold tabular-nums"
              >
                {maximo.toLocaleString('es-EC')} · {hora(pico)}
              </text>
            )}
          </svg>
          <div className="relative mt-1.5 h-4 text-[11px] leading-4 text-ink-2" aria-hidden="true" data-eje-horas>
            {marcas.map((i) => {
              const c = centro(i)
              const enBorde = c > ancho - 20
              return (
                <span
                  key={i}
                  style={{ left: enBorde ? ancho : c }}
                  className={`absolute top-0 whitespace-nowrap tabular-nums ${enBorde ? '-translate-x-full' : '-translate-x-1/2'}`}
                >
                  {hora(i)}
                </span>
              )
            })}
          </div>
          {activa !== null && (
            <div
              data-prueba="detalle-barra"
              style={{ left: Math.min(ancho - 84, Math.max(84, centro(activa))), top: 0 }}
              className="pointer-events-none absolute z-10 w-40 -translate-x-1/2 rounded-[10px] border border-line bg-surface px-3 py-2 text-xs text-ink-2 shadow-[var(--ids-shadow-2)]"
            >
              <p className="tabular-nums">
                {hora(activa)} – {hora(activa + 1)}
              </p>
              <p className="flex items-center gap-1.5">
                <span
                  aria-hidden="true"
                  className="size-2 rounded-full"
                  style={{
                    backgroundColor: colorDe(valores[activa]),
                  }}
                />
                <b className="text-sm tabular-nums text-ink">{valores[activa].toLocaleString('es-EC')}</b> alertas
              </p>
              {enCurso && activa === nBarras - 1 ? <p>Intervalo en curso</p> : <p>{comparado(valores[activa])}</p>}
            </div>
          )}
        </div>
        <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-ink-2">
          <span className="inline-flex items-center gap-1.5">
            <span aria-hidden="true" className="size-2.5 rounded-[3px]" style={{ backgroundColor: AZUL }} />
            Dentro de lo normal
          </span>
          {umbral !== null && (
            <span className="inline-flex items-center gap-1.5">
              <span aria-hidden="true" className="size-2.5 rounded-[3px]" style={{ backgroundColor: ROJO }} />
              Fuera de lo normal (desde {Math.ceil(umbral).toLocaleString('es-EC')}):{' '}
              {altos === 0 ? 'ninguno' : altos === 1 ? '1 intervalo' : `${altos} intervalos`}
            </span>
          )}
          <span className="inline-flex items-center gap-1.5">
            <span aria-hidden="true" className="w-4 border-t-2 border-dashed border-ink-2" />
            Promedio
          </span>
          {enCurso && <span>La última barra, más clara, es el intervalo en curso.</span>}
        </div>
      </TarjetaCuerpo>
    </Tarjeta>
  )
}
