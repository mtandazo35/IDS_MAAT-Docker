import * as React from 'react'
import { marcasEje } from '../../lib/niveles'
import { trazoBarra, useAncho } from './comun'

export interface PanelGrafico {
  titulo: string
  valores: number[]
  color: string
  tipo: 'barras' | 'linea'
  alto: number
  /** Línea discontinua con el promedio. */
  promedio?: number
  /** Escribe el valor más alto encima de su punto. */
  pico?: boolean
  /** Color propio de una barra (días incompletos). */
  colorDe?: (i: number) => string | undefined
}

const HUECO = 30
const DERECHA = 10
const num = (v: number) => v.toLocaleString('es-EC', { maximumFractionDigits: v >= 100 ? 0 : 1 })

/**
 * Varias medidas de los mismos momentos, una debajo de otra y cada una con su propio eje: dos escalas en el
 * mismo dibujo hacen creer que las líneas se relacionan. El cursor recorre todos los paneles a la vez.
 */
export function GraficaPaneles({
  etiqueta,
  paneles,
  eje,
  detalle,
  marcas,
  sinDatos,
}: {
  /** Qué enseña, para lectores de pantalla. */
  etiqueta: string
  paneles: PanelGrafico[]
  /** Texto del eje horizontal en cada posición. */
  eje: string[]
  detalle: (i: number) => React.ReactNode
  /** Posiciones señaladas con un rombo bajo el primer panel (p. ej. días con cuarentenas). */
  marcas?: Set<number>
  /** Momentos que no se midieron: van sombreados y cortan la línea, porque no son un cero. */
  sinDatos?: (i: number) => boolean
}) {
  const [ref, ancho] = useAncho(900)
  const [activa, setActiva] = React.useState<number | null>(null)
  const n = eje.length

  const guias = paneles.map((p) => marcasEje(Math.max(0, ...p.valores, p.promedio ?? 0), p.alto < 90 ? 2 : 4))
  const izquierda = Math.max(28, ...guias.map((g) => num(g[g.length - 1]).length * 7 + 12))
  const paso = Math.max(1, ancho - izquierda - DERECHA) / Math.max(1, n)
  const centro = (i: number) => izquierda + i * paso + paso / 2
  const anchoBarra = Math.max(1, Math.min(24, paso > 6 ? paso - Math.max(2, paso * 0.25) : paso * 0.8))
  let y0 = 0
  const cajas = paneles.map((p) => {
    const arriba = y0 + HUECO
    y0 = arriba + p.alto + (marcas && y0 === 0 ? 12 : 4)
    return { arriba, base: arriba + p.alto }
  })
  const alto = y0

  const maxEtiquetas = Math.max(2, Math.min(12, Math.floor((ancho - izquierda) / 64)))
  const cada = Math.max(1, Math.ceil(n / maxEtiquetas))

  const alMover = (e: React.MouseEvent<SVGSVGElement>) => {
    const r = e.currentTarget.getBoundingClientRect()
    const i = Math.floor((e.clientX - r.left - izquierda) / paso)
    setActiva(i >= 0 && i < n ? i : null)
  }
  const alTeclear = (e: React.KeyboardEvent) => {
    const salto = e.key === 'ArrowRight' ? 1 : e.key === 'ArrowLeft' ? -1 : 0
    if (e.key === 'Escape') setActiva(null)
    if (!salto) return
    e.preventDefault()
    setActiva((a) => Math.min(n - 1, Math.max(0, a === null ? n - 1 : a + salto)))
  }

  return (
    <div ref={ref} className="relative">
      <svg
        width={ancho}
        height={alto}
        viewBox={`0 0 ${ancho} ${alto}`}
        className="block max-w-full touch-pan-y rounded-[6px] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50"
        role="img"
        aria-label={etiqueta}
        tabIndex={0}
        onMouseMove={alMover}
        onClick={alMover}
        onMouseLeave={() => setActiva(null)}
        onBlur={() => setActiva(null)}
        onKeyDown={alTeclear}
      >
        {eje.map((_, i) =>
          sinDatos?.(i) ? (
            <rect
              key={i}
              data-sin-datos
              x={izquierda + i * paso}
              y={cajas[0].arriba}
              width={paso}
              height={cajas[cajas.length - 1].base - cajas[0].arriba}
              className="fill-ink/[0.04]"
            />
          ) : null,
        )}
        {activa !== null && (
          <rect
            x={izquierda + activa * paso}
            y={cajas[0].arriba}
            width={paso}
            height={cajas[cajas.length - 1].base - cajas[0].arriba}
            className="fill-ink/[0.06]"
          />
        )}
        {paneles.map((p, k) => {
          const { arriba, base } = cajas[k]
          const tope = guias[k][guias[k].length - 1]
          const y = (v: number) => base - ((base - arriba) * v) / tope
          const maximo = Math.max(0, ...p.valores)
          const iPico = maximo > 0 ? p.valores.indexOf(maximo) : -1
          // un tramo de línea por cada racha de momentos medidos
          const tramos: number[][] = []
          if (p.tipo === 'linea')
            p.valores.forEach((_, i) => {
              if (sinDatos?.(i)) return
              const ultimo = tramos[tramos.length - 1]
              if (ultimo && ultimo[ultimo.length - 1] === i - 1) ultimo.push(i)
              else tramos.push([i])
            })
          const punto = (i: number) => `${centro(i)},${y(p.valores[i])}`
          return (
            <g key={p.titulo} data-panel={p.titulo}>
              <text x={0} y={arriba - 16} className="fill-ink-2 text-[11px] font-semibold">
                {p.titulo}
              </text>
              {guias[k].map((g) => (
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
                    {num(g)}
                  </text>
                </g>
              ))}
              {p.tipo === 'barras' ? (
                p.valores.map((v, i) => {
                  if (v <= 0) return null
                  const h = Math.max(2, base - y(v))
                  return (
                    <path
                      key={i}
                      className="tl-bar"
                      d={trazoBarra(centro(i) - anchoBarra / 2, base - h, anchoBarra, h)}
                      fill={p.colorDe?.(i) ?? p.color}
                      fillOpacity={activa !== null && activa !== i ? 0.45 : 1}
                      style={{ animationDelay: `${Math.round((i / n) * 600)}ms` }}
                    />
                  )
                })
              ) : (
                <>
                  {tramos.map((tramo) => (
                    <g key={tramo[0]}>
                      <polygon
                        points={`${centro(tramo[0])},${base} ${tramo.map(punto).join(' ')} ${centro(tramo[tramo.length - 1])},${base}`}
                        fill={p.color}
                        fillOpacity={0.1}
                      />
                      <polyline
                        points={tramo.map(punto).join(' ')}
                        fill="none"
                        pathLength={1}
                        className="trazo"
                        stroke={p.color}
                        strokeWidth={2}
                        strokeLinejoin="round"
                        strokeLinecap="round"
                      />
                    </g>
                  ))}
                  {/* un momento suelto no hace línea: se ve como punto */}
                  {p.valores.map((v, i) =>
                    !sinDatos?.(i) && (i === activa || tramos.some((tr) => tr.length === 1 && tr[0] === i)) ? (
                      <circle
                        key={i}
                        cx={centro(i)}
                        cy={y(v)}
                        r={4}
                        fill={p.color}
                        className="stroke-surface"
                        strokeWidth={2}
                      />
                    ) : null,
                  )}
                </>
              )}
              {p.promedio !== undefined && p.promedio > 0 && (
                <line
                  x1={izquierda}
                  x2={ancho - DERECHA}
                  y1={y(p.promedio)}
                  y2={y(p.promedio)}
                  strokeDasharray="6 4"
                  strokeWidth={1.5}
                  className="stroke-ink-2"
                  data-promedio
                />
              )}
              {p.pico && iPico >= 0 && (
                <text
                  x={Math.min(ancho - 50, Math.max(izquierda + 44, centro(iPico)))}
                  y={y(maximo) - 6}
                  textAnchor="middle"
                  className="fill-ink text-[11px] font-bold tabular-nums"
                >
                  {num(maximo)} · {eje[iPico]}
                </text>
              )}
              {k === 0 &&
                marcas &&
                [...marcas].map((i) => (
                  <path
                    key={i}
                    data-marca
                    d={`M${centro(i)} ${base + 3}l4.5 4.5l-4.5 4.5l-4.5 -4.5Z`}
                    className="fill-ok"
                  />
                ))}
            </g>
          )
        })}
      </svg>
      <div className="relative mt-1 h-4 text-[11px] leading-4 text-ink-2" aria-hidden="true">
        {eje.map((texto, i) => {
          if ((n - 1 - i) % cada !== 0) return null
          const c = centro(i)
          const borde = c > ancho - 24
          return (
            <span
              key={i}
              style={{ left: borde ? ancho : c }}
              className={`absolute top-0 whitespace-nowrap tabular-nums ${borde ? '-translate-x-full' : '-translate-x-1/2'}`}
            >
              {texto}
            </span>
          )
        })}
      </div>
      {activa !== null && (
        <div
          data-prueba="detalle-grafica"
          // al lado del cursor y medio salido por arriba, para tapar lo menos posible de las barras
          style={
            centro(activa) > ancho / 2
              ? { right: ancho - centro(activa) + paso / 2 + 8, top: 4 }
              : { left: centro(activa) + paso / 2 + 8, top: 4 }
          }
          className="pointer-events-none absolute z-10 w-max max-w-60 -translate-y-1/3 space-y-0.5 rounded-[10px] border border-line bg-surface px-3 py-2 text-xs text-ink-2 shadow-[var(--ids-shadow-2)]"
        >
          {detalle(activa)}
        </div>
      )}
    </div>
  )
}
