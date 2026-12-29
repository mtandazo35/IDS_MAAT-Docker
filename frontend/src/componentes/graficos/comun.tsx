import * as React from 'react'
import { COLOR_NIVEL, nivelRelativo } from '../../lib/niveles'
import { cn } from '../../lib/utils'

/** Azul: cantidades que no son ataques (tráfico, abonados). Rojo: lo bloqueado. Los ataques van por COLOR_NIVEL. */
export const AZUL = 'var(--ids-brand)'
export const ROJO = '#e34948'

/** Ancho real del contenedor: así los textos y los grosores no cambian con el tamaño de la pantalla. */
export function useAncho(inicial: number): [React.RefObject<HTMLDivElement | null>, number] {
  const ref = React.useRef<HTMLDivElement>(null)
  const [ancho, setAncho] = React.useState(inicial)
  React.useEffect(() => {
    const el = ref.current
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
  return [ref, ancho]
}

/** Barra con las esquinas de arriba redondeadas y la base recta. */
export function trazoBarra(x: number, y: number, w: number, h: number): string {
  const r = Math.min(4, w / 2, h)
  return `M${x} ${y + h}V${y + r}Q${x} ${y} ${x + r} ${y}H${x + w - r}Q${x + w} ${y} ${x + w} ${y + r}V${y + h}Z`
}

/** Número con su barra debajo, para comparar las filas de una tabla de un vistazo; el color es el nivel, como en «En vivo». */
export function BarraValor({
  valor,
  max,
  children,
  className,
}: {
  valor: number
  max: number
  children: React.ReactNode
  className?: string
}) {
  const pct = max > 0 && valor > 0 ? Math.max(3, Math.min(100, (valor / max) * 100)) : 0
  return (
    <span className={cn('mx-auto block w-full max-w-28', className)}>
      <span className="block">{children}</span>
      <span className="mt-1 block h-1.5 overflow-hidden rounded-full bg-line-2" aria-hidden="true">
        <span className="barra-crece block h-full rounded-full" style={{ width: `${pct}%`, backgroundColor: COLOR_NIVEL[nivelRelativo(max > 0 ? valor / max : 0)] }} />
      </span>
    </span>
  )
}
