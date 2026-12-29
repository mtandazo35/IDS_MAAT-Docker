import * as React from 'react'
import { hayMovimiento } from '../../lib/movimiento'

const ENTERO = /^(\d{1,3}(?:\.\d{3})+|\d+)(\+?)$/
const DURA_MS = 650

/** Un número que sube o baja hasta su valor nuevo. Lo que no sea un entero («—», «3,5 %») se pinta tal cual. */
export function NumeroAnimado({ valor }: { valor: string | number }) {
  const texto = String(valor)
  const ref = React.useRef<HTMLSpanElement>(null)
  const anterior = React.useRef(0)

  // escribe directo en la página: contar no vuelve a pintar la pantalla entera
  React.useLayoutEffect(() => {
    const el = ref.current
    const m = ENTERO.exec(texto)
    if (!el || !m) return
    const hasta = Number(m[1].replaceAll('.', ''))
    const desde = anterior.current
    if (desde === hasta || !hayMovimiento()) {
      anterior.current = hasta
      return
    }
    const t0 = performance.now()
    let cuadro = 0
    const paso = (t: number) => {
      const f = Math.min(1, Math.max(0, (t - t0) / DURA_MS))
      if (f >= 1) {
        anterior.current = hasta
        el.textContent = texto
        return
      }
      const n = Math.round(desde + (hasta - desde) * (1 - Math.pow(1 - f, 3)))
      el.textContent = n.toLocaleString('es-EC') + m[2]
      cuadro = requestAnimationFrame(paso)
    }
    cuadro = requestAnimationFrame(paso)
    return () => {
      cancelAnimationFrame(cuadro)
      el.textContent = texto
    }
  }, [texto])

  return <span ref={ref}>{texto}</span>
}
