import * as React from 'react'

export interface Trayecto {
  iso: string
  desde: [number, number]
  control: [number, number]
  hasta: [number, number]
  color: string
  /** Grosor del arco en píxeles. */
  grosor: number
  /** Segundos que tarda el destello en llegar. */
  dura: number
  /** De 0 a 1: en qué punto del recorrido empieza, para que no salgan todos a la vez. */
  fase: number
}

interface Escena {
  trayectos: Trayecto[]
  origen: [number, number]
  vista: { x: number; y: number; w: number; h: number }
  foco: string
}

/** Fotogramas por segundo: suficiente para que se vea fluido y mucho más barato que los 60-120 de la pantalla. */
const FPS = 24
const COLA = 0.12
const TRAMOS = 7

function pintar(lienzo: HTMLCanvasElement, c: CanvasRenderingContext2D, e: Escena, seg: number) {
  const densidad = Math.min(window.devicePixelRatio || 1, 1.5)
  const ancho = Math.round(lienzo.clientWidth * densidad)
  const alto = Math.round(lienzo.clientHeight * densidad)
  if (lienzo.width !== ancho || lienzo.height !== alto) {
    lienzo.width = ancho
    lienzo.height = alto
  }
  c.clearRect(0, 0, ancho, alto)
  const k = ancho / e.vista.w
  const oscuro = document.documentElement.classList.contains('dark')
  const X = (x: number) => (x - e.vista.x) * k
  const Y = (y: number) => (y - e.vista.y) * k
  const onda = (p: [number, number], f: number, radio: number, color: string, alfa: number) => {
    c.globalAlpha = (1 - f) * alfa
    c.strokeStyle = color
    c.lineWidth = 1.6 * densidad
    c.beginPath()
    c.arc(X(p[0]), Y(p[1]), (radio + f * 13) * densidad, 0, Math.PI * 2)
    c.stroke()
  }
  c.lineCap = 'round'
  for (const t of e.trayectos) {
    const alfa = e.foco && e.foco !== t.iso ? 0.12 : 1
    // el ciclo dura algo más que el viaje: en ese resto se ve la onda de la llegada
    const ciclo = (seg / t.dura + t.fase * 1.3) % 1.3
    const punto = (u: number): [number, number] => {
      const v = Math.min(1, Math.max(0, u))
      const a = (1 - v) * (1 - v)
      const b = 2 * (1 - v) * v
      const d = v * v
      return [
        X(a * t.desde[0] + b * t.control[0] + d * t.hasta[0]),
        Y(a * t.desde[1] + b * t.control[1] + d * t.hasta[1]),
      ]
    }
    if (ciclo < 1 + COLA) {
      for (let i = 0; i < TRAMOS; i++) {
        const [x0, y0] = punto(ciclo - COLA + (COLA * i) / TRAMOS)
        const [x1, y1] = punto(ciclo - COLA + (COLA * (i + 1)) / TRAMOS)
        c.globalAlpha = (alfa * (i + 1)) / TRAMOS
        c.strokeStyle = t.color
        c.lineWidth = (t.grosor + 1.6) * densidad
        c.beginPath()
        c.moveTo(x0, y0)
        c.lineTo(x1, y1)
        c.stroke()
        // sobre fondo oscuro, la punta brilla con un núcleo blanco más fino
        if (oscuro && i >= TRAMOS - 3) {
          c.globalAlpha = (alfa * (i - TRAMOS + 4)) / 3.3
          c.strokeStyle = '#fff'
          c.lineWidth = (t.grosor * 0.5 + 0.6) * densidad
          c.stroke()
        }
      }
    }
    if (ciclo >= 1) onda(t.hasta, (ciclo - 1) / 0.3, t.grosor + 2, t.color, alfa)
  }
  onda(e.origen, (seg % 2.4) / 2.4, 3, oscuro ? '#fff' : '#0f1720', 0.8)
  c.globalAlpha = 1
}

/**
 * Lo que se mueve en el mapa, en una capa aparte: así los países no se vuelven a dibujar en cada fotograma.
 * Se para sola cuando el mapa no está a la vista o la pestaña está oculta.
 */
export function CapaMovimiento(escena: Escena) {
  const lienzoRef = React.useRef<HTMLCanvasElement>(null)
  const escenaRef = React.useRef(escena)
  React.useEffect(() => {
    escenaRef.current = escena
  })

  React.useEffect(() => {
    const lienzo = lienzoRef.current
    const c = lienzo?.getContext('2d')
    if (!lienzo || !c || typeof IntersectionObserver === 'undefined') return
    let aLaVista = false
    let espera = 0
    let cuadro = 0
    const parar = () => {
      window.clearTimeout(espera)
      cancelAnimationFrame(cuadro)
    }
    const seguir = () => {
      parar()
      if (!aLaVista || document.hidden) return
      cuadro = requestAnimationFrame((t) => {
        pintar(lienzo, c, escenaRef.current, t / 1000)
        espera = window.setTimeout(seguir, 1000 / FPS - 8)
      })
    }
    const io = new IntersectionObserver((entradas) => {
      aLaVista = entradas[entradas.length - 1].isIntersecting
      seguir()
    })
    io.observe(lienzo)
    document.addEventListener('visibilitychange', seguir)
    return () => {
      parar()
      io.disconnect()
      document.removeEventListener('visibilitychange', seguir)
    }
  }, [])

  return (
    <canvas
      ref={lienzoRef}
      aria-hidden="true"
      data-prueba="mapa-movimiento"
      className="capa-mapa pointer-events-none absolute inset-0 size-full"
    />
  )
}
