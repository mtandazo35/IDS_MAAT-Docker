import * as React from 'react'
import { feature } from 'topojson-client'
import { Minus, Pause, Play, Plus, RotateCcw, X } from 'lucide-react'
import type { MapaResumen } from '../../api/resumen'
import { COLOR_NIVEL, cortesMapa, nivelMapa, type Nivel } from '../../lib/niveles'
import { useMovimiento } from '../../lib/movimiento'
import { useAncho } from '../graficos/comun'
import { Boton } from '../ui/Boton'
import { Tarjeta, TarjetaCabecera, TarjetaCuerpo, TarjetaTitulo } from '../ui/Tarjeta'

const NUM2ISO: Record<number, string> = {
  4: 'AF', 8: 'AL', 10: 'AQ', 12: 'DZ', 24: 'AO', 31: 'AZ', 32: 'AR', 36: 'AU', 40: 'AT', 44: 'BS',
  50: 'BD', 51: 'AM', 56: 'BE', 64: 'BT', 68: 'BO', 70: 'BA', 72: 'BW', 76: 'BR', 84: 'BZ', 90: 'SB',
  96: 'BN', 100: 'BG', 104: 'MM', 108: 'BI', 112: 'BY', 116: 'KH', 120: 'CM', 124: 'CA', 140: 'CF',
  144: 'LK', 148: 'TD', 152: 'CL', 156: 'CN', 158: 'TW', 170: 'CO', 178: 'CG', 180: 'CD', 188: 'CR',
  191: 'HR', 192: 'CU', 196: 'CY', 203: 'CZ', 204: 'BJ', 208: 'DK', 214: 'DO', 218: 'EC', 222: 'SV',
  226: 'GQ', 231: 'ET', 232: 'ER', 233: 'EE', 238: 'FK', 242: 'FJ', 246: 'FI', 250: 'FR', 260: 'TF',
  262: 'DJ', 266: 'GA', 268: 'GE', 270: 'GM', 275: 'PS', 276: 'DE', 288: 'GH', 300: 'GR', 304: 'GL',
  320: 'GT', 324: 'GN', 328: 'GY', 332: 'HT', 340: 'HN', 348: 'HU', 352: 'IS', 356: 'IN', 360: 'ID',
  364: 'IR', 368: 'IQ', 372: 'IE', 376: 'IL', 380: 'IT', 384: 'CI', 388: 'JM', 392: 'JP', 398: 'KZ',
  400: 'JO', 404: 'KE', 408: 'KP', 410: 'KR', 414: 'KW', 417: 'KG', 418: 'LA', 422: 'LB', 426: 'LS',
  428: 'LV', 430: 'LR', 434: 'LY', 440: 'LT', 442: 'LU', 450: 'MG', 454: 'MW', 458: 'MY', 466: 'ML',
  478: 'MR', 484: 'MX', 496: 'MN', 498: 'MD', 499: 'ME', 504: 'MA', 508: 'MZ', 512: 'OM', 516: 'NA',
  524: 'NP', 528: 'NL', 540: 'NC', 548: 'VU', 554: 'NZ', 558: 'NI', 562: 'NE', 566: 'NG', 578: 'NO',
  586: 'PK', 591: 'PA', 598: 'PG', 600: 'PY', 604: 'PE', 608: 'PH', 616: 'PL', 620: 'PT', 624: 'GW',
  626: 'TL', 630: 'PR', 634: 'QA', 642: 'RO', 643: 'RU', 646: 'RW', 682: 'SA', 686: 'SN', 688: 'RS',
  694: 'SL', 703: 'SK', 704: 'VN', 705: 'SI', 706: 'SO', 710: 'ZA', 716: 'ZW', 724: 'ES', 728: 'SS',
  729: 'SD', 732: 'EH', 740: 'SR', 748: 'SZ', 752: 'SE', 756: 'CH', 760: 'SY', 762: 'TJ', 764: 'TH',
  768: 'TG', 780: 'TT', 784: 'AE', 788: 'TN', 792: 'TR', 795: 'TM', 800: 'UG', 804: 'UA', 807: 'MK',
  818: 'EG', 826: 'GB', 834: 'TZ', 840: 'US', 854: 'BF', 858: 'UY', 860: 'UZ', 862: 'VE', 887: 'YE',
  894: 'ZM',
}

const NOMBRES_ES: Record<string, string> = {
  AF: 'Afganistán', AR: 'Argentina', AU: 'Australia', AT: 'Austria', BD: 'Bangladesh', BE: 'Bélgica',
  BO: 'Bolivia', BR: 'Brasil', BG: 'Bulgaria', CA: 'Canadá', CL: 'Chile', CN: 'China', CO: 'Colombia',
  CR: 'Costa Rica', CU: 'Cuba', CZ: 'Chequia', DK: 'Dinamarca', DO: 'Rep. Dominicana', EC: 'Ecuador',
  EG: 'Egipto', SV: 'El Salvador', FI: 'Finlandia', FR: 'Francia', DE: 'Alemania', GR: 'Grecia',
  GT: 'Guatemala', HN: 'Honduras', HU: 'Hungría', IN: 'India', ID: 'Indonesia', IR: 'Irán', IQ: 'Irak',
  IE: 'Irlanda', IL: 'Israel', IT: 'Italia', JP: 'Japón', KZ: 'Kazajistán', KE: 'Kenia',
  KR: 'Corea del Sur', KP: 'Corea del Norte', MX: 'México', MA: 'Marruecos', NL: 'Países Bajos',
  NZ: 'Nueva Zelanda', NI: 'Nicaragua', NG: 'Nigeria', NO: 'Noruega', PK: 'Pakistán', PA: 'Panamá',
  PY: 'Paraguay', PE: 'Perú', PH: 'Filipinas', PL: 'Polonia', PT: 'Portugal', RO: 'Rumania',
  RU: 'Rusia', SA: 'Arabia Saudita', RS: 'Serbia', SG: 'Singapur', ZA: 'Sudáfrica', ES: 'España',
  SE: 'Suecia', CH: 'Suiza', SY: 'Siria', TW: 'Taiwán', TH: 'Tailandia', TR: 'Turquía',
  UA: 'Ucrania', AE: 'Emiratos Árabes', GB: 'Reino Unido', US: 'Estados Unidos', UY: 'Uruguay',
  UZ: 'Uzbekistán', VE: 'Venezuela', VN: 'Vietnam', HK: 'Hong Kong', BY: 'Bielorrusia',
  MD: 'Moldavia', BZ: 'Belice',
}

const ANCHO = 1000
const ALTO = 500
const VB0 = { x: 0, y: 20, w: 1000, h: 392 }

const CLAVE_VISTA = 'mapa-destinos:vista'
const CLAVE_QUIETO = 'ids-mapa-quieto'
/** Cuántos arcos llevan destello: con cientos de países el mapa sería ruido y cargaría el equipo. */
const MAX_COMETAS = 30
/** Segundos que tarda el destello: donde más atacan, va más rápido. */
const DURA_NIVEL: Record<Nivel, number> = { alto: 2.2, medio: 3.4, bajo: 5 }

type Vista = { x: number; y: number; w: number; h: number }

/** La vista guardada en esta pestaña (sessionStorage): otra pestaña o una sesión nueva empiezan limpias. */
function leerVista(): { v: Vista; s: string } | null {
  try {
    const g = JSON.parse(sessionStorage.getItem(CLAVE_VISTA) || 'null') as {
      v?: Partial<Vista>
      s?: unknown
    } | null
    const v = g?.v
    if (!v || ![v.x, v.y, v.w, v.h].every((n) => typeof n === 'number' && Number.isFinite(n)) || !v.w || !v.h) {
      return null
    }
    return { v: v as Vista, s: typeof g?.s === 'string' ? g.s : '' }
  } catch {
    return null
  }
}

function proyectar(lon: number, lat: number): [number, number] {
  return [(lon + 180) * (ANCHO / 360), (90 - lat) * (ALTO / 180)]
}

type Anillo = number[][]
type Geometria =
  | { type: 'Polygon'; coordinates: Anillo[] }
  | { type: 'MultiPolygon'; coordinates: Anillo[][] }

/**
 * Quita el salto de ±180° de un anillo que cruza el antimeridiano (Rusia, Fiyi): sus longitudes siguen de
 * largo (181°, 182°…) en vez de cruzar el mapa entero en una franja. La Antártida rodea el polo: se queda igual.
 */
export function desenrollar(anillo: Anillo): Anillo {
  if (anillo.some((p) => p[1] < -85)) return anillo
  let giro = 0
  const salida = anillo.map((p, i) => {
    if (i > 0) {
      const salto = p[0] - anillo[i - 1][0]
      if (salto > 180) giro -= 360
      else if (salto < -180) giro += 360
    }
    return [p[0] + giro, p[1]]
  })
  // se deja en el lado donde está la mayor parte del anillo
  const media = salida.reduce((s, p) => s + p[0], 0) / (salida.length || 1)
  const ajuste = media > 180 ? -360 : media < -180 ? 360 : 0
  return ajuste ? salida.map(([lon, lat]) => [lon + ajuste, lat]) : salida
}

function trazoAnillo(anillo: Anillo): string {
  const puntos = desenrollar(anillo).map(([lon, lat], i) => {
    const [px, py] = proyectar(lon, lat)
    return `${i === 0 ? 'M' : 'L'}${px.toFixed(1)} ${py.toFixed(1)}`
  })
  return `${puntos.join('')}Z`
}

function trazoGeometria(g: Geometria | null | undefined): string {
  if (!g) return ''
  if (g.type === 'Polygon') {
    return g.coordinates.map(trazoAnillo).join('')
  }
  return g.coordinates.map((pl) => pl.map(trazoAnillo).join('')).join('')
}

function anilloPrincipal(g: Geometria | null | undefined): Anillo | null {
  if (!g) return null
  let mejor: Anillo | null = null
  const revisar = (a: Anillo) => {
    if (!mejor || a.length > mejor.length) mejor = a
  }
  if (g.type === 'Polygon') g.coordinates.forEach(revisar)
  else g.coordinates.forEach((pl) => pl.forEach(revisar))
  return mejor && desenrollar(mejor)
}

interface BBox {
  x: number
  y: number
  w: number
  h: number
}

function calcularBBox(g: Geometria | null | undefined): BBox | null {
  const mejor = anilloPrincipal(g)
  if (!mejor) return null
  let x0 = Infinity
  let y0 = Infinity
  let x1 = -Infinity
  let y1 = -Infinity
  for (const pt of mejor) {
    const [px, py] = proyectar(pt[0], pt[1])
    if (px < x0) x0 = px
    if (px > x1) x1 = px
    if (py < y0) y0 = py
    if (py > y1) y1 = py
  }
  return { x: x0, y: y0, w: Math.max(x1 - x0, 4), h: Math.max(y1 - y0, 4) }
}

function calcularCentroide(g: Geometria | null | undefined): [number, number] | null {
  const mejor = anilloPrincipal(g)
  if (!mejor || mejor.length === 0) return null
  let sx = 0
  let sy = 0
  for (const pt of mejor) {
    const [px, py] = proyectar(pt[0], pt[1])
    sx += px
    sy += py
  }
  return [sx / mejor.length, sy / mejor.length]
}

interface PaisSvg {
  iso: string
  nombre: string
  d: string
  bbox: BBox | null
  centroide: [number, number] | null
}

type TopoArchivo = Parameters<typeof feature>[0] & {
  objects: {
    countries: Parameters<typeof feature>[1]
  }
}

interface FeaturePais {
  id?: string | number
  properties?: { name?: string }
  geometry?: Geometria
}

export interface PropsMapaDestinos {
  mapa: MapaResumen
}

/** La vista tras acercar o alejar alrededor de un punto del mapa (el centro si no se da). */
function zoomar(v: Vista, factor: number, px?: number, py?: number): Vista {
  const ar = VB0.w / VB0.h
  let nw = v.w * factor
  let nh = v.h * factor
  if (nw > VB0.w) {
    nw = VB0.w
    nh = VB0.h
  }
  if (nw < 60) {
    nw = 60
    nh = nw / ar
  }
  const cx = px ?? v.x + v.w / 2
  const cy = py ?? v.y + v.h / 2
  return { x: cx - (cx - v.x) * (nw / v.w), y: cy - (cy - v.y) * (nh / v.h), w: nw, h: nh }
}

/** Mapa mundial coropleta de destinos con zoom, detalle al pasar el ratón y ranking top. */
export function MapaDestinos({ mapa }: PropsMapaDestinos) {
  const [paisesSvg, setPaisesSvg] = React.useState<PaisSvg[]>([])
  const [errorMapa, setErrorMapa] = React.useState(false)
  // la vista (zoom, desplazamiento y país abierto) se repone al recargar: se guarda por pestaña
  const [vistaGuardada] = React.useState(leerVista)
  const [vb, setVb] = React.useState(vistaGuardada?.v ?? VB0)
  const [seleccionado, setSeleccionado] = React.useState<string>(vistaGuardada?.s ?? '')
  const [hover, setHover] = React.useState<{ iso: string; x: number; y: number } | null>(null)
  const [contenedorRef, anchoMapa] = useAncho(1000)
  const [resaltado, setResaltado] = React.useState('')
  const conMovimiento = useMovimiento()
  const [quieto, setQuieto] = React.useState(() => localStorage.getItem(CLAVE_QUIETO) === '1')
  const animado = conMovimiento && !quieto
  const vueloRef = React.useRef(0)
  const svgRef = React.useRef<SVGSVGElement>(null)
  const arrastreRef = React.useRef<{ x: number; y: number; vx: number; vy: number } | null>(null)
  const movidoRef = React.useRef(false)

  React.useEffect(() => {
    const t = window.setTimeout(() => {
      try {
        sessionStorage.setItem(CLAVE_VISTA, JSON.stringify({ v: vb, s: seleccionado }))
      } catch {
        // sin sessionStorage (modo privado estricto): la vista no se recuerda
      }
    }, 300)
    return () => window.clearTimeout(t)
  }, [vb, seleccionado])

  const zoomEn = React.useCallback((factor: number, px?: number, py?: number) => {
    cancelAnimationFrame(vueloRef.current)
    setVb((v) => zoomar(v, factor, px, py))
  }, [])

  // la cámara viaja hasta la vista nueva en vez de saltar
  const volarA = (destino: Vista) => {
    cancelAnimationFrame(vueloRef.current)
    if (!conMovimiento) {
      setVb(destino)
      return
    }
    const desde = vb
    const t0 = performance.now()
    const paso = (t: number) => {
      const f = Math.min(1, Math.max(0, (t - t0) / 550))
      const k = 1 - Math.pow(1 - f, 3)
      const entre = (a: number, b: number) => a + (b - a) * k
      setVb({
        x: entre(desde.x, destino.x),
        y: entre(desde.y, destino.y),
        w: entre(desde.w, destino.w),
        h: entre(desde.h, destino.h),
      })
      if (f < 1) vueloRef.current = requestAnimationFrame(paso)
    }
    vueloRef.current = requestAnimationFrame(paso)
  }
  React.useEffect(() => () => cancelAnimationFrame(vueloRef.current), [])

  // arrastrar para mover y Ctrl (o Cmd) + rueda para el zoom, como el mapa del panel anterior
  React.useEffect(() => {
    const svg = svgRef.current
    if (!svg) return
    const alMover = (e: { clientX: number; clientY: number }) => {
      const a = arrastreRef.current
      if (!a) return
      const dx = e.clientX - a.x
      const dy = e.clientY - a.y
      if (!movidoRef.current && Math.abs(dx) <= 3 && Math.abs(dy) <= 3) return
      movidoRef.current = true
      cancelAnimationFrame(vueloRef.current)
      setHover(null)
      const r = svg.getBoundingClientRect()
      if (!r.width || !r.height) return
      setVb((v) => ({ ...v, x: a.vx - (dx / r.width) * v.w, y: a.vy - (dy / r.height) * v.h }))
    }
    const alSoltar = () => {
      arrastreRef.current = null
    }
    const alRodar = (e: WheelEvent) => {
      if (!(e.ctrlKey || e.metaKey)) return
      e.preventDefault()
      const r = svg.getBoundingClientRect()
      const base = r.width && r.height ? svg.viewBox?.baseVal : undefined
      const px = base ? base.x + ((e.clientX - r.left) / r.width) * base.width : undefined
      const py = base ? base.y + ((e.clientY - r.top) / r.height) * base.height : undefined
      zoomEn(e.deltaY < 0 ? 0.82 : 1.22, px, py)
    }
    window.addEventListener('mousemove', alMover)
    window.addEventListener('mouseup', alSoltar)
    // con el dedo: el desplazamiento vertical lo sigue haciendo la página (touch-action: pan-y)
    const alTocar = (e: TouchEvent) => {
      if (e.touches.length === 1) alMover(e.touches[0])
    }
    window.addEventListener('touchmove', alTocar, { passive: true })
    window.addEventListener('touchend', alSoltar)
    window.addEventListener('touchcancel', alSoltar)
    svg.addEventListener('wheel', alRodar, { passive: false })
    return () => {
      window.removeEventListener('mousemove', alMover)
      window.removeEventListener('mouseup', alSoltar)
      window.removeEventListener('touchmove', alTocar)
      window.removeEventListener('touchend', alSoltar)
      window.removeEventListener('touchcancel', alSoltar)
      svg.removeEventListener('wheel', alRodar)
    }
  }, [zoomEn, errorMapa])

  React.useEffect(() => {
    let cancelado = false
    fetch(`${import.meta.env.BASE_URL}mapa/countries-110m.json`)
      .then((r) => {
        if (!r.ok) throw new Error('Error al cargar el mapa')
        return r.json() as Promise<TopoArchivo>
      })
      .then((topo) => {
        if (cancelado) return
        const geo = feature(topo, topo.objects.countries) as unknown as {
          features?: FeaturePais[]
        }
        const lista: PaisSvg[] = (geo.features ?? []).map((ft) => {
          const numId = Number(ft.id)
          const propName = ft.properties?.name || ''
          let iso = NUM2ISO[numId] || ''
          if (!iso && propName === 'Kosovo') iso = 'XK'
          const nombre = (iso && NOMBRES_ES[iso]) || propName || iso || '?'
          return {
            iso,
            nombre,
            d: trazoGeometria(ft.geometry),
            bbox: calcularBBox(ft.geometry),
            centroide: calcularCentroide(ft.geometry),
          }
        })
        setPaisesSvg(lista)
      })
      .catch(() => {
        if (!cancelado) setErrorMapa(true)
      })
    return () => {
      cancelado = true
    }
  }, [])

  const nombresMapa = React.useMemo(() => {
    const m: Record<string, string> = { ...NOMBRES_ES }
    for (const p of paisesSvg) {
      if (p.iso && !m[p.iso]) m[p.iso] = p.nombre
    }
    return m
  }, [paisesSvg])

  const datos = mapa.paises
  const maxAlertas = React.useMemo(() => {
    let mx = 0
    for (const k of Object.keys(datos)) {
      if (datos[k] > mx) mx = datos[k]
    }
    return mx || 1
  }, [datos])

  const cortes = React.useMemo(() => cortesMapa(maxAlertas), [maxAlertas])
  const nivelDe = (n: number) => nivelMapa(n, cortes)
  const cuantos: Record<Nivel, number> = { bajo: 0, medio: 0, alto: 0 }
  for (const n of Object.values(datos)) if (n > 0) cuantos[nivelDe(n)] += 1
  const num = (n: number) => n.toLocaleString('es-EC')
  const leyenda: { nivel: Nivel; texto: string; rango: string }[] = [
    { nivel: 'alto', texto: 'Muchos ataques', rango: `${num(cortes.alto)} o más` },
    { nivel: 'medio', texto: 'Medios', rango: `${num(cortes.medio)} a ${num(cortes.alto - 1)}` },
    { nivel: 'bajo', texto: 'Pocos', rango: `1 a ${num(cortes.medio - 1)}` },
  ]

  const home = proyectar(mapa.origen[0], mapa.origen[1])

  const topPaises = React.useMemo(
    () =>
      Object.entries(datos)
        .sort((a, b) => b[1] - a[1])
        .slice(0, 10),
    [datos],
  )

  const totalPaises = Object.keys(datos).length
  // Issue #17: los DNS públicos anycast no tienen país físico; van en su propia lista, sin arco
  const anycast = mapa.anycast && mapa.anycast.total > 0 ? mapa.anycast : null
  const alertasPaises = mapa.total - (anycast?.total ?? 0)

  const encuadrarPais = (iso: string) => {
    setSeleccionado(iso)
    const pais = paisesSvg.find((p) => p.iso === iso)
    if (!pais?.bbox) return
    const b = pais.bbox
    const pad = Math.max(b.w, b.h) * 0.3 + 8
    let w = b.w + pad * 2
    let h = b.h + pad * 2
    const ar = VB0.w / VB0.h
    if (w / h < ar) w = h * ar
    else h = w / ar
    if (w < 60) {
      w = 60
      h = w / ar
    }
    volarA({
      x: b.x + b.w / 2 - w / 2,
      y: b.y + b.h / 2 - h / 2,
      w,
      h,
    })
  }

  const hacerZoom = (factor: number) => volarA(zoomar(vb, factor))

  const restablecer = () => {
    setSeleccionado('')
    volarA(VB0)
  }

  const alternarMovimiento = () => {
    const nuevo = !quieto
    setQuieto(nuevo)
    localStorage.setItem(CLAVE_QUIETO, nuevo ? '1' : '0')
  }

  // unidades del mapa que mide un píxel: así los trazos no engordan al acercar ni desaparecen en el teléfono
  const px = vb.w / anchoMapa
  // de menos a más: los rojos quedan encima
  const arcos = paisesSvg
    .filter((p) => p.iso && datos[p.iso] > 0 && p.centroide)
    .sort((a, b) => datos[a.iso] - datos[b.iso])
  // al señalar un país (en el mapa o en la lista) se apagan los demás arcos
  const senalado = hover?.iso || resaltado
  const foco = senalado && datos[senalado] > 0 ? senalado : ''

  const detalleActivo = seleccionado ? mapa.detalle[seleccionado] : undefined
  const detalleHover = hover ? mapa.detalle[hover.iso] : undefined

  return (
    <Tarjeta>
      <TarjetaCabecera>
        <div>
          <TarjetaTitulo>A dónde atacan tus CPEs (destino por país)</TarjetaTitulo>
          <p className="mt-0.5 text-xs text-ink-2">
            Rojo donde van más ataques, naranja los medios y verde los pocos. Pasa el ratón para ver el detalle, haz clic para acercar, arrastra
            para mover y usa Ctrl + rueda para el zoom.
          </p>
        </div>
      </TarjetaCabecera>
      <TarjetaCuerpo className="space-y-4">
        {errorMapa ? (
          <div className="rounded-[10px] border border-dashed border-line bg-surface-2 p-4 text-sm text-ink-2">
            No se pudo cargar la cartografía del mapa.
          </div>
        ) : (
          <div
            ref={contenedorRef}
            className="relative overflow-hidden rounded-[12px] border border-line bg-[#f7f9fc] dark:bg-[#0b1322]"
          >
            <div className="absolute right-2.5 top-2.5 z-10 flex gap-1.5">
              <Boton
                variante="contorno"
                tamano="sm"
                onClick={() => hacerZoom(0.7)}
                aria-label="Acercar mapa"
                title="Acercar"
                className="h-7 w-7 p-0"
              >
                <Plus className="size-3.5" />
              </Boton>
              <Boton
                variante="contorno"
                tamano="sm"
                onClick={() => hacerZoom(1.43)}
                aria-label="Alejar mapa"
                title="Alejar"
                className="h-7 w-7 p-0"
              >
                <Minus className="size-3.5" />
              </Boton>
              {conMovimiento && totalPaises > 0 && (
                <Boton
                  variante="contorno"
                  tamano="sm"
                  onClick={alternarMovimiento}
                  aria-label={quieto ? 'Animar el mapa' : 'Parar la animación del mapa'}
                  title={quieto ? 'Animar' : 'Parar la animación'}
                  className="h-7 w-7 p-0"
                >
                  {quieto ? <Play className="size-3.5" /> : <Pause className="size-3.5" />}
                </Boton>
              )}
              <Boton
                variante="contorno"
                tamano="sm"
                onClick={restablecer}
                title="Volver al mundo entero"
                className="h-7 px-2.5 text-xs"
              >
                <RotateCcw className="size-3" />
                <span className="sr-only sm:not-sr-only">Vista completa</span>
              </Boton>
            </div>

            <svg
              ref={svgRef}
              viewBox={`${vb.x.toFixed(1)} ${vb.y.toFixed(1)} ${vb.w.toFixed(1)} ${vb.h.toFixed(1)}`}
              preserveAspectRatio="xMidYMid meet"
              role="img"
              aria-label="Mapa de destinos por país"
              className="block h-auto w-full cursor-grab select-none [touch-action:pan-y_pinch-zoom] active:cursor-grabbing"
              onMouseLeave={() => setHover(null)}
              onMouseDown={(e) => {
                if (e.button !== 0) return
                arrastreRef.current = { x: e.clientX, y: e.clientY, vx: vb.x, vy: vb.y }
                movidoRef.current = false
              }}
              onTouchStart={(e) => {
                if (e.touches.length !== 1) {
                  arrastreRef.current = null
                  return
                }
                const t = e.touches[0]
                arrastreRef.current = { x: t.clientX, y: t.clientY, vx: vb.x, vy: vb.y }
                movidoRef.current = false
              }}
            >
              {paisesSvg.map((pais, idx) => {
                const count = pais.iso ? datos[pais.iso] || 0 : 0
                const fill = count > 0 ? COLOR_NIVEL[nivelDe(count)] : undefined
                return (
                  <path
                    key={`${pais.iso || 'x'}-${idx}`}
                    d={pais.d}
                    data-iso={pais.iso}
                    fill={fill}
                    className={
                      count > 0
                        ? 'cursor-pointer stroke-white/80 transition-opacity hover:opacity-85 dark:stroke-slate-900'
                        : 'fill-[#e4e9f0] stroke-white/80 dark:fill-[#1c283d] dark:stroke-slate-900'
                    }
                    strokeWidth={0.45}
                    vectorEffect="non-scaling-stroke"
                    onMouseMove={(e) => {
                      if (arrastreRef.current && movidoRef.current) return
                      if (!pais.iso || !contenedorRef.current) return
                      const rect = contenedorRef.current.getBoundingClientRect()
                      setHover({
                        iso: pais.iso,
                        x: Math.min(rect.width - 250, Math.max(8, e.clientX - rect.left + 14)),
                        y: Math.min(rect.height - 160, Math.max(8, e.clientY - rect.top + 14)),
                      })
                    }}
                    onClick={() => {
                      // soltar tras arrastrar no es un clic: no acerca ni cierra
                      if (movidoRef.current) {
                        movidoRef.current = false
                        return
                      }
                      if (pais.iso) encuadrarPais(pais.iso)
                      else restablecer()
                    }}
                  >
                    <title>
                      {pais.nombre}
                      {count > 0 ? `: ${count.toLocaleString('es-EC')} alertas` : ''}
                    </title>
                  </path>
                )
              })}

              {/* Contorno del país abierto, encima de los demás para que los vecinos no lo tapen */}
              {paisesSvg
                .filter((p) => p.iso && p.iso === seleccionado)
                .map((p, i) => (
                  <path
                    key={`sel-${i}`}
                    data-prueba="pais-seleccionado"
                    d={p.d}
                    fill="none"
                    className="pointer-events-none stroke-ink"
                    strokeWidth={1.4}
                    vectorEffect="non-scaling-stroke"
                  />
                ))}

              {/* Arcos desde el origen hacia los países con alertas */}
              {arcos.map((p, i) => {
                const ce = p.centroide!
                const dx = ce[0] - home[0]
                const dy = ce[1] - home[1]
                const midX = (home[0] + ce[0]) / 2 - dy * 0.18
                const midY = (home[1] + ce[1]) / 2 + dx * 0.18
                const d = `M${home[0].toFixed(1)} ${home[1].toFixed(1)} Q${midX.toFixed(1)} ${midY.toFixed(1)} ${ce[0].toFixed(1)} ${ce[1].toFixed(1)}`
                const nivel = nivelDe(datos[p.iso])
                const color = COLOR_NIVEL[nivel]
                const w = nivel === 'alto' ? 2 : nivel === 'medio' ? 1.4 : 0.9
                const r = (nivel === 'alto' ? 4 : nivel === 'medio' ? 3 : 2.2) * px
                const dura = DURA_NIVEL[nivel]
                // repartidos (proporción áurea) para que no salgan todos a la vez
                const espera = 1 + ((i * 0.618) % 1) * dura
                const conCometa = animado && arcos.length - i <= MAX_COMETAS
                const ritmo = (desfase: number) =>
                  ({ '--dura': `${dura}s`, '--espera': `${(espera + desfase).toFixed(2)}s` }) as React.CSSProperties
                return (
                  <g
                    key={`arco-${p.iso}`}
                    data-arco={p.iso}
                    className="pointer-events-none transition-opacity duration-200"
                    opacity={foco && foco !== p.iso ? 0.12 : 1}
                  >
                    <path
                      d={d}
                      fill="none"
                      pathLength={1}
                      className="trazo"
                      stroke={color}
                      strokeOpacity={nivel === 'bajo' ? 0.4 : 0.5}
                      strokeWidth={(foco === p.iso ? w + 1 : w) * px}
                    />
                    {conCometa && (
                      <>
                        <path
                          d={d}
                          fill="none"
                          pathLength={100}
                          className="cometa"
                          style={ritmo(0)}
                          stroke={color}
                          strokeWidth={(w + 2) * px}
                          strokeLinecap="round"
                        />
                        <path
                          d={d}
                          fill="none"
                          pathLength={100}
                          className="cometa hidden stroke-white dark:inline"
                          style={ritmo(0)}
                          strokeOpacity={0.85}
                          strokeWidth={w * 0.7 * px}
                          strokeLinecap="round"
                        />
                        {/* la onda sale cuando llega el destello */}
                        <circle
                          cx={ce[0]}
                          cy={ce[1]}
                          r={r}
                          className="onda"
                          style={ritmo(dura * 0.92)}
                          fill="none"
                          stroke={color}
                          strokeWidth={1.5 * px}
                        />
                      </>
                    )}
                    <circle
                      cx={ce[0]}
                      cy={ce[1]}
                      r={r}
                      fill={color}
                      className="stroke-white dark:stroke-slate-900"
                      strokeWidth={1.2 * px}
                    />
                  </g>
                )
              })}

              {totalPaises > 0 && animado && (
                <circle
                  cx={home[0]}
                  cy={home[1]}
                  r={3.5 * px}
                  className="onda pointer-events-none fill-ink dark:fill-white"
                  style={{ '--dura': '2.4s' } as React.CSSProperties}
                />
              )}
              {totalPaises > 0 && (
                <circle
                  cx={home[0]}
                  cy={home[1]}
                  r={3.5 * px}
                  className="pointer-events-none fill-ink dark:fill-white"
                />
              )}
            </svg>

            {hover && (
              <div
                style={{ left: hover.x, top: hover.y }}
                className="pointer-events-none absolute z-20 w-[240px] rounded-[10px] border border-line bg-surface p-2.5 text-xs text-ink shadow-[var(--ids-shadow-2)]"
              >
                <div className="flex items-center gap-1.5 font-bold">
                  <span className="rounded bg-surface-2 px-1.5 py-0.5 font-mono text-[11px] text-ink-2">
                    {hover.iso}
                  </span>
                  <span>{nombresMapa[hover.iso] || hover.iso}</span>
                </div>
                <p className="mt-1 text-ink-2">
                  {datos[hover.iso]
                    ? `${datos[hover.iso].toLocaleString('es-EC')} alertas salientes`
                    : 'Sin alertas en la ventana'}
                </p>
                {detalleHover && detalleHover.ips.length > 0 && (
                  <div className="mt-2 border-t border-line-2 pt-1.5">
                    <p className="text-[10px] font-semibold uppercase tracking-wider text-ink-3">
                      IPs destino
                    </p>
                    {detalleHover.ips.slice(0, 3).map(([ip, n]) => (
                      <div key={ip} className="flex justify-between font-mono text-[11px]">
                        <span className="truncate">{ip}</span>
                        <span className="font-semibold">{n}</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>
        )}

        {!errorMapa && totalPaises > 0 && (
          <ul
            aria-label="Colores del mapa"
            className="flex flex-wrap items-center justify-center gap-x-6 gap-y-1.5 text-xs text-ink-2"
          >
            {leyenda.map((l) => (
              <li key={l.nivel} className="inline-flex items-center gap-1.5">
                <span
                  aria-hidden="true"
                  className="size-3 rounded-[4px]"
                  style={{ backgroundColor: COLOR_NIVEL[l.nivel] }}
                />
                <b className="font-semibold text-ink">{l.texto}</b>
                <span className="tabular-nums">
                  {l.rango} alertas · {cuantos[l.nivel]} {cuantos[l.nivel] === 1 ? 'país' : 'países'}
                </span>
              </li>
            ))}
          </ul>
        )}

        {seleccionado && (
          <div className="rounded-[12px] border border-line bg-surface-2 p-3.5 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <span className="rounded bg-surface px-1.5 py-0.5 font-mono font-bold text-ink">
                {seleccionado}
              </span>
              <span className="text-sm font-bold text-ink">
                {nombresMapa[seleccionado] || seleccionado}
              </span>
              <span className="text-ink-2">
                {(datos[seleccionado] || 0).toLocaleString('es-EC')} alertas
              </span>
              <Boton
                variante="fantasma"
                tamano="sm"
                onClick={restablecer}
                aria-label="Cerrar detalle de país"
                className="ml-auto h-7 w-7 p-0"
              >
                <X className="size-4" />
              </Boton>
            </div>
            {detalleActivo && (
              <div className="mt-3 grid gap-3 sm:grid-cols-3">
                <div>
                  <p className="mb-1 text-[10.5px] font-semibold uppercase tracking-wider text-ink-3">
                    IPs destino ({detalleActivo.nip})
                  </p>
                  {detalleActivo.ips.map(([ip, n]) => (
                    <div key={ip} className="flex justify-between font-mono">
                      <span className="truncate">{ip}</span>
                      <span className="font-semibold">{n}</span>
                    </div>
                  ))}
                </div>
                <div>
                  <p className="mb-1 text-[10.5px] font-semibold uppercase tracking-wider text-ink-3">
                    Puertos destino ({detalleActivo.npt})
                  </p>
                  {detalleActivo.ports.map(([pt, n]) => (
                    <div key={pt} className="flex justify-between font-mono">
                      <span>{pt}</span>
                      <span className="font-semibold">{n}</span>
                    </div>
                  ))}
                </div>
                <div>
                  <p className="mb-1 text-[10.5px] font-semibold uppercase tracking-wider text-ink-3">
                    CPEs origen ({detalleActivo.nsr})
                  </p>
                  {detalleActivo.srcs.map(([src, n]) => (
                    <div key={src} className="flex justify-between font-mono">
                      <span className="truncate">{src}</span>
                      <span className="font-semibold">{n}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}

        {topPaises.length > 0 && (
          <div>
            <div className="mb-2 flex items-baseline justify-between">
              <h3 className="text-xs font-bold uppercase tracking-wider text-ink-2">
                Top países destino
              </h3>
              <span className="text-xs text-ink-3">
                {alertasPaises.toLocaleString('es-EC')} alertas · {totalPaises}{' '}
                {totalPaises === 1 ? 'país' : 'países'}
              </span>
            </div>
            <div className="grid gap-x-8 gap-y-1 md:grid-cols-2">
              {topPaises.map(([iso, count], i) => {
                const ancho = Math.max(4, Math.round((count / topPaises[0][1]) * 100))
                const pct = mapa.total > 0 ? (count / mapa.total) * 100 : 0
                const pctTxt = pct > 0 && pct < 1 ? '<1%' : `${Math.round(pct)}%`
                return (
                  <button
                    key={iso}
                    type="button"
                    onClick={() => encuadrarPais(iso)}
                    onMouseEnter={() => setResaltado(iso)}
                    onMouseLeave={() => setResaltado('')}
                    onFocus={() => setResaltado(iso)}
                    onBlur={() => setResaltado('')}
                    className="grid cursor-pointer grid-cols-[20px_34px_minmax(75px,1fr)_minmax(50px,1fr)_48px_36px] items-center gap-2 rounded px-1.5 py-1.5 text-left text-xs transition-colors hover:bg-surface-2"
                  >
                    <span className="text-right font-mono text-ink-3">{i + 1}</span>
                    <span className="rounded bg-surface-2 px-1 py-0.5 text-center font-mono text-[11px] font-semibold text-ink-2">
                      {iso}
                    </span>
                    <span className="truncate font-medium text-ink">
                      {nombresMapa[iso] || iso}
                    </span>
                    <span className="h-1.5 overflow-hidden rounded-full bg-line-2">
                      <span
                        className="barra-crece block h-full rounded-full"
                        style={{ width: `${ancho}%`, backgroundColor: COLOR_NIVEL[nivelDe(count)] }}
                      />
                    </span>
                    <span className="text-right font-mono font-bold text-ink">
                      {count.toLocaleString('es-EC')}
                    </span>
                    <span className="text-right font-mono text-ink-3">{pctTxt}</span>
                  </button>
                )
              })}
            </div>
          </div>
        )}

        {anycast && (
          <div data-prueba="mapa-anycast">
            <div className="mb-1 flex flex-wrap items-baseline justify-between gap-2">
              <h3 className="text-xs font-bold uppercase tracking-wider text-ink-2">{anycast.categoria}</h3>
              <span className="text-xs text-ink-3">
                {anycast.total.toLocaleString('es-EC')} alertas · ubicación física no verificada
              </span>
            </div>
            <p className="mb-2 text-xs text-ink-3">
              DNS públicos que responden desde muchos sitios a la vez: no se dibujan en un país porque la
              base GeoIP da dónde está registrado el bloque, no el nodo que contesta. Sus alertas se cuentan igual.
            </p>
            <div className="grid gap-x-8 gap-y-1 md:grid-cols-2">
              {anycast.servicios.map((s) => {
                const pct = mapa.total > 0 ? (s.alertas / mapa.total) * 100 : 0
                const pctTxt = pct > 0 && pct < 1 ? '<1%' : `${Math.round(pct)}%`
                return (
                  <div
                    key={s.ip}
                    className="grid grid-cols-[minmax(0,1fr)_48px_36px] items-center gap-2 rounded px-1.5 py-1.5 text-xs"
                    title={`Puertos: ${s.ports.map(([p, n]) => `${p} (${n})`).join(', ') || '-'} · CPEs: ${s.nsr}`}
                  >
                    <span className="min-w-0">
                      <span className="block truncate font-medium text-ink">
                        <span className="font-mono">{s.ip}</span> · {s.proveedor} · {s.servicio}
                      </span>
                      <span className="block truncate text-ink-3">
                        GeoIP: {s.geoip ? nombresMapa[s.geoip] || s.geoip : 'sin dato'} (no es la ubicación física)
                        {' · '}Ubicación física: {s.ubicacion}
                      </span>
                    </span>
                    <span className="text-right font-mono font-bold text-ink">{s.alertas.toLocaleString('es-EC')}</span>
                    <span className="text-right font-mono text-ink-3">{pctTxt}</span>
                  </div>
                )
              })}
            </div>
          </div>
        )}
      </TarjetaCuerpo>
    </Tarjeta>
  )
}
