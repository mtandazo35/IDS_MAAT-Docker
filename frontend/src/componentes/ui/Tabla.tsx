import * as React from 'react'
import * as DropdownMenu from '@radix-ui/react-dropdown-menu'
import { ArrowDown, ArrowUp, Check, ChevronsUpDown, Columns3, GripVertical, Inbox } from 'lucide-react'
import { cn } from '../../lib/utils'
import { Boton } from './Boton'

const PREFIJO_TABLA = 'ids-tabla:'
const PREFIJO_OCULTAS = 'ids-columnas-ocultas:'
const ANCHO_MINIMO = 40
/** Mínimo de una columna de texto que encoge, en caracteres (sin contar relleno ni icono de orden). */
export const MINIMO_TEXTO_CH = 8

/**
 * Ancho mínimo (CSS) de la cabecera de una columna de texto que encoge: nunca por debajo de su propio
 * texto (en mayúsculas y con espaciado, ~1,15 ch por letra) ni de MINIMO_TEXTO_CH; suma el relleno
 * lateral (2 × 16 px) y el icono de orden (16 px).
 */
export function anchoMinimoCabecera(texto: string): string {
  const ch = Math.max(MINIMO_TEXTO_CH, Math.ceil(texto.trim().length * 1.15))
  return `calc(${ch}ch + 48px)`
}

function leerPreferencia<T>(clave: string): T | null {
  try {
    const v = localStorage.getItem(PREFIJO_TABLA + clave)
    return v ? (JSON.parse(v) as T) : null
  } catch {
    return null
  }
}

function guardarPreferencia(clave: string, valor: unknown) {
  try {
    if (valor === null) localStorage.removeItem(PREFIJO_TABLA + clave)
    else localStorage.setItem(PREFIJO_TABLA + clave, JSON.stringify(valor))
  } catch {
    // Sin almacenamiento disponible: vale hasta recargar.
  }
}

const comparador = new Intl.Collator('es', { sensitivity: 'base', numeric: true })

/** Compara textos y números según el orden natural en español. */
export function comparar(a: string | number | boolean, b: string | number | boolean): number {
  if (typeof a === 'number' && typeof b === 'number') return a - b
  if (typeof a === 'boolean' && typeof b === 'boolean') return Number(a) - Number(b)
  return comparador.compare(String(a), String(b))
}

/** Hook para gestionar y persistir las columnas ocultas de una tabla. */
export function useColumnasOcultas(id: string): [number[], (ocultas: number[]) => void] {
  const [ocultas, setOcultas] = React.useState<number[]>(() => {
    if (!id) return []
    try {
      const v: unknown = JSON.parse(localStorage.getItem(PREFIJO_OCULTAS + id) ?? '[]')
      return Array.isArray(v) ? v.filter((x): x is number => Number.isInteger(x) && x >= 0) : []
    } catch {
      return []
    }
  })

  const cambiar = React.useCallback(
    (nuevas: number[]) => {
      const limpias = [...new Set(nuevas)].sort((a, b) => a - b)
      setOcultas(limpias)
      if (!id) return
      try {
        if (limpias.length === 0) localStorage.removeItem(PREFIJO_OCULTAS + id)
        else localStorage.setItem(PREFIJO_OCULTAS + id, JSON.stringify(limpias))
      } catch {
        // Sin almacenamiento: vale hasta recargar.
      }
    },
    [id],
  )

  return [ocultas, cambiar]
}

export interface PropsMenuColumnas {
  columnas: string[]
  ocultas: number[]
  onCambiar: (ocultas: number[]) => void
  compacto?: boolean
  className?: string
}

/** Menú desplegable para mostrar u ocultar columnas de una tabla. */
export function MenuColumnas({
  columnas,
  ocultas,
  onCambiar,
  compacto = false,
  className,
}: PropsMenuColumnas) {
  const visibles = columnas.length - columnas.filter((_, i) => ocultas.includes(i)).length

  return (
    <DropdownMenu.Root modal={false}>
      <DropdownMenu.Trigger asChild>
        <Boton
          variante={compacto ? 'fantasma' : 'contorno'}
          tamano={compacto ? 'icono' : 'md'}
          aria-label="Columnas"
          className={cn(
            compacto ? 'relative size-7 text-ink-2 hover:text-ink' : 'gap-2 font-normal',
            compacto && visibles < columnas.length && 'text-brand',
            className,
          )}
          title={
            visibles < columnas.length
              ? `Columnas: se ven ${visibles} de ${columnas.length}`
              : 'Elegir qué columnas se ven'
          }
        >
          <Columns3 aria-hidden="true" className="size-4" />
          {!compacto && 'Columnas'}
          {compacto && visibles < columnas.length && (
            <span className="absolute right-0.5 top-0.5 size-1.5 rounded-full bg-brand" aria-hidden="true" />
          )}
          {!compacto && visibles < columnas.length && (
            <span className="rounded bg-surface-2 px-1.5 font-mono text-[11px] text-ink-2">
              {visibles}/{columnas.length}
            </span>
          )}
        </Boton>
      </DropdownMenu.Trigger>
      <DropdownMenu.Portal>
        <DropdownMenu.Content
          align="end"
          sideOffset={4}
          className="z-[60] min-w-[13rem] rounded-[12px] border border-line bg-surface p-1 text-sm text-ink shadow-[var(--ids-shadow-2)]"
        >
          <DropdownMenu.Label className="px-2.5 pb-1 pt-1.5 text-[11px] font-semibold uppercase tracking-wider text-ink-3">
            Columnas visibles
          </DropdownMenu.Label>
          {columnas.map((nombre, i) => {
            const marcada = !ocultas.includes(i)
            const ultima = marcada && visibles === 1
            return (
              <DropdownMenu.CheckboxItem
                key={`${nombre}-${i}`}
                checked={marcada}
                disabled={ultima}
                onSelect={(e) => e.preventDefault()}
                onCheckedChange={(v) =>
                  onCambiar(v ? ocultas.filter((x) => x !== i) : [...ocultas, i])
                }
                className="flex cursor-default select-none items-center gap-2 rounded-[8px] px-2.5 py-1.5 outline-none data-[highlighted]:bg-surface-2 data-[disabled]:pointer-events-none data-[disabled]:opacity-50"
              >
                <span
                  className={cn(
                    'flex size-4 items-center justify-center rounded border border-line',
                    marcada && 'border-brand bg-brand text-white',
                  )}
                >
                  <DropdownMenu.ItemIndicator>
                    <Check className="size-3" aria-hidden="true" />
                  </DropdownMenu.ItemIndicator>
                </span>
                {nombre}
              </DropdownMenu.CheckboxItem>
            )
          })}
          {ocultas.length > 0 && (
            <>
              <DropdownMenu.Separator className="my-1 h-px bg-line-2" />
              <DropdownMenu.Item
                onSelect={() => onCambiar([])}
                className="flex cursor-default select-none items-center rounded-[8px] px-2.5 py-1.5 text-ink-2 outline-none data-[highlighted]:bg-surface-2 data-[highlighted]:text-ink"
              >
                Mostrar todas
              </DropdownMenu.Item>
            </>
          )}
        </DropdownMenu.Content>
      </DropdownMenu.Portal>
    </DropdownMenu.Root>
  )
}

function esPermutacion(o: unknown, n: number): o is number[] {
  return Array.isArray(o) && o.length === n && [...o].sort((a, b) => a - b).every((v, k) => v === k)
}

type Valor = string | number | boolean | null | undefined

interface PropsCeldaInterna {
  children?: React.ReactNode
  className?: string
  valor?: Valor
  texto?: unknown
  sinOrden?: boolean
  title?: string
  colSpan?: number
  ancho?: number
  encoge?: boolean
  peso?: number
}

type Elemento = React.ReactElement<PropsCeldaInterna>

const esElemento = (n: React.ReactNode): n is Elemento => React.isValidElement(n)
const esFila = (n: React.ReactNode): n is Elemento => esElemento(n) && n.type === 'tr'

function textoDe(nodo: React.ReactNode): string {
  if (nodo === null || nodo === undefined || typeof nodo === 'boolean') return ''
  if (typeof nodo === 'string' || typeof nodo === 'number') return String(nodo)
  if (Array.isArray(nodo)) return nodo.map(textoDe).join(' ')
  if (esElemento(nodo)) {
    return typeof nodo.props.texto === 'string' ? nodo.props.texto : textoDe(nodo.props.children)
  }
  return ''
}

function valorDe(celda: React.ReactNode): string | number {
  if (!esElemento(celda)) return ''
  const v = celda.props.valor
  if (typeof v === 'number') return v
  if (typeof v === 'boolean') return v ? 1 : 0
  if (typeof v === 'string') return v
  return textoDe(celda.props.children).trim()
}

function compararValores(a: string | number, b: string | number): number {
  if (typeof a === 'number' && typeof b === 'number') return a - b
  return comparar(String(a), String(b))
}

function BotonOrden({
  activo,
  asc,
  onPulsar,
  children,
}: {
  activo: boolean
  asc: boolean
  onPulsar: () => void
  children: React.ReactNode
}) {
  const Icono = !activo ? ChevronsUpDown : asc ? ArrowUp : ArrowDown
  return (
    <span
      role="button"
      tabIndex={0}
      onClick={onPulsar}
      onKeyDown={(e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault()
          onPulsar()
        }
      }}
      title="Pulsa para ordenar; arrastra para mover la columna (o Alt + flechas)"
      className={cn(
        '-mx-1 inline-flex cursor-pointer items-center gap-1 rounded px-1 py-0.5 uppercase tracking-wider transition-colors hover:text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50',
        activo && 'text-ink',
      )}
    >
      {children}
      <Icono className={cn('size-3', !activo && 'opacity-50')} aria-hidden="true" />
    </span>
  )
}

export interface PropsTabla extends React.TableHTMLAttributes<HTMLTableElement> {
  id?: string
  ordenLocal?: boolean
  tramo?: [number, number]
  ocultas?: number[]
  /** Cabeceras y celdas centradas en todas las columnas (lo normal en todo el panel). */
  centrada?: boolean
  /**
   * Reparto fijo en escritorio: cada columna ocupa su parte según el `peso` de su `Th` (1 si no lo dice),
   * sin depender del contenido. Para tablas vecinas o repetidas, que así quedan alineadas entre sí.
   */
  pareja?: boolean
}

/** Tabla interactiva con columnas reordenables, redimensionables, ocultables y ordenables. */
export function Tabla({
  id,
  ordenLocal = true,
  tramo,
  ocultas,
  centrada = true,
  pareja = false,
  className,
  children,
  ...props
}: PropsTabla) {
  const [columnas, setColumnas] = React.useState<number[] | null>(() =>
    id ? leerPreferencia<number[]>(`${id}:columnas`) : null,
  )
  const [orden, setOrden] = React.useState<{ col: number; asc: boolean } | null>(() =>
    id && ordenLocal ? leerPreferencia<{ col: number; asc: boolean }>(`${id}:orden`) : null,
  )
  const [arrastrada, setArrastrada] = React.useState<number | null>(null)
  const [sobre, setSobre] = React.useState<number | null>(null)
  const [ocultasPropias, setOcultasPropias] = useColumnasOcultas(id ?? '')
  const conBoton = Boolean(id) && ocultas === undefined
  const ocultasEfectivas = ocultas ?? (id ? ocultasPropias : [])
  const [anchos, setAnchos] = React.useState<Record<number, number>>(() =>
    id ? (leerPreferencia<Record<number, number>>(`${id}:anchos`) ?? {}) : {},
  )
  const [redimensionando, setRedimensionando] = React.useState<number | null>(null)
  const tirando = React.useRef<{ col: number; x0: number; inicio: number } | null>(null)

  React.useEffect(() => {
    if (id && redimensionando === null) {
      guardarPreferencia(`${id}:anchos`, Object.keys(anchos).length > 0 ? anchos : null)
    }
  }, [id, anchos, redimensionando])

  let contenido: React.ReactNode = children
  let movidas = false

  if (id) {
    const partes = React.Children.toArray(children)
    const cabeza = partes.find((x): x is Elemento => esElemento(x) && x.type === 'thead')
    const filaCabeza = cabeza ? React.Children.toArray(cabeza.props.children).find(esFila) : undefined
    const n = filaCabeza ? React.Children.toArray(filaCabeza.props.children).length : 0
    const vista = esPermutacion(columnas, n) ? columnas : Array.from({ length: n }, (_, k) => k)
    movidas = vista.some((v, k) => v !== k)
    const enPantalla = vista.filter((o) => !ocultasEfectivas.includes(o))
    const pintadas = enPantalla.length > 0 ? enPantalla : vista

    // Columnas de texto que encogen (Th o alguna Td con `encoge`): se llevan el ancho sobrante a partes
    // iguales; las demás (números, chips, acciones) se quedan en su ancho justo.
    const celdasCabeza = filaCabeza ? React.Children.toArray(filaCabeza.props.children) : []
    const deTexto = new Set<number>()
    celdasCabeza.forEach((c, k) => {
      if (esElemento(c) && c.props.encoge) deTexto.add(k)
    })
    for (const parte of partes) {
      if (!esElemento(parte) || parte.type !== 'tbody') continue
      for (const fila of React.Children.toArray(parte.props.children)) {
        if (!esFila(fila)) continue
        const celdas = React.Children.toArray(fila.props.children)
        if (celdas.length !== n) continue
        celdas.forEach((c, k) => {
          if (esElemento(c) && c.props.encoge) deTexto.add(k)
        })
      }
    }
    const textoLibres = pintadas.filter((o) => deTexto.has(o) && anchos[o] === undefined)
    const parteSobrante = textoLibres.length > 0 ? 100 / textoLibres.length : undefined
    const pesoDe = (o: number) => {
      const c = celdasCabeza[o]
      return (esElemento(c) && c.props.peso) || 1
    }
    const pesoTotal = pintadas.reduce((s, o) => s + pesoDe(o), 0)

    const mover = (de: number, a: number) => {
      if (de === a || a < 0 || a >= pintadas.length) return
      const desde = vista.indexOf(pintadas[de])
      const hasta = vista.indexOf(pintadas[a])
      const nueva = [...vista]
      const [quitada] = nueva.splice(desde, 1)
      nueva.splice(hasta, 0, quitada)
      setColumnas(nueva)
      guardarPreferencia(`${id}:columnas`, nueva)
    }

    const soltar = () => {
      setArrastrada(null)
      setSobre(null)
    }

    const ordenarPor = (col: number) => {
      const nuevo = orden?.col !== col ? { col, asc: true } : orden.asc ? { col, asc: false } : null
      setOrden(nuevo)
      guardarPreferencia(`${id}:orden`, nuevo)
    }

    const encabezado = (celda: React.ReactNode, original: number, pos: number) => {
      if (!esElemento(celda)) return celda
      const ordenable = ordenLocal && celda.type === Th && !celda.props.sinOrden
      const activo = orden?.col === original
      const extra: Record<string, unknown> = {
        draggable: redimensionando === null,
        ancho: anchos[original],
        ...(celda.type === Th && pareja
          ? { encoge: false, reparto: pesoDe(original) / pesoTotal }
          : celda.type === Th && deTexto.has(original) && anchos[original] === undefined
            ? { encoge: true, parte: parteSobrante }
            : {}),
        onDragStart: (e: React.DragEvent) => {
          if (redimensionando !== null) {
            e.preventDefault()
            return
          }
          setArrastrada(pos)
          e.dataTransfer.effectAllowed = 'move'
          e.dataTransfer.setData('text/plain', String(pos))
        },
        onDragOver: (e: React.DragEvent) => {
          if (arrastrada === null) return
          e.preventDefault()
          e.dataTransfer.dropEffect = 'move'
          if (sobre !== pos) setSobre(pos)
        },
        onDrop: (e: React.DragEvent) => {
          e.preventDefault()
          if (arrastrada !== null) mover(arrastrada, pos)
          soltar()
        },
        onDragEnd: soltar,
        onKeyDown: (e: React.KeyboardEvent) => {
          if (!e.altKey || (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight')) return
          e.preventDefault()
          mover(pos, pos + (e.key === 'ArrowLeft' ? -1 : 1))
        },
        title: celda.props.title ?? 'Arrastra para mover la columna',
        className: cn(
          celda.props.className,
          'group/cabecera relative cursor-grab select-none active:cursor-grabbing',
          arrastrada === pos && 'opacity-50',
          sobre === pos &&
            arrastrada !== null &&
            arrastrada !== pos &&
            'bg-brand-soft shadow-[inset_2px_0_0_var(--ids-brand)]',
        ),
        ...(ordenable ? { 'aria-sort': activo ? (orden.asc ? 'ascending' : 'descending') : 'none' } : {}),
      }

      const ajustarA = (w: number) =>
        setAnchos((a) => ({
          ...a,
          [original]: Math.max(ANCHO_MINIMO, Number.isFinite(w) ? Math.round(w) : 0),
        }))

      const anchoActual = (el: HTMLElement) => {
        const th = el.closest('th')
        if (!th) return ANCHO_MINIMO
        const cs = getComputedStyle(th)
        const relleno = (parseFloat(cs.paddingLeft) || 0) + (parseFloat(cs.paddingRight) || 0)
        return th.getBoundingClientRect().width - relleno
      }

      const asa = (
        <GripVertical
          key="ids-asa"
          aria-hidden="true"
          className="pointer-events-none absolute left-0.5 top-1/2 size-3 -translate-y-1/2 opacity-0 transition-opacity group-hover/cabecera:opacity-60"
        />
      )

      const tirador = (
        <span
          key="ids-tirador"
          role="separator"
          aria-orientation="vertical"
          aria-label="Ancho de la columna"
          tabIndex={0}
          title="Arrastra para cambiar el ancho; doble clic, ancho automático"
          draggable={false}
          onDragStart={(e) => {
            e.preventDefault()
            e.stopPropagation()
          }}
          onClick={(e) => e.stopPropagation()}
          onPointerDown={(e) => {
            e.preventDefault()
            e.stopPropagation()
            tirando.current = { col: original, x0: e.clientX, inicio: anchoActual(e.currentTarget) }
            setRedimensionando(original)
            e.currentTarget.setPointerCapture?.(e.pointerId)
          }}
          onPointerMove={(e) => {
            const t = tirando.current
            if (t && t.col === original) ajustarA(t.inicio + e.clientX - t.x0)
          }}
          onPointerUp={() => {
            tirando.current = null
            setRedimensionando(null)
          }}
          onPointerCancel={() => {
            tirando.current = null
            setRedimensionando(null)
          }}
          onDoubleClick={(e) => {
            e.stopPropagation()
            setAnchos((prev) => {
              const copia = { ...prev }
              delete copia[original]
              return copia
            })
          }}
          onKeyDown={(e) => {
            if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight') return
            e.preventDefault()
            e.stopPropagation()
            ajustarA((anchos[original] ?? anchoActual(e.currentTarget)) + (e.key === 'ArrowLeft' ? -16 : 16))
          }}
          className={cn(
            'absolute -right-1 top-0 z-10 h-full w-2 cursor-col-resize touch-none select-none focus-visible:outline-none',
            'after:absolute after:inset-y-2 after:left-1/2 after:w-px after:-translate-x-1/2 after:bg-line after:transition-colors',
            'hover:after:bg-brand focus-visible:after:bg-brand',
            redimensionando === original && 'after:bg-brand',
          )}
        />
      )

      return React.cloneElement(
        celda as React.ReactElement<Record<string, unknown>>,
        extra,
        <>
          {asa}
          {ordenable ? (
            <BotonOrden activo={activo} asc={activo ? orden.asc : true} onPulsar={() => ordenarPor(original)}>
              {celda.props.children}
            </BotonOrden>
          ) : (
            celda.props.children
          )}
          {tirador}
        </>,
      )
    }

    const nombres = filaCabeza
      ? React.Children.toArray(filaCabeza.props.children).map((c, k) => {
          const t = esElemento(c) ? textoDe(c.props.children).trim() : ''
          return t || (esElemento(c) && typeof c.props.title === 'string' ? c.props.title : `Columna ${k + 1}`)
        })
      : []

    const anchoTotal = pintadas.length + (conBoton ? 1 : 0)
    const ajustarAncho = (fila: React.ReactNode) => {
      if (!esFila(fila)) return fila
      const celdas = React.Children.toArray(fila.props.children)
      const unica = celdas.length === 1 ? celdas[0] : null
      if (!esElemento(unica) || !unica.props.colSpan) return fila
      return React.cloneElement(
        fila,
        undefined,
        React.cloneElement(unica as React.ReactElement<Record<string, unknown>>, { colSpan: anchoTotal }),
      )
    }

    contenido = partes.map((parte) => {
      if (!esElemento(parte)) return parte
      if (parte.type === 'thead') {
        const filas = React.Children.toArray(parte.props.children).map((fila) => {
          if (!esFila(fila)) return fila
          const celdas = React.Children.toArray(fila.props.children)
          if (celdas.length !== n) return fila
          const cabeceras = pintadas.map((original, pos) => encabezado(celdas[original], original, pos))
          if (conBoton) {
            cabeceras.push(
              <th
                key="ids-columnas"
                className="sticky right-0 h-9 w-9 bg-surface px-1 text-right align-middle last:rounded-tr-lg"
              >
                <div className="absolute inset-0 bg-surface-2" aria-hidden="true" />
                <MenuColumnas
                  compacto
                  columnas={nombres}
                  ocultas={ocultasEfectivas}
                  onCambiar={setOcultasPropias}
                  className="relative"
                />
              </th>,
            )
          }
          return React.cloneElement(fila, undefined, cabeceras)
        })
        return React.cloneElement(parte, undefined, filas)
      }
      if (parte.type === 'tbody') {
        const otras: React.ReactNode[] = []
        const finales: React.ReactNode[] = []
        const datos: { fila: Elemento; celdas: React.ReactNode[] }[] = []
        for (const fila of React.Children.toArray(parte.props.children)) {
          const celdas = esFila(fila) ? React.Children.toArray(fila.props.children) : []
          if (esFila(fila) && celdas.length === n) datos.push({ fila, celdas })
          else (datos.length > 0 ? finales : otras).push(fila)
        }
        if (orden && orden.col < n) {
          const sentido = orden.asc ? 1 : -1
          datos.sort(
            (x, y) => compararValores(valorDe(x.celdas[orden.col]), valorDe(y.celdas[orden.col])) * sentido,
          )
        }
        const visibles = tramo ? datos.slice(tramo[0], tramo[1]) : datos
        const relleno = conBoton ? [<td key="ids-columnas" className="border-t border-line-2" />] : []
        return React.cloneElement(parte, undefined, [
          ...otras.map(ajustarAncho),
          ...visibles.map(({ fila, celdas }) =>
            React.cloneElement(fila, undefined, [
              ...pintadas.map((original) =>
                anchos[original] !== undefined && esElemento(celdas[original])
                  ? React.cloneElement(celdas[original] as React.ReactElement<Record<string, unknown>>, {
                      ancho: anchos[original],
                    })
                  : celdas[original],
              ),
              ...relleno,
            ]),
          ),
          ...finales.map(ajustarAncho),
        ])
      }
      return parte
    })
  }

  const restablecer = () => {
    if (!id) return
    setColumnas(null)
    setOrden(null)
    setAnchos({})
    guardarPreferencia(`${id}:columnas`, null)
    guardarPreferencia(`${id}:orden`, null)
    guardarPreferencia(`${id}:anchos`, null)
  }

  return (
    <>
      <div className={cn('w-full overflow-x-auto', pareja && '@container')} data-tabla={id}>
        <table
          className={cn(
            'w-full caption-bottom text-sm [&_tbody_tr]:transition-colors [&_tbody_tr:hover]:bg-surface-2',
            centrada && '[&_td]:text-center [&_th]:text-center [&_td>div>.flex]:justify-center',
            pareja &&
              'lg:table-fixed lg:[&_td]:overflow-hidden lg:[&_td]:text-ellipsis lg:[&_td]:px-2 lg:[&_th]:px-2',
            className,
          )}
          {...props}
        >
          {contenido}
        </table>
      </div>
      {id && (movidas || orden !== null || Object.keys(anchos).length > 0) && (
        <div className="flex justify-end border-t border-line-2 px-4 py-1.5">
          <button
            type="button"
            onClick={restablecer}
            className="cursor-pointer rounded font-sans text-[11px] text-ink-3 underline-offset-2 hover:text-ink hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50"
          >
            Restablecer columnas, anchos y orden
          </button>
        </div>
      )}
    </>
  )
}

const encogible = 'lg:max-w-0 lg:overflow-hidden lg:text-ellipsis'

function ConAncho({ ancho, children }: { ancho?: number; children: React.ReactNode }) {
  return (
    <div
      style={ancho === undefined ? undefined : { width: ancho }}
      className={ancho === undefined ? 'contents' : 'overflow-hidden text-ellipsis whitespace-nowrap'}
    >
      {children}
    </div>
  )
}

export interface PropsTh extends React.ThHTMLAttributes<HTMLTableCellElement> {
  sinOrden?: boolean
  ancho?: number
  encoge?: boolean
  /** Parte (en %) del ancho de la tabla para esta columna de texto; la pone `Tabla`. */
  parte?: number
  /** Peso de la columna en una tabla `pareja`. */
  peso?: number
  /** Fracción del ancho que le toca en una tabla `pareja`; la pone `Tabla`. */
  reparto?: number
}

/** Ancho de la columna del botón de columnas (`w-9`). */
const ANCHO_BOTON = 36

function estiloTh(
  style: React.CSSProperties | undefined,
  ancho: number | undefined,
  encoge: boolean,
  parte: number | undefined,
  texto: string,
  reparto?: number,
): React.CSSProperties | undefined {
  // el ancho elegido por el usuario (tirador o recordado) manda sobre el automático
  if (ancho !== undefined) return { ...style, width: ancho, boxSizing: 'content-box' }
  if (reparto !== undefined) {
    return {
      ...style,
      '--ids-reparto': `calc((100cqw - ${ANCHO_BOTON}px) * ${reparto.toFixed(4)})`,
    } as React.CSSProperties
  }
  if (!encoge) return style
  return {
    minWidth: anchoMinimoCabecera(texto),
    ...(parte !== undefined ? { width: `${parte}%` } : {}),
    ...style,
  }
}

export function Th({
  className,
  sinOrden,
  ancho,
  encoge = false,
  parte,
  peso,
  reparto,
  children,
  style,
  ...props
}: PropsTh) {
  void sinOrden
  void peso
  return (
    <th
      className={cn(
        'h-9 whitespace-nowrap bg-surface-2 px-4 text-left align-middle text-[11.5px] font-semibold uppercase tracking-[0.04em] text-ink-2 first:rounded-tl-lg last:rounded-tr-lg',
        encoge && ancho === undefined && encogible,
        reparto !== undefined && 'lg:overflow-hidden lg:text-ellipsis',
        reparto !== undefined && ancho === undefined && 'lg:w-[var(--ids-reparto)]',
        className,
      )}
      style={estiloTh(style, ancho, encoge, parte, textoDe(children) || String(props.title ?? ''), reparto)}
      {...props}
    >
      <ConAncho ancho={ancho}>{children}</ConAncho>
    </th>
  )
}

export interface PropsTd extends React.TdHTMLAttributes<HTMLTableCellElement> {
  valor?: Valor
  ancho?: number
  encoge?: boolean
}

export function Td({ className, valor, ancho, encoge = false, children, ...props }: PropsTd) {
  void valor
  return (
    <td
      className={cn(
        'border-t border-line-2 px-4 py-2.5 align-middle whitespace-nowrap',
        encoge && ancho === undefined && encogible,
        className,
      )}
      {...props}
    >
      <ConAncho ancho={ancho}>{children}</ConAncho>
    </td>
  )
}

export interface PropsEstadoVacio {
  titulo: string
  descripcion?: React.ReactNode
  icono?: React.ComponentType<{ className?: string }>
}

export function EstadoVacio({ titulo, descripcion, icono: Icono = Inbox }: PropsEstadoVacio) {
  return (
    <div className="flex flex-col items-center justify-center px-4 py-10 text-center">
      <div
        className="mb-3 flex size-10 items-center justify-center rounded-full bg-surface-2 text-ink-3"
        aria-hidden="true"
      >
        <Icono className="size-5" />
      </div>
      <p className="text-sm font-medium text-ink">{titulo}</p>
      {descripcion && <div className="mt-1 max-w-sm text-xs text-ink-2">{descripcion}</div>}
    </div>
  )
}

export interface PropsPaginacion {
  pagina: number
  paginas: number
  total: number
  tamano: number
  onPagina: (p: number) => void
  onTamano: (t: number) => void
  tamanos?: number[]
  unidad?: string
}

/** Controles de paginación con tamaños 5, 10, 20, 50, 100 y Todos (0). */
export function Paginacion({
  pagina,
  paginas,
  total,
  tamano,
  onPagina,
  onTamano,
  tamanos = [5, 10, 20, 50, 100, 0],
  unidad = '',
}: PropsPaginacion) {
  const desde = total > 0 ? (tamano > 0 ? (pagina - 1) * tamano + 1 : 1) : 0
  const hasta = tamano > 0 ? Math.min(pagina * tamano, total) : total

  return (
    <div className="flex flex-wrap items-center justify-between gap-3 border-t border-line-2 px-4 py-3 text-sm">
      <span className="text-ink-2" aria-live="polite">
        {total > 0 ? `${desde}–${hasta} de ${total}${unidad ? ` ${unidad}` : ''}` : 'Sin resultados'}
      </span>
      <div className="flex flex-wrap items-center gap-2">
        <label className="flex items-center gap-2 text-ink-2">
          Por página
          <select
            className="h-8 rounded-[8px] border border-line bg-surface px-2.5 text-sm text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50"
            value={tamano}
            onChange={(e) => onTamano(Number(e.target.value))}
          >
            {tamanos.map((t) => (
              <option key={t} value={t}>
                {t > 0 ? t : 'Todos'}
              </option>
            ))}
          </select>
        </label>
        <Boton tamano="sm" variante="contorno" disabled={pagina <= 1} onClick={() => onPagina(1)}>
          Primera
        </Boton>
        <Boton tamano="sm" variante="contorno" disabled={pagina <= 1} onClick={() => onPagina(pagina - 1)}>
          Anterior
        </Boton>
        <span className="whitespace-nowrap px-1 text-ink-2">
          Página {pagina} de {paginas}
        </span>
        <Boton tamano="sm" variante="contorno" disabled={pagina >= paginas} onClick={() => onPagina(pagina + 1)}>
          Siguiente
        </Boton>
        <Boton tamano="sm" variante="contorno" disabled={pagina >= paginas} onClick={() => onPagina(paginas)}>
          Última
        </Boton>
      </div>
    </div>
  )
}
