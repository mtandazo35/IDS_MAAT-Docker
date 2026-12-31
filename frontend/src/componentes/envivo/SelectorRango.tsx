import * as React from 'react'
import * as Popover from '@radix-ui/react-popover'
import { ChevronDown, Clock, Search } from 'lucide-react'
import { cn } from '../../lib/utils'
import type { Rango } from './rangos'

const sinTildes = (t: string) => t.normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase()

/** Desplegable de periodo al estilo Grafana: botón con reloj, buscador y lista con la activa marcada. */
export function SelectorRango({
  opciones,
  activa,
  etiqueta,
  nota,
  deshabilitado,
  onElegir,
}: {
  opciones: Rango[]
  activa: (r: Rango) => boolean
  etiqueta: string
  nota?: string
  deshabilitado?: boolean
  onElegir: (r: Rango) => void
}) {
  const [abierto, setAbierto] = React.useState(false)
  const [busca, setBusca] = React.useState('')
  const [marcada, setMarcada] = React.useState(0)
  const id = React.useId()
  const listaRef = React.useRef<HTMLUListElement>(null)
  const palabras = sinTildes(busca).split(/\s+/).filter(Boolean)
  const visibles = opciones.filter((r) => palabras.every((p) => sinTildes(r.etiqueta).includes(p)))

  function abrir(v: boolean) {
    setAbierto(v)
    if (v) {
      setBusca('')
      setMarcada(Math.max(0, opciones.findIndex(activa)))
    }
  }

  React.useEffect(() => {
    if (!abierto) return
    // al abrir, la lista aún no está en la página (va en un portal): se espera un fotograma
    const f = requestAnimationFrame(() => listaRef.current?.children[marcada]?.scrollIntoView?.({ block: 'nearest' }))
    return () => cancelAnimationFrame(f)
  }, [abierto, marcada])

  function elegir(r: Rango) {
    setAbierto(false)
    if (!activa(r)) onElegir(r)
  }

  function alTeclear(e: React.KeyboardEvent) {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault()
      const paso = e.key === 'ArrowDown' ? 1 : -1
      if (visibles.length) setMarcada((m) => (m + paso + visibles.length) % visibles.length)
    } else if (e.key === 'Enter') {
      e.preventDefault()
      const r = visibles[marcada]
      if (r) elegir(r)
    }
  }

  return (
    <Popover.Root open={abierto} onOpenChange={abrir}>
      <Popover.Trigger
        aria-label={`Ventana de tiempo: ${etiqueta}`}
        disabled={deshabilitado}
        className="inline-flex h-9 cursor-pointer items-center gap-2 rounded-[8px] border border-line bg-surface px-3 text-sm font-medium text-ink hover:bg-surface-2 focus-visible:border-brand focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/25 disabled:opacity-50"
      >
        <Clock className="size-4 text-ink-2" aria-hidden="true" />
        {etiqueta}
        <ChevronDown className="size-3.5 text-ink-2" aria-hidden="true" />
      </Popover.Trigger>
      <Popover.Portal>
        <Popover.Content
          align="end"
          sideOffset={6}
          collisionPadding={8}
          aria-label="Elegir periodo"
          className="z-[60] flex max-h-[min(34rem,var(--radix-popover-content-available-height))] w-[17rem] max-w-[calc(100vw-1rem)] flex-col rounded-[12px] border border-line bg-surface p-1.5 text-ink shadow-[var(--ids-shadow-2)]"
        >
          <div className="relative">
            <Search className="pointer-events-none absolute top-2.5 left-2.5 size-4 text-ink-3" aria-hidden="true" />
            <input
              type="text"
              role="combobox"
              aria-label="Buscar rango"
              aria-expanded="true"
              aria-controls={id}
              aria-activedescendant={visibles[marcada] ? `${id}-${marcada}` : undefined}
              placeholder="Buscar rango…"
              value={busca}
              onChange={(e) => {
                setBusca(e.target.value)
                setMarcada(0)
              }}
              onKeyDown={alTeclear}
              className="h-9 w-full rounded-[8px] border border-line bg-surface pr-2 pl-8 text-sm text-ink placeholder:text-ink-3 focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/25"
            />
          </div>
          <ul ref={listaRef} id={id} role="listbox" aria-label="Rangos" className="mt-1 min-h-0 overflow-y-auto">
            {visibles.map((r, i) => (
              <li
                key={r.etiqueta}
                id={`${id}-${i}`}
                role="option"
                aria-selected={activa(r)}
                onClick={() => elegir(r)}
                onMouseMove={() => setMarcada(i)}
                className={cn(
                  'relative cursor-pointer rounded-[8px] py-1.5 pr-2.5 pl-4 text-sm',
                  i === marcada && 'bg-surface-2',
                  activa(r) &&
                    'bg-surface-2 font-semibold before:absolute before:inset-y-1.5 before:left-1 before:w-1 before:rounded-full before:bg-brand',
                )}
              >
                {r.etiqueta}
              </li>
            ))}
          </ul>
          {visibles.length === 0 && <p className="px-3 py-3 text-sm text-ink-2">Ningún rango coincide.</p>}
          {nota && <p className="mt-1 border-t border-line-2 px-2.5 pt-2 pb-1 text-[11px] text-ink-2">{nota}</p>}
        </Popover.Content>
      </Popover.Portal>
    </Popover.Root>
  )
}
