import * as React from 'react'
import { Check, Copy } from 'lucide-react'
import { cn } from '../../lib/utils'

export interface PropsCopiar {
  texto: string | null | undefined
  className?: string
  flotante?: boolean
  bloque?: boolean
}

/** Muestra un dato técnico en monoespaciado con botón para copiarlo al portapapeles. */
export function Copiar({ texto, className, flotante = false, bloque = false }: PropsCopiar) {
  const [copiado, setCopiado] = React.useState(false)

  if (!texto) return <span className={className}>—</span>

  const alCopiar = async () => {
    try {
      await navigator.clipboard.writeText(texto)
      setCopiado(true)
      window.setTimeout(() => setCopiado(false), 1500)
    } catch {
      // Sin permiso de portapapeles; el texto sigue seleccionable.
    }
  }

  if (bloque) {
    return (
      <div className={cn('relative rounded-[10px] border border-line bg-surface-2 p-3', className)}>
        <button
          type="button"
          onClick={alCopiar}
          aria-label={copiado ? 'Copiado' : 'Copiar bloque'}
          title={copiado ? 'Copiado' : 'Copiar'}
          className="absolute right-2.5 top-2.5 inline-flex cursor-pointer items-center gap-1.5 rounded-[7px] border border-line bg-surface px-2.5 py-1 font-sans text-xs font-semibold text-ink-2 shadow-xs transition-colors hover:bg-surface-2 hover:text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50"
        >
          {copiado ? <Check className="size-3.5 text-ok" /> : <Copy className="size-3.5" />}
          <span>{copiado ? 'Copiado' : 'Copiar'}</span>
        </button>
        <pre className="overflow-x-auto pr-20 font-mono text-xs leading-relaxed whitespace-pre-wrap break-words text-ink">
          {texto}
        </pre>
      </div>
    )
  }

  return (
    <span className={cn('group/copia inline-flex items-center gap-1 font-mono', flotante && 'relative', className)}>
      <span className="whitespace-nowrap">{texto}</span>
      <button
        type="button"
        onClick={alCopiar}
        aria-label={copiado ? 'Copiado' : `Copiar ${texto}`}
        title={copiado ? 'Copiado' : 'Copiar'}
        className={cn(
          'cursor-pointer rounded p-0.5 text-ink-3 opacity-0 transition-opacity hover:text-ink focus-visible:opacity-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50 group-hover/copia:opacity-100 [@media(hover:none)]:opacity-100',
          flotante && 'absolute left-full top-1/2 ml-0.5 -translate-y-1/2 bg-surface',
        )}
      >
        {copiado ? <Check className="size-3.5 text-ok" /> : <Copy className="size-3.5" />}
      </button>
    </span>
  )
}
