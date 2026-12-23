import * as React from 'react'
import { Check, Copy } from 'lucide-react'
import { cn } from '../../lib/utils'

export interface PropsCopiar {
  texto: string | null | undefined
  className?: string
  flotante?: boolean
}

/** Muestra un dato técnico en monoespaciado con botón para copiarlo al portapapeles. */
export function Copiar({ texto, className, flotante = false }: PropsCopiar) {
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
