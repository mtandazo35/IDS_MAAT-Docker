import * as React from 'react'
import { cn } from '../../lib/utils'

export type VarianteChip = 'default' | 'ok' | 'warn' | 'bad' | 'muted' | 'nodo' | 'envivo'

export interface PropsChip extends React.HTMLAttributes<HTMLSpanElement> {
  variante?: VarianteChip
}

const clasesChip: Record<VarianteChip, string> = {
  default: 'border-brand/25 bg-brand-soft text-brand-ink',
  ok: 'border-[#b7e0c2] bg-ok-soft text-ok dark:border-ok/30',
  warn: 'border-[#f2d3ad] bg-warn-soft text-warn dark:border-warn/30',
  bad: 'border-[#f3c4c4] bg-bad-soft text-bad dark:border-bad/30',
  muted: 'border-line bg-surface-2 text-ink-2',
  nodo: 'border-[#cfe0f6] bg-[#eef4fd] text-[#184f95] dark:border-brand/30 dark:bg-brand-soft dark:text-brand-ink',
  envivo: 'border-[#f7c9c4] bg-[#fdecea] text-[#c0392b] dark:border-bad/35 dark:bg-bad-soft dark:text-bad',
}

/** Etiqueta compacta de estado o categoría. */
export function Chip({ className, variante = 'default', ...props }: PropsChip) {
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1.5 whitespace-nowrap rounded-full border px-2.5 py-0.5 text-[11.5px] font-semibold',
        clasesChip[variante],
        className,
      )}
      {...props}
    />
  )
}
