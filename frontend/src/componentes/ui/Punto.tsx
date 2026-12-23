import * as React from 'react'
import { cn } from '../../lib/utils'

export type TonoPunto = 'ok' | 'warn' | 'bad' | 'brand' | 'muted'

export interface PropsPunto {
  tono?: TonoPunto
  late?: boolean
  children?: React.ReactNode
  className?: string
  title?: string
}

const colorPunto: Record<TonoPunto, string> = {
  ok: 'bg-ok',
  warn: 'bg-warn',
  bad: 'bg-bad',
  brand: 'bg-brand',
  muted: 'bg-ink-3',
}

/** Indicador de estado compacto con punto de color opcionalmente animado. */
export function Punto({ tono = 'muted', late = false, children, className, title }: PropsPunto) {
  return (
    <span title={title} className={cn('inline-flex items-baseline gap-1.5 whitespace-nowrap text-sm', className)}>
      <span className="relative flex size-2 shrink-0 self-center" aria-hidden="true">
        {late && (
          <span
            className={cn(
              'absolute inline-flex size-full rounded-full opacity-65 motion-safe:animate-ping',
              colorPunto[tono],
            )}
          />
        )}
        <span className={cn('relative inline-flex size-2 rounded-full', colorPunto[tono])} />
      </span>
      {children}
    </span>
  )
}
