import * as React from 'react'
import { HelpCircle } from 'lucide-react'
import * as Popover from '@radix-ui/react-popover'
import { cn } from '../../lib/utils'
import { NumeroAnimado } from './NumeroAnimado'
import type { TonoPunto } from './Punto'

export interface PropsKpi {
  valor: React.ReactNode
  etiqueta: string
  tono?: TonoPunto
  ayuda?: string
  className?: string
}

const colorMarcador: Record<TonoPunto, string> = {
  ok: 'bg-ok',
  warn: 'bg-warn',
  bad: 'bg-bad',
  brand: 'bg-brand',
  muted: 'bg-ink-3',
}

/** Tarjeta de indicador numérico clave (KPI). */
export function Kpi({ valor, etiqueta, tono, ayuda, className }: PropsKpi) {
  return (
    <div
      className={cn(
        'relative rounded-[14px] border border-line bg-surface p-4 shadow-[var(--ids-shadow-1)] transition-[box-shadow,translate] duration-200 hover:-translate-y-0.5 hover:shadow-[var(--ids-shadow-2)]',
        className,
      )}
    >
      {ayuda && (
        <Popover.Root>
          <Popover.Trigger asChild>
            <button
              type="button"
              aria-label={`Ayuda sobre ${etiqueta}`}
              className="toque absolute right-3 top-3 inline-flex size-5 cursor-pointer items-center justify-center rounded-full text-ink-3 hover:text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50"
            >
              <HelpCircle className="size-4" />
            </button>
          </Popover.Trigger>
          <Popover.Portal>
            <Popover.Content
              side="bottom"
              align="end"
              sideOffset={6}
              className="z-50 max-w-xs rounded-[10px] border border-line bg-surface p-3 text-xs leading-relaxed text-ink-2 shadow-[var(--ids-shadow-2)]"
            >
              {ayuda}
              <Popover.Arrow className="fill-line" />
            </Popover.Content>
          </Popover.Portal>
        </Popover.Root>
      )}
      <div className="text-[22px] font-extrabold sm:text-[28px] leading-none tracking-tight text-ink tabular-nums">
        {typeof valor === 'string' || typeof valor === 'number' ? <NumeroAnimado valor={valor} /> : valor}
      </div>
      <div className="mt-2 flex items-center gap-2 text-xs font-medium text-ink-2">
        {tono && <span aria-hidden="true" className={cn('inline-block size-2.5 shrink-0 rounded-[3px]', colorMarcador[tono])} />}
        <span>{etiqueta}</span>
      </div>
    </div>
  )
}
