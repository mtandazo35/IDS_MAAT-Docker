import * as React from 'react'
import { cn } from '../../lib/utils'

export type VarianteBoton = 'primario' | 'peligro' | 'secundario' | 'contorno' | 'fantasma'
export type TamanoBoton = 'sm' | 'md' | 'icono'

export interface PropsBoton extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variante?: VarianteBoton
  tamano?: TamanoBoton
}

const clasesVariante: Record<VarianteBoton, string> = {
  primario:
    'bg-gradient-to-b from-[#3a8af0] to-[#2a78d6] text-white shadow-sm hover:from-[#2a78d6] hover:to-[#1c5cab]',
  peligro:
    'bg-gradient-to-b from-[#d4493a] to-[#c0392b] text-white shadow-sm hover:from-[#c0392b] hover:to-[#9c2f22]',
  secundario: 'bg-surface-2 text-ink border border-line hover:bg-line-2',
  contorno: 'border border-line bg-surface text-ink hover:bg-surface-2',
  fantasma: 'text-ink-2 hover:bg-surface-2 hover:text-ink',
}

const clasesTamano: Record<TamanoBoton, string> = {
  sm: 'h-8 px-3 text-xs rounded-[8px]',
  md: 'h-9 px-4 text-sm rounded-[9px]',
  icono: 'h-9 w-9 p-0 rounded-[9px]',
}

/** Botón estándar del panel IDS. */
export const Boton = React.forwardRef<HTMLButtonElement, PropsBoton>(
  ({ className, variante = 'primario', tamano = 'md', type = 'button', ...props }, ref) => (
    <button
      ref={ref}
      type={type}
      className={cn(
        'toque relative inline-flex cursor-pointer items-center justify-center gap-2 whitespace-nowrap font-semibold transition-[color,background-color,border-color,scale] active:scale-[0.97] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50 disabled:pointer-events-none disabled:opacity-50 [&_svg]:size-4 [&_svg]:shrink-0',
        clasesVariante[variante],
        clasesTamano[tamano],
        className,
      )}
      {...props}
    />
  ),
)
Boton.displayName = 'Boton'
