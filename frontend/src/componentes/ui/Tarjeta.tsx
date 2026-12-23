import * as React from 'react'
import { cn } from '../../lib/utils'

export type PropsTarjeta = React.HTMLAttributes<HTMLDivElement>

/** Contenedor de tarjeta con borde y sombra del tema IDS. */
export function Tarjeta({ className, ...props }: PropsTarjeta) {
  return (
    <div
      className={cn(
        'rounded-[14px] border border-line bg-surface text-ink shadow-[var(--ids-shadow-1)]',
        className,
      )}
      {...props}
    />
  )
}

export function TarjetaCabecera({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return <div className={cn('flex flex-wrap items-center justify-between gap-2 border-b border-line-2 px-4 py-3', className)} {...props} />
}

export function TarjetaTitulo({ className, ...props }: React.HTMLAttributes<HTMLHeadingElement>) {
  return <h2 className={cn('text-base font-bold tracking-tight text-ink', className)} {...props} />
}

export function TarjetaCuerpo({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return <div className={cn('p-4', className)} {...props} />
}
