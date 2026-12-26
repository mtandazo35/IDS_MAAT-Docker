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

const PREFIJO_PLEGADO = 'ids-tarjeta-abierta:'

/** Tarjeta que se despliega: cerrada de serie y cada navegador recuerda cómo la dejó el usuario. */
export function usePlegable(id: string, abiertaDeSerie = false): [boolean, () => void] {
  const [abierta, setAbierta] = React.useState<boolean>(() => {
    try {
      const v = localStorage.getItem(PREFIJO_PLEGADO + id)
      return v === null ? abiertaDeSerie : v === '1'
    } catch {
      return abiertaDeSerie
    }
  })
  const alternar = React.useCallback(() => {
    setAbierta((a) => {
      try {
        localStorage.setItem(PREFIJO_PLEGADO + id, a ? '0' : '1')
      } catch {
        // Sin almacenamiento disponible: vale hasta recargar.
      }
      return !a
    })
  }, [id])
  return [abierta, alternar]
}

/** Título que abre y cierra el contenido de su tarjeta (el nombre accesible del encabezado no cambia). */
export function TarjetaTituloPlegable({
  abierta,
  onAlternar,
  controla,
  children,
}: {
  abierta: boolean
  onAlternar: () => void
  controla: string
  children: React.ReactNode
}) {
  return (
    <TarjetaTitulo>
      <button
        type="button"
        aria-expanded={abierta}
        aria-controls={controla}
        onClick={onAlternar}
        title={abierta ? 'Ocultar la lista' : 'Mostrar la lista'}
        className="-ml-1 inline-flex items-center gap-1.5 rounded-[6px] px-1 text-left hover:text-brand focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50"
      >
        <svg
          aria-hidden="true"
          viewBox="0 0 16 16"
          className={cn('size-4 shrink-0 text-ink-3 transition-transform', abierta && 'rotate-90')}
        >
          <path d="M6 3.5 10.5 8 6 12.5" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
        {children}
      </button>
    </TarjetaTitulo>
  )
}

export function TarjetaCuerpo({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return <div className={cn('p-4', className)} {...props} />
}
