import * as React from 'react'
import * as DialogPrimitive from '@radix-ui/react-dialog'
import { X } from 'lucide-react'
import { cn } from '../../lib/utils'

export type TamanoModal = 'sm' | 'md' | 'lg' | 'xl'

const anchoModal: Record<TamanoModal, string> = {
  sm: 'max-w-[24rem]',
  md: 'max-w-[28rem]',
  lg: 'max-w-[36rem]',
  xl: 'max-w-[50rem]',
}

export interface PropsModal {
  abierto: boolean
  onCerrar: () => void
  titulo: string
  descripcion?: string
  tamano?: TamanoModal
  pie?: React.ReactNode
  /** El pie se queda a la vista aunque el contenido se desplace. */
  pieFijo?: boolean
  children: React.ReactNode
  className?: string
}

/** Ventana modal accesible basada en Radix Dialog. */
export function Modal({
  abierto,
  onCerrar,
  titulo,
  descripcion,
  tamano = 'md',
  pie,
  pieFijo = false,
  children,
  className,
}: PropsModal) {
  return (
    <DialogPrimitive.Root open={abierto} onOpenChange={(open) => { if (!open) onCerrar() }}>
      <DialogPrimitive.Portal>
        <DialogPrimitive.Overlay className="fixed inset-0 z-50 bg-black/55 velo" />
        <DialogPrimitive.Content
          className={cn(
            'ventana fixed left-1/2 top-1/2 z-50 grid max-h-[90dvh] w-[calc(100vw-2rem)] -translate-x-1/2 -translate-y-1/2 grid-cols-[minmax(0,1fr)] gap-4 overflow-y-auto rounded-[16px] border border-line bg-surface p-5 text-ink shadow-[var(--ids-shadow-2)]',
            anchoModal[tamano],
            className,
          )}
          // sin descripción no se repite el título en un texto oculto (las pruebas lo veían dos veces)
          {...(descripcion ? {} : { 'aria-describedby': undefined })}
        >
          <div className="space-y-1 pr-7">
            <DialogPrimitive.Title className="text-lg font-bold leading-tight text-ink">
              {titulo}
            </DialogPrimitive.Title>
            {descripcion ? (
              <DialogPrimitive.Description className="text-sm text-ink-2">
                {descripcion}
              </DialogPrimitive.Description>
            ) : null}
          </div>
          <div className="min-w-0">{children}</div>
          {pie && (
            <div
              className={cn(
                'flex flex-col-reverse gap-2 sm:flex-row sm:justify-end',
                pieFijo && 'sticky -bottom-5 -mx-5 -mb-5 border-t border-line-2 bg-surface px-5 py-3',
              )}
            >
              {pie}
            </div>
          )}
          <DialogPrimitive.Close
            aria-label="Cerrar"
            className="absolute right-4 top-4 cursor-pointer rounded-md p-1 text-ink-3 transition-colors hover:bg-surface-2 hover:text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50"
          >
            <X className="size-4" />
          </DialogPrimitive.Close>
        </DialogPrimitive.Content>
      </DialogPrimitive.Portal>
    </DialogPrimitive.Root>
  )
}
