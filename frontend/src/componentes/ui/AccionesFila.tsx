import * as React from 'react'
import type { LucideIcon } from 'lucide-react'
import { cn } from '../../lib/utils'
import { Boton } from './Boton'

export interface AccionFila {
  texto: string
  icono: LucideIcon
  onSelect: () => void
  peligro?: boolean
  deshabilitada?: boolean
  separadoAntes?: boolean
}

export interface PropsAccionesFila {
  principal?: React.ReactNode
  acciones: AccionFila[]
  sujeto: string
}

/** Acciones en línea para una fila de tabla: botón principal opcional e iconos de acción. */
export function AccionesFila({ principal, acciones, sujeto }: PropsAccionesFila) {
  return (
    <div className="flex flex-nowrap items-center justify-center gap-0.5 whitespace-nowrap">
      {principal && <div className="mr-1.5">{principal}</div>}
      {acciones.map((a) => (
        <React.Fragment key={a.texto}>
          {a.separadoAntes && <span aria-hidden="true" className="mx-1 h-4 w-px bg-line" />}
          <Boton
            type="button"
            tamano="icono"
            variante="fantasma"
            title={a.texto}
            aria-label={`${a.texto}: ${sujeto}`}
            disabled={a.deshabilitada}
            onClick={a.onSelect}
            className={cn(
              'size-8 text-ink-2 hover:text-ink',
              a.peligro && 'hover:bg-bad-soft hover:text-bad focus-visible:text-bad',
            )}
          >
            <a.icono aria-hidden="true" className="size-4" />
          </Boton>
        </React.Fragment>
      ))}
    </div>
  )
}
