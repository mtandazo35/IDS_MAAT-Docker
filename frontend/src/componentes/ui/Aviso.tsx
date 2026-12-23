import * as React from 'react'
import { AlertCircle, CheckCircle2, Info } from 'lucide-react'
import { Boton } from './Boton'
import { Modal } from './Modal'

export type TonoAviso = 'ok' | 'bad' | 'info'

export interface PropsAviso {
  abierto: boolean
  onCerrar: () => void
  titulo: string
  mensaje: React.ReactNode
  tono?: TonoAviso
  textoAceptar?: string
}

const iconos: Record<TonoAviso, React.ReactNode> = {
  ok: <CheckCircle2 className="size-5 shrink-0 text-ok" aria-hidden="true" />,
  bad: <AlertCircle className="size-5 shrink-0 text-bad" aria-hidden="true" />,
  info: <Info className="size-5 shrink-0 text-brand" aria-hidden="true" />,
}

/** Modal informativo para mostrar resultados o errores de la API. */
export function Aviso({
  abierto,
  onCerrar,
  titulo,
  mensaje,
  tono = 'info',
  textoAceptar = 'Entendido',
}: PropsAviso) {
  return (
    <Modal
      abierto={abierto}
      onCerrar={onCerrar}
      titulo={titulo}
      tamano="sm"
      pie={
        <Boton variante="primario" onClick={onCerrar}>
          {textoAceptar}
        </Boton>
      }
    >
      <div className="flex items-start gap-3 text-sm leading-relaxed text-ink-2">
        {iconos[tono]}
        <div className="min-w-0 flex-1">{mensaje}</div>
      </div>
    </Modal>
  )
}
