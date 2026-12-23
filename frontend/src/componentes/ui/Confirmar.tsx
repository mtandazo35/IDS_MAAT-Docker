import * as React from 'react'
import { Boton } from './Boton'
import { Modal } from './Modal'

export interface PropsConfirmar {
  abierto: boolean
  onCerrar: () => void
  onConfirmar: () => void | Promise<void>
  titulo: string
  mensaje: React.ReactNode
  textoConfirmar?: string
  textoCancelar?: string
  peligro?: boolean
  ocupado?: boolean
}

/** Modal de confirmación para acciones que modifican o eliminan datos. */
export function Confirmar({
  abierto,
  onCerrar,
  onConfirmar,
  titulo,
  mensaje,
  textoConfirmar = 'Confirmar',
  textoCancelar = 'Cancelar',
  peligro = false,
  ocupado = false,
}: PropsConfirmar) {
  return (
    <Modal
      abierto={abierto}
      onCerrar={onCerrar}
      titulo={titulo}
      tamano="sm"
      pie={
        <>
          <Boton variante="contorno" onClick={onCerrar} disabled={ocupado}>
            {textoCancelar}
          </Boton>
          <Boton
            variante={peligro ? 'peligro' : 'primario'}
            onClick={onConfirmar}
            disabled={ocupado}
          >
            {ocupado ? 'Procesando…' : textoConfirmar}
          </Boton>
        </>
      }
    >
      <div className="text-sm leading-relaxed text-ink-2">{mensaje}</div>
    </Modal>
  )
}
