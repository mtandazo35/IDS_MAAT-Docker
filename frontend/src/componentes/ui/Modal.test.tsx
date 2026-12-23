import { fireEvent, render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { Aviso } from './Aviso'
import { Confirmar } from './Confirmar'
import { Modal } from './Modal'

describe('Modales UI', () => {
  it('renderiza Modal con título, contenido y botón de cierre', () => {
    const onCerrar = vi.fn()
    render(
      <Modal abierto onCerrar={onCerrar} titulo="Detalle de punto" tamano="lg">
        <p>Contenido del modal</p>
      </Modal>,
    )

    expect(screen.getByRole('dialog', { name: 'Detalle de punto' })).toBeInTheDocument()
    expect(screen.getByRole('heading', { name: 'Detalle de punto' })).toBeInTheDocument()
    expect(screen.getByText('Contenido del modal')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Cerrar' }))
    expect(onCerrar).toHaveBeenCalledTimes(1)
  })

  it('Confirmar ejecuta onConfirmar y onCerrar', () => {
    const onCerrar = vi.fn()
    const onConfirmar = vi.fn()
    render(
      <Confirmar
        abierto
        onCerrar={onCerrar}
        onConfirmar={onConfirmar}
        titulo="Eliminar elemento"
        mensaje="¿Seguro que deseas continuar?"
        textoConfirmar="Sí, eliminar"
        peligro
      />,
    )

    fireEvent.click(screen.getByRole('button', { name: 'Sí, eliminar' }))
    expect(onConfirmar).toHaveBeenCalledTimes(1)

    fireEvent.click(screen.getByRole('button', { name: 'Cancelar' }))
    expect(onCerrar).toHaveBeenCalledTimes(1)
  })

  it('Aviso muestra mensaje y cierra con Entendido', () => {
    const onCerrar = vi.fn()
    render(
      <Aviso
        abierto
        onCerrar={onCerrar}
        titulo="Operación completada"
        mensaje="Se guardaron los cambios."
        tono="ok"
      />,
    )

    expect(screen.getByRole('dialog', { name: 'Operación completada' })).toBeInTheDocument()
    expect(screen.getByRole('heading', { name: 'Operación completada' })).toBeInTheDocument()
    expect(screen.getByText('Se guardaron los cambios.')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Entendido' }))
    expect(onCerrar).toHaveBeenCalledTimes(1)
  })
})
