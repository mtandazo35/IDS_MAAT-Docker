import { fireEvent, render, screen } from '@testing-library/react'
import { beforeEach, describe, expect, it } from 'vitest'
import { Tabla, Td, Th } from './Tabla'

function EjemploTabla() {
  return (
    <Tabla id="prueba-tabla">
      <thead>
        <tr>
          <Th>IP</Th>
          <Th>País</Th>
          <Th>Alertas</Th>
        </tr>
      </thead>
      <tbody>
        <tr>
          <Td>192.0.2.10</Td>
          <Td>Ecuador</Td>
          <Td valor={15}>15</Td>
        </tr>
        <tr>
          <Td>192.0.2.20</Td>
          <Td>Colombia</Td>
          <Td valor={40}>40</Td>
        </tr>
      </tbody>
    </Tabla>
  )
}

describe('Tabla', () => {
  beforeEach(() => {
    localStorage.clear()
  })

  it('mueve columnas con Alt+ArrowRight, recuerda en localStorage y restablece', () => {
    render(<EjemploTabla />)

    const cabecerasAntes = screen.getAllByRole('columnheader')
    expect(cabecerasAntes[0]).toHaveTextContent('IP')
    expect(cabecerasAntes[1]).toHaveTextContent('País')

    fireEvent.keyDown(cabecerasAntes[0], { key: 'ArrowRight', altKey: true })

    const cabecerasDespues = screen.getAllByRole('columnheader')
    expect(cabecerasDespues[0]).toHaveTextContent('País')
    expect(cabecerasDespues[1]).toHaveTextContent('IP')
    expect(localStorage.getItem('ids-tabla:prueba-tabla:columnas')).toBe('[1,0,2]')

    const btnRestablecer = screen.getByRole('button', { name: /Restablecer columnas/i })
    fireEvent.click(btnRestablecer)
    expect(screen.getAllByRole('columnheader')[0]).toHaveTextContent('IP')
    expect(localStorage.getItem('ids-tabla:prueba-tabla:columnas')).toBeNull()
  })

  it('ajusta el ancho de una columna con el tirador y lo recuerda en localStorage', () => {
    render(<EjemploTabla />)

    const tiradores = screen.getAllByRole('separator', { name: 'Ancho de la columna' })
    fireEvent.keyDown(tiradores[0], { key: 'ArrowRight' })

    expect(localStorage.getItem('ids-tabla:prueba-tabla:anchos')).not.toBeNull()

    fireEvent.doubleClick(tiradores[0])
    expect(localStorage.getItem('ids-tabla:prueba-tabla:anchos')).toBeNull()
  })

  it('oculta columnas desde el menú y persiste la elección en localStorage', async () => {
    render(<EjemploTabla />)

    const btnColumnas = screen.getByRole('button', { name: 'Columnas' })
    fireEvent.pointerDown(btnColumnas)
    fireEvent.click(btnColumnas)

    const opcionPais = await screen.findByRole('menuitemcheckbox', { name: 'País' })
    fireEvent.click(opcionPais)

    expect(localStorage.getItem('ids-columnas-ocultas:prueba-tabla')).toBe('[1]')
    expect(screen.queryByRole('columnheader', { name: /País/i })).not.toBeInTheDocument()
  })
})
