import { fireEvent, render, screen } from '@testing-library/react'
import { beforeEach, describe, expect, it } from 'vitest'
import { anchoMinimoCabecera, MINIMO_TEXTO_CH, Tabla, Td, Th } from './Tabla'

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
    fireEvent.keyDown(btnColumnas, { key: 'Enter' })

    const opcionPais = await screen.findByRole('menuitemcheckbox', { name: 'País' })
    fireEvent.click(opcionPais)

    expect(localStorage.getItem('ids-columnas-ocultas:prueba-tabla')).toBe('[1]')
    expect(screen.queryByRole('columnheader', { name: /País/i })).not.toBeInTheDocument()
  })

  it('el ancho mínimo de una columna de texto no baja de su cabecera ni de 8 caracteres', () => {
    expect(MINIMO_TEXTO_CH).toBe(8)
    expect(anchoMinimoCabecera('Motivo')).toBe('calc(8ch + 48px)')
    expect(anchoMinimoCabecera('Motivo y evidencia')).toBe(`calc(${Math.ceil(18 * 1.15)}ch + 48px)`)
  })

  it('reparte el sobrante entre las columnas de texto y no entre las numéricas', () => {
    render(
      <Tabla id="prueba-texto">
        <thead>
          <tr>
            <Th>IP</Th>
            <Th encoge>Motivo</Th>
            <Th>Firma</Th>
            <Th>Alertas</Th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <Td>192.0.2.10</Td>
            <Td encoge>Escaneo de puertos</Td>
            <Td encoge>ET SCAN algo largo</Td>
            <Td valor={3}>3</Td>
          </tr>
        </tbody>
      </Tabla>,
    )
    const [ip, motivo, firma, alertas] = screen.getAllByRole('columnheader')
    // «Firma» encoge porque sus celdas encogen, aunque la cabecera no lo diga
    expect(motivo.style.width).toBe('50%')
    expect(firma.style.width).toBe('50%')
    expect(ip.style.width).toBe('')
    expect(alertas.style.width).toBe('')
  })

  it('el ancho elegido con el tirador manda sobre el reparto automático y se recuerda', () => {
    render(
      <Tabla id="prueba-texto-2">
        <thead>
          <tr>
            <Th encoge>Motivo</Th>
            <Th encoge>Firma</Th>
            <Th>Alertas</Th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <Td encoge>Escaneo</Td>
            <Td encoge>ET SCAN</Td>
            <Td valor={3}>3</Td>
          </tr>
        </tbody>
      </Tabla>,
    )
    const tiradores = screen.getAllByRole('separator', { name: 'Ancho de la columna' })
    fireEvent.keyDown(tiradores[0], { key: 'ArrowRight' })
    const [motivo, firma] = screen.getAllByRole('columnheader')
    expect(motivo.style.width).toMatch(/px$/)
    expect(motivo.style.minWidth).toBe('')
    // el sobrante pasa entero a la otra columna de texto
    expect(firma.style.width).toBe('100%')
    expect(JSON.parse(localStorage.getItem('ids-tabla:prueba-texto-2:anchos') ?? '{}')).toHaveProperty('0')

    fireEvent.doubleClick(tiradores[0])
    const [motivo2, firma2] = screen.getAllByRole('columnheader')
    expect(motivo2.style.width).toBe('50%')
    expect(firma2.style.width).toBe('50%')
  })

  it('recupera de localStorage el ancho recordado de una columna de texto', () => {
    localStorage.setItem('ids-tabla:prueba-texto-3:anchos', JSON.stringify({ 0: 200 }))
    render(
      <Tabla id="prueba-texto-3">
        <thead>
          <tr>
            <Th encoge>Motivo</Th>
            <Th>Alertas</Th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <Td encoge>Escaneo</Td>
            <Td valor={3}>3</Td>
          </tr>
        </tbody>
      </Tabla>,
    )
    const [motivo] = screen.getAllByRole('columnheader')
    expect(motivo.style.width).toBe('200px')
  })

  it('una tabla pareja reparte el ancho por pesos, no por contenido', () => {
    render(
      <Tabla id="prueba-pareja" pareja>
        <thead>
          <tr>
            <Th peso={3}>Firma</Th>
            <Th>Alertas</Th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <Td encoge>ET SCAN algo largo</Td>
            <Td valor={3}>3</Td>
          </tr>
        </tbody>
      </Tabla>,
    )
    const [firma, alertas] = screen.getAllByRole('columnheader')
    expect(firma.style.getPropertyValue('--ids-reparto')).toContain('* 0.7500')
    expect(alertas.style.getPropertyValue('--ids-reparto')).toContain('* 0.2500')
    expect(firma.style.width).toBe('')
  })
})
