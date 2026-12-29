import * as React from 'react'
import { AlertTriangle, RotateCcw } from 'lucide-react'
import { Boton } from './ui/Boton'

interface Props {
  /** Al cambiar (la dirección de la pantalla) se vuelve a intentar: el fallo de una no se queda en las demás. */
  clave: string
  children: React.ReactNode
}

interface Estado {
  error: Error | null
  clave: string
}

/** Si una pantalla falla al dibujarse, se dice y se ofrece salida; sin esto quedaba la página en blanco. */
export class ErrorPantalla extends React.Component<Props, Estado> {
  state: Estado = { error: null, clave: this.props.clave }

  static getDerivedStateFromError(error: unknown): Partial<Estado> {
    return { error: error instanceof Error ? error : new Error(String(error)) }
  }

  static getDerivedStateFromProps(props: Props, estado: Estado): Partial<Estado> | null {
    return props.clave === estado.clave ? null : { error: null, clave: props.clave }
  }

  render() {
    const { error } = this.state
    if (!error) return this.props.children
    return (
      <div role="alert" className="mx-auto max-w-lg rounded-[14px] border border-line bg-surface p-6 text-center text-ink">
        <AlertTriangle className="mx-auto size-8 text-warn" aria-hidden="true" />
        <h2 className="mt-3 text-lg font-bold">Esta pantalla no se pudo mostrar</h2>
        <p className="mt-1 text-sm text-ink-2">
          El resto del panel y la vigilancia de la red siguen funcionando. Prueba a recargar; si vuelve a pasar,
          envía este texto a soporte.
        </p>
        <p className="mt-3 break-words rounded-[10px] bg-surface-2 p-3 text-left font-mono text-xs text-ink-2">
          {error.message || error.name}
        </p>
        <Boton className="mt-4" onClick={() => window.location.reload()}>
          <RotateCcw aria-hidden="true" />
          Recargar
        </Boton>
      </div>
    )
  }
}
