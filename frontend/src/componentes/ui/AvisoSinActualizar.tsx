import { AlertTriangle } from 'lucide-react'
import { ErrorApi } from '../../api/cliente'

/** Falló un refresco pero ya había datos: se siguen viendo y se avisa de que pueden estar viejos. */
export function AvisoSinActualizar({ error }: { error?: unknown }) {
  return (
    <div
      role="status"
      className="flex items-start gap-2.5 rounded-[10px] border border-[#f2d3ad] bg-warn-soft px-3.5 py-2 text-xs text-warn dark:border-warn/30"
    >
      <AlertTriangle className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
      <p>
        No se pudo actualizar; se muestran los últimos datos.
        {error instanceof ErrorApi ? ` ${error.mensaje}` : ''}
      </p>
    </div>
  )
}
