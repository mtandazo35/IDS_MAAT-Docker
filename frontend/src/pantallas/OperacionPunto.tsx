import { ArrowLeft } from 'lucide-react'
import { Link, useParams } from 'react-router-dom'
import { ContenidoOperacion } from '../componentes/puntos/ModalOperacion'
import { Tarjeta, TarjetaCabecera, TarjetaCuerpo, TarjetaTitulo } from '../componentes/ui/Tarjeta'
import { useSesion } from '../contexto/SesionContexto'

/** Página independiente de seguimiento de una operación (`/app/puntos/operaciones/:opId`). */
export function OperacionPunto() {
  const { opId = '' } = useParams()
  const { puede } = useSesion()

  if (!puede('puntos.ver')) {
    return (
      <Tarjeta className="p-6">
        <h2 className="text-lg font-bold text-ink">Sin permiso</h2>
        <p className="mt-1 text-sm text-ink-2">
          Tus permisos no incluyen el apartado de Puntos.
        </p>
      </Tarjeta>
    )
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="text-[22px] font-extrabold tracking-tight text-ink">Avance de la operación</h2>
        <Link
          to="/puntos"
          className="inline-flex h-9 items-center justify-center gap-2 rounded-[9px] border border-line bg-surface px-4 text-sm font-semibold text-ink transition-colors hover:bg-surface-2"
        >
          <ArrowLeft className="size-4" aria-hidden="true" />
          Volver a Puntos
        </Link>
      </div>

      <Tarjeta>
        <TarjetaCabecera>
          <TarjetaTitulo>Estado de la operación</TarjetaTitulo>
        </TarjetaCabecera>
        <TarjetaCuerpo>
          {opId ? (
            <ContenidoOperacion opId={opId} />
          ) : (
            <p className="text-sm text-ink-2">No se especificó ninguna operación.</p>
          )}
        </TarjetaCuerpo>
      </Tarjeta>
    </div>
  )
}
