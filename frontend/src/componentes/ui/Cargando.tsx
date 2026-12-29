import { Loader2 } from 'lucide-react'
import { TarjetaCuerpo } from './Tarjeta'

/** Mientras llegan los datos: el texto de siempre sobre la silueta de lo que va a salir. */
export function Cargando({ texto }: { texto: string }) {
  return (
    <TarjetaCuerpo className="space-y-4 py-6">
      <p className="flex items-center justify-center gap-2 text-sm text-ink-2">
        <Loader2 className="size-4 animate-spin" aria-hidden="true" />
        {texto}
      </p>
      <div aria-hidden="true" className="silueta space-y-2.5">
        {[100, 92, 97, 84, 90].map((ancho, i) => (
          <div key={i} className="h-7 rounded-[8px] bg-surface-2" style={{ width: `${ancho}%` }} />
        ))}
      </div>
    </TarjetaCuerpo>
  )
}
