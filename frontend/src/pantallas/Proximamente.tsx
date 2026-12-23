import { ExternalLink, Hammer } from 'lucide-react'
import { Tarjeta, TarjetaCuerpo } from '../componentes/ui/Tarjeta'

export interface PropsProximamente {
  titulo: string
  rutaVieja: string
}

/** Pantalla temporal para secciones aún no migradas que enlaza al panel clásico. */
export function Proximamente({ titulo, rutaVieja }: PropsProximamente) {
  return (
    <Tarjeta className="mx-auto max-w-lg">
      <TarjetaCuerpo className="flex flex-col items-center py-10 text-center">
        <div className="mb-3 flex size-12 items-center justify-center rounded-full bg-brand-soft text-brand">
          <Hammer className="size-6" aria-hidden="true" />
        </div>
        <h2 className="text-lg font-bold text-ink">{titulo} — Próximamente</h2>
        <p className="mt-1.5 text-sm text-ink-2">
          Esta sección estará disponible en el panel nuevo en un próximo bloque. Mientras tanto,
          puedes usar la pantalla clásica.
        </p>
        <a
          href={rutaVieja}
          className="mt-5 inline-flex items-center gap-2 rounded-[9px] bg-gradient-to-b from-[#3a8af0] to-[#2a78d6] px-4 py-2 text-sm font-semibold text-white shadow-sm hover:from-[#2a78d6] hover:to-[#1c5cab]"
        >
          Ir a la pantalla clásica ({rutaVieja})
          <ExternalLink className="size-4" aria-hidden="true" />
        </a>
      </TarjetaCuerpo>
    </Tarjeta>
  )
}
