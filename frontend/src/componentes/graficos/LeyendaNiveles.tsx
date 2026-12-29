import { COLOR_NIVEL, type Nivel } from '../../lib/niveles'
import { cn } from '../../lib/utils'

const TEXTO: Record<Nivel, string> = {
  bajo: 'Bajo',
  medio: 'Medio (desde el 35 % del pico)',
  alto: 'Alto (desde el 70 %)',
}

/**
 * Qué significa cada color de los gráficos de ataques: el mismo en todas las pantallas. Con `onElegir`, pulsar un
 * nivel lo resalta en el gráfico y volver a pulsarlo lo suelta.
 */
export function LeyendaNiveles({
  elegido = null,
  onElegir,
}: {
  elegido?: Nivel | null
  onElegir?: (nivel: Nivel | null) => void
}) {
  return (['bajo', 'medio', 'alto'] as const).map((nivel) => {
    const contenido = (
      <>
        <span aria-hidden="true" className="size-2.5 rounded-[3px]" style={{ backgroundColor: COLOR_NIVEL[nivel] }} />
        {TEXTO[nivel]}
      </>
    )
    return onElegir ? (
      <button
        key={nivel}
        type="button"
        aria-pressed={elegido === nivel}
        title="Resaltar solo este nivel"
        onClick={() => onElegir(elegido === nivel ? null : nivel)}
        className={cn(
          'toque relative inline-flex cursor-pointer items-center gap-1.5 rounded-full border border-transparent px-2 py-0.5 transition-colors hover:bg-surface-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50',
          elegido === nivel && 'border-line bg-surface-2 font-semibold text-ink',
        )}
      >
        {contenido}
      </button>
    ) : (
      <span key={nivel} className="inline-flex items-center gap-1.5">
        {contenido}
      </span>
    )
  })
}
