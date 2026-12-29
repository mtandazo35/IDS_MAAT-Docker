import { COLOR_NIVEL, type Nivel } from '../../lib/niveles'

const TEXTO: Record<Nivel, string> = {
  bajo: 'Bajo',
  medio: 'Medio (desde el 35 % del pico)',
  alto: 'Alto (desde el 70 %)',
}

/** Qué significa cada color de los gráficos de ataques: el mismo en todas las pantallas. */
export function LeyendaNiveles({ textos = TEXTO }: { textos?: Record<Nivel, string> }) {
  return (['bajo', 'medio', 'alto'] as const).map((nivel) => (
    <span key={nivel} className="inline-flex items-center gap-1.5">
      <span aria-hidden="true" className="size-2.5 rounded-[3px]" style={{ backgroundColor: COLOR_NIVEL[nivel] }} />
      {textos[nivel]}
    </span>
  ))
}
