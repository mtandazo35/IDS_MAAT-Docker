import { type Nivel } from '../../lib/niveles'
import { Chip } from '../ui/Chip'

const VARIANTE = { bajo: 'ok', medio: 'warn', alto: 'bad' } as const
const TEXTO = { bajo: 'Bajo', medio: 'Medio', alto: 'Alto' } as const

/** Riesgo de un atacante con los colores de todo el panel: verde bajo, naranja medio y rojo alto. */
export function ChipNivel({ nivel, puntos }: { nivel: Nivel; puntos: number }) {
  return (
    <Chip variante={VARIANTE[nivel]} title={`Riesgo ${puntos} de 100`}>
      {TEXTO[nivel]} · {puntos}
    </Chip>
  )
}
