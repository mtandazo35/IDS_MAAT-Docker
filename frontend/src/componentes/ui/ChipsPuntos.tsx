import { Chip } from './Chip'

/** Clientes (puntos) de una fila en poco sitio: el primero y «+N»; `detalle` sale al pasar el ratón. */
export function ChipsPuntos({ nombres, detalle }: { nombres: string[]; detalle?: string }) {
  if (nombres.length === 0) return <span className="text-ink-3">—</span>
  return (
    <span className="inline-flex items-center gap-1" title={detalle ?? nombres.join('\n')}>
      <Chip variante="nodo">{nombres[0]}</Chip>
      {nombres.length > 1 && <Chip variante="muted">+{nombres.length - 1}</Chip>}
    </span>
  )
}
