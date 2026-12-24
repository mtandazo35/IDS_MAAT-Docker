import { Loader2, Power } from 'lucide-react'
import type { PuntoDnsIds } from '../../api/ajustes'
import { Boton } from '../ui/Boton'
import { Copiar } from '../ui/Copiar'
import { Punto } from '../ui/Punto'
import { Tabla, Td, Th } from '../ui/Tabla'

/** El DNS del IDS de cada punto con túnel: estado real y su propio botón. */
export function TablaDnsPuntos({
  puntos,
  ocupado,
  onCambiar,
}: {
  puntos: PuntoDnsIds[]
  ocupado: boolean
  onCambiar: (punto: PuntoDnsIds) => void
}) {
  return (
    <Tabla pareja id="ajustes-dnsids-puntos">
      <thead>
        <tr>
          <Th peso={1.7}>Cliente</Th>
          <Th peso={1.6} title="El DNS que se pone en su MikroTik">IP del DNS</Th>
          <Th peso={1.4}>Estado</Th>
          <Th peso={1.2} sinOrden>Acción</Th>
        </tr>
      </thead>
      <tbody>
        {puntos.map((p) => (
          <tr key={p.pid}>
            <Td className="font-semibold text-ink">{p.nombre}</Td>
            <Td>
              <Copiar texto={p.sensor} flotante className="text-xs" />
            </Td>
            <Td valor={p.dns ? 1 : 0}>
              {p.cambio ? (
                <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-ink-2">
                  <Loader2 className="size-3.5 animate-spin" aria-hidden="true" />
                  {p.cambio === 'encender' ? 'Encendiendo…' : 'Apagando…'}
                </span>
              ) : (
                <Punto tono={p.dns ? 'ok' : 'muted'} className="text-xs font-bold">
                  {p.dns === null ? 'Desconocido' : p.dns ? 'Encendido' : 'Apagado'}
                </Punto>
              )}
              {p.fallo && !p.cambio && (
                <span
                  className="mt-0.5 block max-w-[22rem] truncate text-xs text-bad"
                  title={p.fallo}
                >
                  No se pudo: {p.fallo}
                </span>
              )}
            </Td>
            <Td>
              <Boton
                type="button"
                tamano="sm"
                variante={p.dns ? 'contorno' : 'primario'}
                className="w-28"
                disabled={ocupado || Boolean(p.cambio) || p.dns === null}
                aria-label={`${p.dns ? 'Apagar' : 'Encender'} el DNS de ${p.nombre}`}
                onClick={() => onCambiar(p)}
              >
                <Power className="size-3.5" aria-hidden="true" />
                {p.dns ? 'Apagar' : 'Encender'}
              </Boton>
            </Td>
          </tr>
        ))}
      </tbody>
    </Tabla>
  )
}
