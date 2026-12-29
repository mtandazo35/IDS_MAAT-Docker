import type { FeedsRespuesta } from '../../api/ajustes'
import { Chip, type VarianteChip } from '../ui/Chip'
import { Tabla, Td, Th } from '../ui/Tabla'
import { Tarjeta, TarjetaCabecera, TarjetaCuerpo, TarjetaTitulo } from '../ui/Tarjeta'

const VARIANTE: Record<string, VarianteChip> = {
  aprobado: 'ok',
  condicionado: 'warn',
  pendiente: 'warn',
  prohibido: 'bad',
}

function fecha(iso: string): string {
  const [a, m, d] = iso.split('-')
  return a && m && d ? `${d}/${m}/${a}` : '—'
}

/** Licencia de cada fuente y qué hace con ella la edición del servidor (issue #23). Solo informa: la edición la cambia root. */
export function TarjetaLicencias({ licencias }: { licencias: NonNullable<FeedsRespuesta['licencias']> }) {
  const comercial = licencias.edicion !== 'laboratorio'
  return (
    <Tarjeta>
      <TarjetaCabecera>
        <TarjetaTitulo>Licencias de las fuentes</TarjetaTitulo>
        <Chip variante={comercial ? 'nodo' : 'muted'}>Edición {licencias.edicion}</Chip>
      </TarjetaCabecera>
      <TarjetaCuerpo>
        <p className="text-xs text-ink-2">
          {comercial
            ? 'Solo se usan las fuentes aprobadas o autorizadas en este servidor. Las demás no se descargan ni se consultan.'
            : 'En esta edición se usan todas. La columna «Uso comercial» dice qué pasaría en la edición comercial.'}{' '}
          Es una revisión técnica, no jurídica.
        </p>
      </TarjetaCuerpo>
      {licencias.fuentes.length === 0 ? (
        <TarjetaCuerpo>
          <p className="text-sm text-bad">No se pudo leer el registro de licencias.</p>
        </TarjetaCuerpo>
      ) : (
        <Tabla pareja id="ajustes-licencias">
          <thead>
            <tr>
              <Th peso={1.6}>Fuente</Th>
              <Th peso={1.4}>Licencia</Th>
              <Th peso={1.3}>Uso comercial</Th>
              <Th peso={3}>Motivo</Th>
              <Th peso={1}>Revisada</Th>
            </tr>
          </thead>
          <tbody>
            {licencias.fuentes.map((f) => (
              <tr key={f.id}>
                <Td valor={f.nombre} title={[f.nombre, f.atribucion].filter(Boolean).join(' · ')} className="text-xs font-semibold">
                  {f.nombre}
                  {f.atribucion && <span className="block text-[10.5px] font-normal text-ink-3">{f.atribucion}</span>}
                </Td>
                <Td valor={f.licencia} title={f.licencia} className="text-xs">
                  {f.licencia}
                </Td>
                <Td valor={f.estado}>
                  <div className="flex flex-wrap items-center gap-1">
                    <Chip variante={VARIANTE[f.estado] ?? 'muted'}>{f.estado}</Chip>
                    {f.autorizada && <Chip variante="ok">autorizada aquí</Chip>}
                    {!f.permitida && <Chip variante="bad">bloqueada</Chip>}
                  </div>
                </Td>
                <Td valor={f.motivo} title={f.motivo} className="text-xs text-ink-2">
                  {f.motivo}
                </Td>
                <Td valor={f.revisado} className="font-mono text-xs text-ink-2">
                  {fecha(f.revisado)}
                </Td>
              </tr>
            ))}
          </tbody>
        </Tabla>
      )}
    </Tarjeta>
  )
}
