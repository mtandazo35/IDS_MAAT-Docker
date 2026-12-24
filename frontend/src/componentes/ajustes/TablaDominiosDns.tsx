import * as React from 'react'
import { Check, X } from 'lucide-react'
import type { ParDominioDnsIds } from '../../api/ajustes'
import { formatearFechaHoraCorta } from '../../lib/fechas'
import { AccionesFila } from '../ui/AccionesFila'
import { Boton } from '../ui/Boton'
import { Chip } from '../ui/Chip'
import { ChipsPuntos } from '../ui/ChipsPuntos'
import { Copiar } from '../ui/Copiar'
import { EstadoVacio, Paginacion, Tabla, Td, Th } from '../ui/Tabla'
import { TarjetaCuerpo } from '../ui/Tarjeta'
import { formatearFechaAjuste } from './CabeceraAjuste'

/** Quien consta en lo que aprueba solo el panel (dns_ids.AUTOR_LISTA). */
export const AUTOR_LISTA = 'lista de amenazas'

export type AccionDominio = 'aprobar' | 'rechazar'

/** Casilla con estado «a medias» para la selección de todas las filas. */
function CasillaTodos({
  marcadas,
  total,
  onCambiar,
}: {
  marcadas: number
  total: number
  onCambiar: (todas: boolean) => void
}) {
  const ref = React.useRef<HTMLInputElement>(null)
  React.useEffect(() => {
    if (ref.current) ref.current.indeterminate = marcadas > 0 && marcadas < total
  }, [marcadas, total])
  return (
    <input
      ref={ref}
      type="checkbox"
      aria-label={`Seleccionar los ${total} dominios`}
      title={`Seleccionar los ${total} dominios (todas las páginas)`}
      checked={total > 0 && marcadas === total}
      onChange={(e) => onCambiar(e.target.checked)}
      className="size-4 cursor-pointer accent-brand align-middle"
    />
  )
}

/** Dominios propuestos o publicados, con selección de varios para decidirlos de una vez. */
export function TablaDominiosDns({
  id,
  modo,
  filas,
  nombrePunto,
  ocupado,
  onDecidir,
}: {
  id: string
  modo: 'propuestos' | 'publicados'
  filas: ParDominioDnsIds[]
  nombrePunto: (pid: string) => string
  ocupado: boolean
  onDecidir: (dominios: string[], accion: AccionDominio) => void
}) {
  const [elegidos, setElegidos] = React.useState<ReadonlySet<string>>(new Set())
  const [paginaPedida, setPagina] = React.useState(1)
  const [tamano, setTamano] = React.useState(20)

  if (filas.length === 0) {
    return (
      <TarjetaCuerpo>
        <EstadoVacio
          titulo={
            modo === 'propuestos'
              ? 'Sin dominios propuestos pendientes'
              : 'Ningún dominio publicado ahora mismo'
          }
        />
      </TarjetaCuerpo>
    )
  }

  // lo ya decidido o caducado desaparece de `filas` y con ello de la selección
  const seleccion = filas.map(([d]) => d).filter((d) => elegidos.has(d))
  const paginas = tamano > 0 ? Math.max(1, Math.ceil(filas.length / tamano)) : 1
  const pagina = Math.min(paginaPedida, paginas)
  const propuestos = modo === 'propuestos'

  const alternar = (dominio: string, marcar: boolean) =>
    setElegidos((v) => {
      const s = new Set(v)
      if (marcar) s.add(dominio)
      else s.delete(dominio)
      return s
    })

  return (
    <>
      <div className="flex min-h-12 flex-wrap items-center gap-2 border-b border-line-2 px-4 py-2 text-xs">
        {seleccion.length === 0 ? (
          <span className="text-ink-2">
            Marca varios dominios, o la casilla de arriba para los {filas.length}, y decide todos de una vez.
          </span>
        ) : (
          <>
            <span className="font-semibold text-ink" aria-live="polite">
              {seleccion.length === 1 ? '1 seleccionado' : `${seleccion.length} seleccionados`}
            </span>
            {propuestos && (
              <Boton type="button" tamano="sm" disabled={ocupado} onClick={() => onDecidir(seleccion, 'aprobar')}>
                <Check className="size-3.5" aria-hidden="true" />
                Aprobar selección
              </Boton>
            )}
            <Boton
              type="button"
              tamano="sm"
              variante="contorno"
              disabled={ocupado}
              onClick={() => onDecidir(seleccion, 'rechazar')}
            >
              <X className="size-3.5" aria-hidden="true" />
              {propuestos ? 'Rechazar selección' : 'Retirar selección'}
            </Boton>
            <Boton type="button" tamano="sm" variante="fantasma" onClick={() => setElegidos(new Set())}>
              Quitar selección
            </Boton>
          </>
        )}
      </div>
      <Tabla id={id} tramo={tamano > 0 ? [(pagina - 1) * tamano, pagina * tamano] : undefined}>
        <thead>
          <tr>
            <Th sinOrden title="Seleccionar">
              <CasillaTodos
                marcadas={seleccion.length}
                total={filas.length}
                onCambiar={(todas) => setElegidos(todas ? new Set(filas.map(([d]) => d)) : new Set())}
              />
            </Th>
            <Th>Dominio</Th>
            <Th encoge>Por qué</Th>
            <Th>Clientes</Th>
            <Th>Abonados</Th>
            <Th>Consultas</Th>
            <Th>Visto</Th>
            {!propuestos && <Th>Aprobado por</Th>}
            <Th sinOrden>Acciones</Th>
          </tr>
        </thead>
        <tbody>
          {filas.map(([dominio, info]) => {
            const motivo = (info.por || '').replace(/^firma:\s*/i, '') || '—'
            const clientes = (info.puntos ?? []).map(nombrePunto)
            return (
              <tr key={dominio}>
                <Td>
                  <input
                    type="checkbox"
                    aria-label={`Seleccionar ${dominio}`}
                    checked={elegidos.has(dominio)}
                    onChange={(e) => alternar(dominio, e.target.checked)}
                    className="size-4 cursor-pointer accent-brand align-middle"
                  />
                </Td>
                <Td valor={dominio}>
                  {dominio.length <= 40 ? (
                    <Copiar texto={dominio} flotante className="text-xs font-semibold text-ink" />
                  ) : (
                    <span
                      className="inline-block max-w-[18rem] select-all truncate align-middle font-mono text-xs font-semibold text-ink"
                      title={dominio}
                    >
                      {dominio}
                    </span>
                  )}
                </Td>
                <Td encoge valor={motivo} title={info.sid ? `${motivo} (SID ${info.sid})` : motivo}>
                  <span className="text-xs">{motivo}</span>
                </Td>
                <Td valor={clientes.join(', ')}>
                  <ChipsPuntos nombres={clientes} />
                </Td>
                <Td valor={info.cpes ?? 0} className="font-mono text-xs">
                  {(info.cpes ?? 0).toLocaleString('es-EC')}
                </Td>
                <Td valor={info.consultas ?? 0} className="font-mono text-xs">
                  {(info.consultas ?? 0).toLocaleString('es-EC')}
                </Td>
                <Td valor={info.ultima ?? ''} className="font-mono text-xs text-ink-2">
                  <span title={formatearFechaAjuste(info.ultima)}>{formatearFechaHoraCorta(info.ultima)}</span>
                </Td>
                {!propuestos && (
                  <Td valor={info.quien ?? ''}>
                    {info.quien === AUTOR_LISTA ? (
                      <span title={`Figura en la lista de amenazas de HaGeZi${info.lista ? ` como ${info.lista}` : ''}`}>
                        <Chip variante="ok">Lista de amenazas</Chip>
                      </span>
                    ) : (
                      <span className="text-xs">{info.quien || '—'}</span>
                    )}
                  </Td>
                )}
                <Td>
                  <AccionesFila
                    sujeto={dominio}
                    principal={
                      propuestos ? (
                        <Boton
                          type="button"
                          tamano="sm"
                          disabled={ocupado}
                          onClick={() => onDecidir([dominio], 'aprobar')}
                        >
                          <Check className="size-3.5" aria-hidden="true" />
                          Aprobar
                        </Boton>
                      ) : undefined
                    }
                    acciones={[
                      {
                        texto: propuestos ? 'Rechazar' : 'Retirar',
                        icono: X,
                        peligro: true,
                        deshabilitada: ocupado,
                        onSelect: () => onDecidir([dominio], 'rechazar'),
                      },
                    ]}
                  />
                </Td>
              </tr>
            )
          })}
        </tbody>
      </Tabla>
      <Paginacion
        pagina={pagina}
        paginas={paginas}
        total={filas.length}
        tamano={tamano}
        onPagina={setPagina}
        onTamano={(t) => {
          setTamano(t)
          setPagina(1)
        }}
        unidad="dominios"
      />
    </>
  )
}
