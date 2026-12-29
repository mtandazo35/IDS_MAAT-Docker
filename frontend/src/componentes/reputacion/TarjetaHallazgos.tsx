import * as React from 'react'
import { ExternalLink, ShieldAlert } from 'lucide-react'
import { useHallazgosRed, type HallazgoRed } from '../../api/proteccion'
import { formatearFechaHoraCorta } from '../../lib/fechas'
import { Chip } from '../ui/Chip'
import { Copiar } from '../ui/Copiar'
import { EstadoVacio, Tabla, Td, Th } from '../ui/Tabla'
import { Tarjeta, TarjetaCabecera, TarjetaCuerpo, TarjetaTitulo } from '../ui/Tarjeta'

const claseFiltro =
  'h-9 rounded-[8px] border border-line bg-surface px-3 text-sm text-ink focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/25'

const ESTADOS: Record<string, { texto: string; variante: 'ok' | 'warn' | 'bad' | 'muted' }> = {
  valido: { texto: 'al día', variante: 'ok' },
  error: { texto: 'error al bajar', variante: 'bad' },
  'sin-clave': { texto: 'clave rechazada', variante: 'bad' },
  bloqueada: { texto: 'bloqueada por licencia', variante: 'warn' },
  caducado: { texto: 'sin bajar hace días', variante: 'warn' },
}

function servicio(h: HallazgoRed): string {
  if (!h.puerto) return '—'
  return h.protocolo ? `${h.puerto}/${h.protocolo}` : h.puerto
}

/** «Hallazgos en mi red»: lo que Shadowserver ve en las IPs públicas de los puntos (issue #22). */
export function TarjetaHallazgos({ nodo }: { nodo?: string }) {
  const { data, isLoading, error } = useHallazgosRed(nodo)
  const [punto, setPunto] = React.useState('')
  const [tipo, setTipo] = React.useState('')

  const hallazgos = React.useMemo(() => data?.hallazgos ?? [], [data])
  const puntos = React.useMemo(
    () => [...new Map(hallazgos.map((h) => [h.pid, h.punto])).entries()].sort((a, b) => a[1].localeCompare(b[1])),
    [hallazgos],
  )
  const tipos = React.useMemo(() => [...new Set(hallazgos.map((h) => h.nombre))].sort(), [hallazgos])
  const visibles = hallazgos.filter((h) => (!punto || h.pid === punto) && (!tipo || h.nombre === tipo))

  if (isLoading) return null
  if (error) {
    return (
      <Tarjeta>
        <TarjetaCuerpo>
          <p className="text-sm text-bad">
            {error instanceof Error ? error.message : 'No se pudieron cargar los hallazgos.'}
          </p>
        </TarjetaCuerpo>
      </Tarjeta>
    )
  }
  if (!data) return null

  if (!data.configurada) {
    return (
      <Tarjeta>
        <TarjetaCabecera>
          <TarjetaTitulo>Hallazgos en mi red</TarjetaTitulo>
        </TarjetaCabecera>
        <TarjetaCuerpo className="space-y-2 text-sm text-ink-2">
          <p>
            Shadowserver manda cada día, gratis, informes de lo que ve en <b>tus</b> IPs: equipos infectados que
            llaman a sus sinkholes, servicios expuestos o vulnerables y ataques que salen de tu red. El IDS los
            baja una vez al día y aquí los enseña por punto.
          </p>
          <p>
            Para activarlo, pide el alta en Shadowserver registrando <b>solo tus propios rangos</b> (ellos verifican
            que son tuyos) y pide la clave de la API. Luego guárdala en Ajustes → Feeds → Shadowserver.
          </p>
          <a
            href={data.alta}
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1 text-brand hover:underline"
          >
            Cómo pedir el alta en Shadowserver <ExternalLink className="size-3.5" aria-hidden="true" />
          </a>
        </TarjetaCuerpo>
      </Tarjeta>
    )
  }

  const est = ESTADOS[data.estado]
  return (
    <Tarjeta>
      <TarjetaCabecera className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <TarjetaTitulo>Hallazgos en mi red</TarjetaTitulo>
          <Chip variante="muted">{hallazgos.length}</Chip>
          {est && <Chip variante={est.variante}>{est.texto}</Chip>}
        </div>
        <span className="text-xs text-ink-3">
          Shadowserver · {data.actualizado ? `bajado ${formatearFechaHoraCorta(data.actualizado)}` : 'sin bajar todavía'}
          {data.reintento ? ` · reintenta ${formatearFechaHoraCorta(data.reintento)}` : ''}
        </span>
      </TarjetaCabecera>
      <TarjetaCuerpo className="space-y-3">
        {hallazgos.length > 0 && (
          <div className="flex flex-wrap gap-2">
            <select
              aria-label="Filtrar por punto"
              value={punto}
              onChange={(e) => setPunto(e.target.value)}
              className={claseFiltro}
            >
              <option value="">Todos los puntos</option>
              {puntos.map(([pid, nombre]) => (
                <option key={pid} value={pid}>
                  {nombre}
                </option>
              ))}
            </select>
            <select
              aria-label="Filtrar por tipo"
              value={tipo}
              onChange={(e) => setTipo(e.target.value)}
              className={claseFiltro}
            >
              <option value="">Todos los tipos</option>
              {tipos.map((t) => (
                <option key={t} value={t}>
                  {t}
                </option>
              ))}
            </select>
          </div>
        )}
        {visibles.length === 0 ? (
          <EstadoVacio
            icono={ShieldAlert}
            titulo={hallazgos.length ? 'Ningún hallazgo con ese filtro' : 'Sin hallazgos en tu red'}
            descripcion={
              hallazgos.length ? undefined : 'Shadowserver no ha informado nada de tus IPs en los últimos 30 días.'
            }
          />
        ) : (
          <div className="overflow-x-auto">
            <Tabla id="hallazgos-red">
              <thead>
                <tr>
                  <Th>IP</Th>
                  <Th>Punto</Th>
                  <Th encoge>Tipo</Th>
                  <Th>Puerto</Th>
                  <Th encoge>Detalle</Th>
                  <Th>Primera vez</Th>
                  <Th>Última vez</Th>
                  <Th>Veces</Th>
                </tr>
              </thead>
              <tbody>
                {visibles.map((h) => (
                  <tr key={`${h.informe}|${h.ip}|${h.puerto}`}>
                    <Td valor={h.ip} className="font-mono text-xs">
                      <Copiar texto={h.ip} />
                    </Td>
                    <Td>{h.punto}</Td>
                    <Td encoge title={h.informe}>
                      {h.nombre}
                    </Td>
                    <Td className="font-mono text-xs">{servicio(h)}</Td>
                    <Td encoge className="text-xs text-ink-2">
                      {h.detalle || '—'}
                    </Td>
                    <Td valor={h.primera ?? ''} className="font-mono text-xs">
                      {formatearFechaHoraCorta(h.primera)}
                    </Td>
                    <Td valor={h.ultima ?? ''} className="font-mono text-xs">
                      {formatearFechaHoraCorta(h.ultima)}
                    </Td>
                    <Td valor={h.veces}>{h.veces}</Td>
                  </tr>
                ))}
              </tbody>
            </Tabla>
          </div>
        )}
        <p className="text-xs text-ink-3">
          Datos de Shadowserver con licencia de uso interno: no se redistribuyen y nunca se usan para bloquear.
        </p>
      </TarjetaCuerpo>
    </Tarjeta>
  )
}
