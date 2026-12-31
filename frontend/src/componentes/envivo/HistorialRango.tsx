import type * as React from 'react'
import { useQuery } from '@tanstack/react-query'
import { ErrorApi } from '../../api/cliente'
import { obtenerRango, type RangoResumen } from '../../api/resumen'
import { Boton } from '../ui/Boton'
import { Cargando } from '../ui/Cargando'
import { Copiar } from '../ui/Copiar'
import { Kpi } from '../ui/Kpi'
import { EstadoVacio, Tabla, Td, Th } from '../ui/Tabla'
import { Tarjeta, TarjetaCabecera, TarjetaCuerpo, TarjetaTitulo } from '../ui/Tarjeta'

const numero = (n: number) => n.toLocaleString('es-EC')
/** «2026-03-09» → «09/03». */
const diaMes = (d: string) => `${d.slice(8, 10)}/${d.slice(5, 7)}`

function Ranking({
  id,
  titulo,
  columnas,
  filas,
}: {
  id: string
  titulo: string
  columnas: string[]
  filas: { clave: string; celdas: React.ReactNode[]; valor: number }[]
}) {
  return (
    <Tarjeta className="flex min-w-0 flex-col overflow-hidden">
      <TarjetaCabecera>
        <TarjetaTitulo>{titulo}</TarjetaTitulo>
      </TarjetaCabecera>
      {filas.length === 0 ? (
        <TarjetaCuerpo>
          <p className="py-6 text-center text-sm text-ink-2">El historial no tiene datos de esto en el rango.</p>
        </TarjetaCuerpo>
      ) : (
        <Tabla id={`rango-${id}`} aria-label={titulo} className="text-[13px]">
          <thead>
            <tr>
              {columnas.map((c) => (
                <Th key={c}>{c}</Th>
              ))}
            </tr>
          </thead>
          <tbody>
            {filas.map((f) => (
              <tr key={f.clave}>
                {f.celdas.map((celda, i) => (
                  <Td key={i}>{celda}</Td>
                ))}
                <Td>
                  <span className="font-bold tabular-nums">{numero(f.valor)}</span>
                </Td>
              </tr>
            ))}
          </tbody>
        </Tabla>
      )}
    </Tarjeta>
  )
}

function PorDia({ serie }: { serie: RangoResumen['serie'] }) {
  const max = serie.reduce((m, x) => Math.max(m, x.alertas ?? 0), 0) || 1
  const cada = Math.ceil(serie.length / 10)
  return (
    <Tarjeta>
      <TarjetaCabecera>
        <TarjetaTitulo>Alertas por día</TarjetaTitulo>
      </TarjetaCabecera>
      <TarjetaCuerpo>
        <ul aria-label="Alertas por día" className="flex h-44 items-end gap-1">
          {serie.map((x, i) => {
            const texto = `${diaMes(x.dia)}: ${x.alertas === null ? 'sin datos' : `${numero(x.alertas)} alertas`}`
            return (
              <li key={x.dia} title={texto} aria-label={texto} className="flex h-full min-w-0 flex-1 flex-col items-center">
                <div className="flex w-full flex-1 items-end">
                  {x.alertas === null ? (
                    <div className="h-full w-full rounded-t-[4px] border border-dashed border-line" />
                  ) : (
                    <div
                      className="w-full rounded-t-[4px] bg-brand"
                      style={{ height: `${x.alertas ? Math.max(2, (x.alertas / max) * 100) : 0}%` }}
                    />
                  )}
                </div>
                <span className="mt-1 h-4 text-[10px] whitespace-nowrap text-ink-2">
                  {(serie.length - 1 - i) % cada === 0 ? diaMes(x.dia) : ''}
                </span>
              </li>
            )
          })}
        </ul>
        <p className="mt-2 text-xs text-ink-2">
          Máximo: {numero(max === 1 && !serie.some((x) => x.alertas) ? 0 : max)} en un día. Los huecos punteados son días sin
          datos, no días sin ataques. Hoy va a medias.
        </p>
      </TarjetaCuerpo>
    </Tarjeta>
  )
}

/** Rango de 2, 7 o 30 días: lo que guarda el historial de cada punto. Solo consulta. */
export function HistorialRango({ dias, nodo }: { dias: number; nodo: string }) {
  const consulta = useQuery({
    queryKey: ['resumen-rango', nodo, dias],
    queryFn: () => obtenerRango(dias, nodo || undefined),
    staleTime: 60_000,
    refetchInterval: 300_000,
  })
  const d = consulta.data

  if (consulta.isError && !d) {
    return (
      <Tarjeta>
        <TarjetaCuerpo className="space-y-3 text-center">
          <EstadoVacio
            titulo="No se pudo leer el historial"
            descripcion={consulta.error instanceof ErrorApi ? consulta.error.mensaje : 'Error al consultar la API.'}
          />
          <div className="flex justify-center">
            <Boton variante="contorno" onClick={() => void consulta.refetch()}>
              Reintentar
            </Boton>
          </div>
        </TarjetaCuerpo>
      </Tarjeta>
    )
  }
  if (!d) {
    return (
      <Tarjeta>
        <Cargando texto="Leyendo el historial…" />
      </Tarjeta>
    )
  }

  const ip = (v: string) => <Copiar texto={v} flotante className="font-mono text-xs text-brand-ink" />
  const conPunto = new Set(d.origenes.map((o) => o.punto)).size > 1
  const incompleto = d.datos_desde !== null && d.datos_desde > d.desde

  return (
    <>
      <div role="status" className="space-y-1.5 rounded-[12px] border border-line bg-surface-2 px-4 py-3 text-xs text-ink-2">
        <p className="text-sm font-bold text-ink">
          Del {diaMes(d.desde)} al {diaMes(d.hasta)} · consulta de historial
        </p>
        <p>
          No cambia la ventana del panel, la cuarentena ni los avisos. No disponible en este rango: mapa, IPs destino y
          quién las ataca, atacantes por puerto, IPs únicas vistas, Detalle y Top orígenes; se ven en rangos de hasta 24
          horas.
        </p>
        {d.datos_desde === null && <p className="font-semibold">Todavía no hay historial guardado.</p>}
        {incompleto && (
          <p className="font-semibold">
            Solo hay datos desde el {diaMes(d.datos_desde!)}: el rango pedido no está completo.
          </p>
        )}
        {d.sin_historial.length > 0 && d.datos_desde !== null && <p>Sin historial: {d.sin_historial.join(', ')}.</p>}
      </div>

      {d.datos_desde !== null && (
        <>
          <section aria-label="Indicadores del rango" className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <Kpi valor={numero(d.total)} etiqueta="Alertas graves" ayuda="Suma del historial, sin ruido informativo." />
            <Kpi
              valor={numero(d.equipos)}
              etiqueta="Equipos de tu red con alertas"
              tono="bad"
              ayuda="IPs de tu red con al menos una alerta en el rango."
            />
            <Kpi
              valor={numero(d.firmas_distintas)}
              etiqueta="Firmas distintas"
              tono="warn"
              ayuda="Tipos de detección distintos en el rango."
            />
          </section>

          <PorDia serie={d.serie} />

          <section aria-label="Tablas del rango" className="grid gap-4 xl:grid-cols-2">
            <Ranking
              id={conPunto ? 'equipos-punto' : 'equipos'}
              titulo="Equipos de tu red con más alertas"
              columnas={conPunto ? ['IP', 'Punto', 'Alertas'] : ['IP', 'Alertas']}
              filas={d.origenes.map((o) => ({
                clave: `${o.punto}-${o.ip}`,
                celdas: conPunto ? [ip(o.ip), o.punto] : [ip(o.ip)],
                valor: o.alertas,
              }))}
            />
            <Ranking
              id="firmas"
              titulo="Firmas más frecuentes"
              columnas={['Firma', 'Alertas']}
              filas={d.firmas.map((f) => ({
                clave: f.firma,
                celdas: [<span title={f.firma}>{f.nombre}</span>],
                valor: f.alertas,
              }))}
            />
            <Ranking
              id="dominios"
              titulo="Dominios de las alertas"
              columnas={['Dominio', 'Veces']}
              filas={d.dominios.map((x) => ({ clave: x.dominio, celdas: [x.dominio], valor: x.veces }))}
            />
            <Ranking
              id="entrantes"
              titulo="Ataques desde internet"
              columnas={['IP atacante', 'Alertas']}
              filas={d.entrantes.map((x) => ({ clave: x.ip, celdas: [ip(x.ip)], valor: x.alertas }))}
            />
            <Ranking
              id="puertos-entrantes"
              titulo="Puertos atacados desde internet"
              columnas={['Puerto', 'Alertas']}
              filas={d.puertos_entrantes.map((x) => ({ clave: x.puerto, celdas: [x.puerto], valor: x.alertas }))}
            />
          </section>
        </>
      )}
    </>
  )
}
