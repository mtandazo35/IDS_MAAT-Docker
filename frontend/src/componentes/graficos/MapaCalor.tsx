import * as React from 'react'

export interface FilaCalor {
  nombre: string
  /** null: no se midió (no es lo mismo que cero). */
  valores: (number | null)[]
}

const FUERZA = [0, 0.12, 0.3, 0.5, 0.75, 1]

/** 0 si no hubo nada y de 1 a 5 según el valor; en raíz, para que un pico no deje lo demás en blanco. */
export function pasoCalor(valor: number, maximo: number): number {
  if (valor <= 0 || maximo <= 0) return 0
  return Math.min(5, Math.max(1, Math.ceil(Math.sqrt(valor / maximo) * 5)))
}

/** Filas por columnas de tiempo con un solo color: más oscuro es más. */
export function MapaCalor({
  etiqueta,
  filas,
  columnas,
  unidad = 'alertas',
}: {
  etiqueta: string
  filas: FilaCalor[]
  /** `corto` va en el eje y `largo` en el detalle. */
  columnas: { corto: string; largo: string }[]
  unidad?: string
}) {
  const [activa, setActiva] = React.useState<{ f: number; c: number } | null>(null)
  const maximo = Math.max(0, ...filas.flatMap((f) => f.valores.map((v) => v ?? 0)))
  const conNumeros = columnas.length <= 10
  const cada = Math.max(1, Math.ceil(columnas.length / 10))
  const rejilla = { gridTemplateColumns: `repeat(${columnas.length}, minmax(0, 1fr))` }
  const visto = activa && filas[activa.f] && columnas[activa.c] ? activa : null

  return (
    <div onMouseLeave={() => setActiva(null)}>
      <div className="mb-3 flex min-h-5 flex-wrap items-center justify-between gap-x-4 gap-y-1 text-xs text-ink-2">
        <span data-prueba="detalle-calor">
          {visto ? (
            <>
              <b className="text-ink">{filas[visto.f].nombre}</b> · {columnas[visto.c].largo}:{' '}
              {filas[visto.f].valores[visto.c] === null ? (
                'sin datos'
              ) : (
                <>
                  <b className="tabular-nums text-ink">{filas[visto.f].valores[visto.c]?.toLocaleString('es-EC')}</b>{' '}
                  {unidad}
                </>
              )}
            </>
          ) : (
            'Pasa el ratón o toca una casilla para ver la cifra.'
          )}
        </span>
        <span className="inline-flex items-center gap-1" aria-hidden="true">
          Menos
          {FUERZA.slice(1).map((o) => (
            <span key={o} className="size-2.5 rounded-[3px] bg-brand" style={{ opacity: o }} />
          ))}
          Más
        </span>
      </div>
      <div role="table" aria-label={etiqueta} className="space-y-0.5 text-xs">
        {filas.map((f, i) => (
          <div key={f.nombre} role="row" className="flex items-center gap-2">
            <span role="rowheader" title={f.nombre} className="w-24 shrink-0 truncate text-ink sm:w-40">
              {f.nombre}
            </span>
            <div className="grid min-w-0 flex-1 gap-0.5" style={rejilla}>
              {f.valores.map((medido, c) => {
                const v = medido ?? 0
                const paso = pasoCalor(v, maximo)
                return (
                  <span
                    key={c}
                    role="cell"
                    aria-label={`${columnas[c].largo}: ${medido === null ? 'sin datos' : v.toLocaleString('es-EC')}`}
                    onMouseEnter={() => setActiva({ f: i, c })}
                    onClick={() => setActiva({ f: i, c })}
                    className={`relative flex h-7 items-center justify-center overflow-hidden rounded-[4px] ${medido === null ? 'border border-dashed border-line' : 'bg-line-2'}`}
                  >
                    {paso > 0 && (
                      <span className="absolute inset-0 bg-brand" style={{ opacity: FUERZA[paso] }} aria-hidden="true" />
                    )}
                    {conNumeros && v > 0 && (
                      <span
                        className={`relative hidden text-[11px] font-semibold tabular-nums sm:inline ${paso === 5 ? 'text-white' : 'text-ink'}`}
                      >
                        {v.toLocaleString('es-EC')}
                      </span>
                    )}
                  </span>
                )
              })}
            </div>
          </div>
        ))}
      </div>
      <div className="mt-1.5 flex gap-2 text-[11px] text-ink-2" aria-hidden="true">
        <span className="w-24 shrink-0 sm:w-40" />
        <div className="grid min-w-0 flex-1 gap-0.5" style={rejilla}>
          {columnas.map((c, i) => (
            <span key={i} className="flex justify-center overflow-visible whitespace-nowrap tabular-nums">
              {(columnas.length - 1 - i) % cada === 0 ? c.corto : ''}
            </span>
          ))}
        </div>
      </div>
    </div>
  )
}
