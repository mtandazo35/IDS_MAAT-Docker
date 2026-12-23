import * as React from 'react'
import { RotateCcw } from 'lucide-react'
import { CATALOGO_PERMISOS, PLANTILLAS_ROL, type RolUsuario } from '../../api/ajustes'
import { Boton } from '../ui/Boton'
import { Chip } from '../ui/Chip'

export interface PropsAcordeonPermisos {
  rolBase: RolUsuario
  marcados: string[]
  onCambiar: (nuevos: string[]) => void
  permisosConcedibles?: Set<string> | null
  abiertoPorDefecto?: boolean
}

/** Acordeón de permisos por grupo de `permisos.CATALOGO` con contador «Activos X/Y» y reposición de fábrica. */
export function AcordeonPermisos({
  rolBase,
  marcados,
  onCambiar,
  permisosConcedibles = null,
  abiertoPorDefecto = false,
}: PropsAcordeonPermisos) {
  const conjunto = React.useMemo(() => new Set(marcados), [marcados])

  const alternar = (id: string, activo: boolean) => {
    const siguiente = new Set(conjunto)
    if (activo) siguiente.add(id)
    else siguiente.delete(id)
    onCambiar(Array.from(siguiente).sort())
  }

  const restaurarFabrica = () => {
    const base = PLANTILLAS_ROL[rolBase] ?? []
    const filtrados = permisosConcedibles ? base.filter((p) => permisosConcedibles.has(p)) : base
    onCambiar([...filtrados].sort())
  }

  return (
    <div className="space-y-2.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-xs font-semibold text-ink-2">Permisos por sección</span>
        <Boton type="button" variante="contorno" tamano="sm" onClick={restaurarFabrica}>
          <RotateCcw className="size-3.5" aria-hidden="true" />
          Valores de fábrica
        </Boton>
      </div>

      <div className="space-y-2">
        {CATALOGO_PERMISOS.map((grupo, idx) => {
          const visibles = permisosConcedibles
            ? grupo.permisos.filter((p) => permisosConcedibles.has(p.id))
            : grupo.permisos
          if (visibles.length === 0) return null
          const activos = visibles.filter((p) => conjunto.has(p.id)).length

          return (
            <details
              key={grupo.clave}
              open={abiertoPorDefecto || idx === 0}
              className="group rounded-[10px] border border-line bg-surface"
            >
              <summary className="flex cursor-pointer list-none items-center justify-between gap-2 px-3.5 py-2.5 text-sm font-semibold text-ink select-none hover:bg-surface-2">
                <span>{grupo.titulo}</span>
                <span className="text-xs font-normal text-ink-2">
                  Activos <strong className="font-bold text-ink">{activos}</strong>/{visibles.length}
                </span>
              </summary>
              <div className="grid gap-2 border-t border-line-2 px-3.5 py-3 sm:grid-cols-2">
                {visibles.map((p) => (
                  <label
                    key={p.id}
                    className="flex cursor-pointer items-start gap-2 rounded-[7px] px-1.5 py-1 text-xs text-ink hover:bg-surface-2"
                  >
                    <input
                      type="checkbox"
                      checked={conjunto.has(p.id)}
                      onChange={(e) => alternar(p.id, e.target.checked)}
                      className="mt-0.5 size-4 shrink-0 cursor-pointer accent-brand"
                    />
                    <span className="leading-snug">
                      {p.etiqueta}
                      {p.global && (
                        <Chip
                          variante="warn"
                          className="ml-1.5 px-1.5 py-0 text-[10px]"
                          title="Solo vale si el usuario ve todos los puntos"
                        >
                          global
                        </Chip>
                      )}
                    </span>
                  </label>
                ))}
              </div>
            </details>
          )
        })}
      </div>

      <p className="text-xs text-ink-3">
        Los permisos marcados <strong className="font-semibold text-ink-2">global</strong> solo surten
        efecto para usuarios que ven todos los puntos.
      </p>
    </div>
  )
}
