import * as React from 'react'
import { BookOpen, ChevronLeft, ChevronRight, Search, X } from 'lucide-react'
import { useSearchParams } from 'react-router-dom'
import { Chip } from '../componentes/ui/Chip'
import { Tarjeta } from '../componentes/ui/Tarjeta'
import { useSesion } from '../contexto/SesionContexto'
import {
  CATEGORIAS_DOCUMENTACION,
  resolverPedidoDoc,
  SECCIONES_DOCUMENTACION,
} from '../documentacion/indice'
import { CuerpoDoc } from '../documentacion/CuerpoDoc'
import { normalizarTextoDoc } from '../documentacion/tipos'
import { cn } from '../lib/utils'

/** Pantalla estática de Documentación (/documentacion): mismo índice y secciones, cero endpoints. */
export function Documentacion() {
  const { sesion } = useSesion()
  const [searchParams, setSearchParams] = useSearchParams()
  const [busqueda, setBusqueda] = React.useState('')

  const contenidoRef = React.useRef<HTMLDivElement>(null)

  const pedido = searchParams.get('p')
  const { esTodo, indice, seccion } = React.useMemo(() => resolverPedidoDoc(pedido), [pedido])

  const consultaNorm = React.useMemo(() => normalizarTextoDoc(busqueda), [busqueda])

  const gruposFiltrados = React.useMemo(() => {
    return CATEGORIAS_DOCUMENTACION.map((categoria) => {
      const temas = SECCIONES_DOCUMENTACION.filter((item) => {
        if (item.categoria !== categoria) return false
        if (!consultaNorm) return true
        const pajar = normalizarTextoDoc(
          `${item.titulo} ${item.categoria} ${item.texto}`,
        )
        return pajar.includes(consultaNorm)
      })
      return { categoria, temas }
    }).filter((grupo) => grupo.temas.length > 0)
  }, [consultaNorm])

  const irASeccion = React.useCallback(
    (destinoSlug: string) => {
      const siguientes = new URLSearchParams(searchParams)
      if (!destinoSlug || destinoSlug === SECCIONES_DOCUMENTACION[0].slug) {
        siguientes.delete('p')
      } else {
        siguientes.set('p', destinoSlug)
      }
      setSearchParams(siguientes)
      // en móvil el índice va encima: arriba del todo no se vería el tema elegido
      if (window.matchMedia?.('(max-width: 1023px)').matches) {
        contenidoRef.current?.scrollIntoView({ block: 'start' })
      } else {
        window.scrollTo({ top: 0, behavior: 'auto' })
      }
    },
    [searchParams, setSearchParams],
  )

  const anterior = !esTodo && indice > 0 ? SECCIONES_DOCUMENTACION[indice - 1] : null
  const siguiente =
    !esTodo && indice + 1 < SECCIONES_DOCUMENTACION.length
      ? SECCIONES_DOCUMENTACION[indice + 1]
      : null

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="flex items-center gap-2 text-[22px] font-extrabold tracking-tight text-ink">
            <BookOpen className="size-5 text-brand" />
            <span>Documentación</span>
          </h2>
          <p className="text-xs text-ink-2">
            Guía operativa de detección, cuarentena, MikroTik, puntos y mantenimiento.
          </p>
        </div>
        <div className="flex items-center gap-2">
          {sesion?.version && (
            <Chip variante="muted">
              Versión <span className="font-mono">{sesion.version}</span>
            </Chip>
          )}
          <Chip variante="default">{SECCIONES_DOCUMENTACION.length} temas</Chip>
        </div>
      </div>

      <div className="grid grid-cols-1 items-start gap-4 lg:grid-cols-[270px_minmax(0,1fr)]">
        <Tarjeta className="p-3.5 lg:sticky lg:top-18">
          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-ink-3" />
            <input
              type="search"
              value={busqueda}
              onChange={(e) => setBusqueda(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Escape' && busqueda) {
                  e.preventDefault()
                  setBusqueda('')
                }
              }}
              placeholder="Buscar en la documentación"
              aria-label="Buscar en la documentación"
              autoComplete="off"
              className="h-8.5 w-full rounded-[8px] border border-line bg-surface pr-8 pl-8 text-xs text-ink placeholder:text-ink-3 focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/30"
            />
            {busqueda && (
              <button
                type="button"
                onClick={() => setBusqueda('')}
                aria-label="Limpiar búsqueda"
                className="absolute right-2 top-1/2 -translate-y-1/2 cursor-pointer rounded p-0.5 text-ink-3 hover:text-ink"
              >
                <X className="size-3.5" />
              </button>
            )}
          </div>

          <nav
            aria-label="Índice de la documentación"
            className="mt-3 max-h-60 space-y-3 overflow-y-auto pr-1 lg:max-h-[calc(100vh-11rem)]"
          >
            {gruposFiltrados.length === 0 ? (
              <p className="px-2 py-3 text-xs text-ink-3">
                Ningún tema coincide con «{busqueda}».
              </p>
            ) : (
              gruposFiltrados.map((grupo) => (
                <div key={grupo.categoria}>
                  <div className="mb-1 px-2 text-[11px] font-bold tracking-wider text-ink-3 uppercase">
                    {grupo.categoria}
                  </div>
                  <ul className="space-y-0.5">
                    {grupo.temas.map((tema) => {
                      const activo = !esTodo && tema.slug === seccion.slug
                      return (
                        <li key={tema.slug}>
                          <button
                            type="button"
                            onClick={() => irASeccion(tema.slug)}
                            aria-current={activo ? 'page' : undefined}
                            className={cn(
                              'w-full cursor-pointer rounded-r-[7px] border-l-2 px-2.5 py-1.5 text-left text-xs leading-snug transition-colors',
                              activo
                                ? 'border-brand bg-brand-soft font-semibold text-brand'
                                : 'border-transparent text-ink-2 hover:border-line-2 hover:bg-surface-2 hover:text-ink',
                            )}
                          >
                            {tema.titulo}
                          </button>
                        </li>
                      )
                    })}
                  </ul>
                </div>
              ))
            )}

            {!consultaNorm && (
              <div className="border-t border-line pt-2.5">
                <div className="mb-1 px-2 text-[11px] font-bold tracking-wider text-ink-3 uppercase">
                  Todo
                </div>
                <button
                  type="button"
                  onClick={() => irASeccion('todo')}
                  aria-current={esTodo ? 'page' : undefined}
                  className={cn(
                    'w-full cursor-pointer rounded-r-[7px] border-l-2 px-2.5 py-1.5 text-left text-xs leading-snug transition-colors',
                    esTodo
                      ? 'border-brand bg-brand-soft font-semibold text-brand'
                      : 'border-transparent text-ink-2 hover:border-line-2 hover:bg-surface-2 hover:text-ink',
                  )}
                >
                  Ver la guía completa
                </button>
              </div>
            )}
          </nav>
        </Tarjeta>

        <div ref={contenidoRef} className="min-w-0 scroll-mt-20">
          <Tarjeta className="min-w-0 p-5 sm:p-6">
            {esTodo ? (
              <article className="space-y-8">
                <header className="border-b border-line pb-3">
                  <div className="text-xs font-semibold tracking-wider text-brand uppercase">
                    Todo el manual
                  </div>
                  <h2 className="mt-1 text-xl font-semibold text-ink">Guía completa</h2>
                </header>

                {SECCIONES_DOCUMENTACION.map((tema) => (
                  <section
                    key={tema.slug}
                    id={tema.slug}
                    className="scroll-mt-20 space-y-3 border-b border-line pb-7 last:border-b-0 last:pb-0"
                  >
                    <div className="text-xs font-semibold tracking-wider text-ink-3 uppercase">
                      {tema.categoria}
                    </div>
                    <h3 className="flex items-baseline gap-2 text-lg font-semibold text-ink">
                      <span>{tema.titulo}</span>
                      <a
                        href={`#${tema.slug}`}
                        aria-label={`Enlace a ${tema.titulo}`}
                        className="text-sm font-normal text-ink-3 hover:text-brand"
                      >
                        ¶
                      </a>
                    </h3>
                    <CuerpoDoc html={tema.html} />
                  </section>
                ))}
              </article>
            ) : (
              <article className="space-y-4">
                <header id={seccion.slug} className="border-b border-line pb-3">
                  <div className="text-xs font-semibold tracking-wider text-brand uppercase">
                    {seccion.categoria}
                  </div>
                  <h2 className="mt-1 text-xl font-semibold text-ink">{seccion.titulo}</h2>
                </header>

                <CuerpoDoc html={seccion.html} />

                <nav
                  aria-label="Navegación entre temas"
                  className="mt-6 grid grid-cols-1 gap-3 border-t border-line pt-4 sm:grid-cols-2"
                >
                  {anterior ? (
                    <button
                      type="button"
                      onClick={() => irASeccion(anterior.slug)}
                      className="group flex cursor-pointer items-start gap-2.5 rounded-[10px] border border-line bg-surface p-3 text-left transition-colors hover:border-brand hover:bg-brand-soft/40"
                    >
                      <ChevronLeft className="mt-0.5 size-4 shrink-0 text-ink-3 group-hover:text-brand" />
                      <span className="min-w-0">
                        <span className="block text-xs font-semibold tracking-wider text-ink-3 uppercase">
                          Anterior
                        </span>
                        <span className="mt-0.5 block text-sm font-semibold text-ink group-hover:text-brand">
                          {anterior.titulo}
                        </span>
                      </span>
                    </button>
                  ) : (
                    <div className="hidden sm:block" />
                  )}

                  {siguiente ? (
                    <button
                      type="button"
                      onClick={() => irASeccion(siguiente.slug)}
                      className="group flex cursor-pointer items-start justify-end gap-2.5 rounded-[10px] border border-line bg-surface p-3 text-right transition-colors hover:border-brand hover:bg-brand-soft/40"
                    >
                      <span className="min-w-0">
                        <span className="block text-xs font-semibold tracking-wider text-ink-3 uppercase">
                          Siguiente
                        </span>
                        <span className="mt-0.5 block text-sm font-semibold text-ink group-hover:text-brand">
                          {siguiente.titulo}
                        </span>
                      </span>
                      <ChevronRight className="mt-0.5 size-4 shrink-0 text-ink-3 group-hover:text-brand" />
                    </button>
                  ) : (
                    <div className="hidden sm:block" />
                  )}
                </nav>
              </article>
            )}
          </Tarjeta>
        </div>
      </div>
    </div>
  )
}
