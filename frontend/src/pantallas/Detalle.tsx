import * as React from 'react'
import { useQuery } from '@tanstack/react-query'
import { Loader2, Search, X } from 'lucide-react'
import { ErrorApi } from '../api/cliente'
import { obtenerDetalle, type DetalleFila } from '../api/lectura'
import { Boton } from '../componentes/ui/Boton'
import { Chip } from '../componentes/ui/Chip'
import { Copiar } from '../componentes/ui/Copiar'
import { EstadoVacio, Paginacion, Tabla, Td, Th } from '../componentes/ui/Tabla'
import { Tarjeta, TarjetaCuerpo } from '../componentes/ui/Tarjeta'
import { useSesion } from '../contexto/SesionContexto'

function ipANumero(ip: string): number {
  const partes = ip.split('.')
  if (partes.length !== 4) return 0
  let total = 0
  for (const p of partes) {
    const n = Number(p)
    if (!Number.isInteger(n) || n < 0 || n > 255) return 0
    total = total * 256 + n
  }
  return total
}

function formatearHoraCorta(iso: string | null, conFecha: boolean): string {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return '—'
  if (conFecha) {
    return d.toLocaleString('es-EC', {
      day: '2-digit',
      month: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      hour12: false,
      timeZone: 'America/Guayaquil',
    })
  }
  return d.toLocaleTimeString('es-EC', {
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
    timeZone: 'America/Guayaquil',
  })
}

function formatearDuracion(s: number): string {
  if (s <= 0) return '—'
  if (s < 60) return `${s}s`
  if (s < 3600) return `${Math.floor(s / 60)}m`
  return `${Math.floor(s / 3600)}h${String(Math.floor((s % 3600) / 60)).padStart(2, '0')}m`
}

function coincideFiltro(f: DetalleFila, q: string): boolean {
  if (!q) return true
  const texto = [
    f.origen,
    f.nombre_punto,
    f.puerto_origen,
    f.destino,
    f.puerto_destino,
    f.protocolo,
    f.firma,
    f.firma_es,
  ]
    .join(' ')
    .toLowerCase()
  return texto.includes(q)
}

/** Pantalla «Detalle»: tabla de los top 500 flujos con búsqueda, orden y paginación. */
export function Detalle() {
  const { nodoActivo } = useSesion()
  const [busqueda, setBusqueda] = React.useState('')
  const [pagina, setPagina] = React.useState(1)
  const [tamano, setTamano] = React.useState(20)

  const consulta = useQuery({
    queryKey: ['detalle', nodoActivo],
    queryFn: () => obtenerDetalle(nodoActivo || undefined),
    refetchInterval: 120_000,
    refetchIntervalInBackground: false,
  })

  const data = consulta.data
  const todas = React.useMemo(
    () => (data && !data.pendiente ? data.filas : []),
    [data],
  )

  const filtroLimpio = busqueda.trim().toLowerCase()
  const filtradas = React.useMemo(
    () => (filtroLimpio ? todas.filter((f) => coincideFiltro(f, filtroLimpio)) : todas),
    [todas, filtroLimpio],
  )

  const mostrarPunto = React.useMemo(
    () => todas.some((f) => Boolean(f.nombre_punto)),
    [todas],
  )

  const paginas = tamano > 0 ? Math.max(1, Math.ceil(filtradas.length / tamano)) : 1
  const paginaSegura = Math.min(pagina, paginas)
  const tramo: [number, number] | undefined =
    tamano > 0 ? [(paginaSegura - 1) * tamano, paginaSegura * tamano] : undefined

  React.useEffect(() => {
    setPagina(1)
  }, [filtroLimpio, nodoActivo])

  return (
    <div className="space-y-5">
      <div>
        <h2 className="text-[22px] font-extrabold tracking-tight text-ink">
          Detalle: quién ataca, a dónde, por qué puerto y cuánto tiempo
        </h2>
        <p className="mt-1 text-xs text-ink-2">
          Top 500 flujos por número de alertas en la ventana actual. Se excluye ruido informativo (ET INFO).
        </p>
      </div>

      {consulta.isLoading ? (
        <Tarjeta>
          <TarjetaCuerpo className="flex items-center justify-center gap-2 py-12 text-sm text-ink-2">
            <Loader2 className="size-4 animate-spin" aria-hidden="true" />
            Cargando detalle de flujos…
          </TarjetaCuerpo>
        </Tarjeta>
      ) : consulta.isError ? (
        <Tarjeta>
          <TarjetaCuerpo>
            <EstadoVacio
              titulo="No se pudo cargar el detalle"
              descripcion={
                consulta.error instanceof ErrorApi
                  ? consulta.error.mensaje
                  : 'Error al consultar la API.'
              }
            />
          </TarjetaCuerpo>
        </Tarjeta>
      ) : !data || data.pendiente ? (
        <Tarjeta>
          <TarjetaCuerpo>
            <EstadoVacio
              titulo="Generando…"
              descripcion="El reporte de este punto se está calculando. Vuelve en unos momentos."
            />
          </TarjetaCuerpo>
        </Tarjeta>
      ) : (
        <Tarjeta className="overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line-2 px-4 py-3">
            <div className="relative flex w-full max-w-sm items-center">
              <Search
                className="pointer-events-none absolute left-3 size-4 text-ink-3"
                aria-hidden="true"
              />
              <input
                type="search"
                aria-label="Filtrar flujos"
                value={busqueda}
                onChange={(e) => setBusqueda(e.target.value)}
                placeholder="Filtrar por IP, puerto, protocolo, firma…"
                className="h-9 w-full rounded-[8px] border border-line bg-surface pl-9 pr-8 text-sm text-ink placeholder:text-ink-3 focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/25"
              />
              {busqueda && (
                <Boton
                  tamano="icono"
                  variante="fantasma"
                  aria-label="Limpiar filtro"
                  onClick={() => setBusqueda('')}
                  className="absolute right-1 size-7"
                >
                  <X className="size-3.5" />
                </Boton>
              )}
            </div>
            <span className="text-xs text-ink-2">
              {filtroLimpio
                ? `${filtradas.length.toLocaleString('es-EC')} de ${todas.length.toLocaleString('es-EC')} flujos`
                : `${todas.length.toLocaleString('es-EC')} flujos`}
            </span>
          </div>

          {filtradas.length === 0 ? (
            <TarjetaCuerpo>
              <EstadoVacio
                titulo={filtroLimpio ? 'Sin coincidencias' : 'Sin ataques en la ventana'}
                descripcion={
                  filtroLimpio
                    ? 'Prueba con otra IP, puerto, protocolo o palabra de la firma.'
                    : undefined
                }
              />
            </TarjetaCuerpo>
          ) : (
            <>
              <Tabla id="detalle-flujos" tramo={tramo}>
                <thead>
                  <tr>
                    <Th>IP origen</Th>
                    {mostrarPunto && <Th>Punto</Th>}
                    <Th className="text-right">Puerto</Th>
                    <Th>IP destino (atacada)</Th>
                    <Th className="text-right">Puerto</Th>
                    <Th>Protocolo</Th>
                    <Th>Firma (tipo de ataque)</Th>
                    <Th className="text-right">Veces</Th>
                    <Th>Primera → última</Th>
                    <Th>Duración</Th>
                  </tr>
                </thead>
                <tbody>
                  {filtradas.map((f, idx) => (
                    <tr key={`${f.origen}-${f.destino}-${f.puerto_destino}-${f.firma}-${idx}`}>
                      <Td valor={ipANumero(f.origen)}>
                        <Copiar texto={f.origen} />
                      </Td>
                      {mostrarPunto && (
                        <Td valor={f.nombre_punto}>
                          {f.nombre_punto ? <Chip variante="nodo">{f.nombre_punto}</Chip> : '—'}
                        </Td>
                      )}
                      <Td className="text-right font-mono text-ink-2" valor={Number(f.puerto_origen) || -1}>
                        {f.puerto_origen || '—'}
                      </Td>
                      <Td valor={ipANumero(f.destino)}>
                        <Copiar texto={f.destino} className="text-brand-ink" />
                      </Td>
                      <Td className="text-right font-mono" valor={Number(f.puerto_destino) || -1}>
                        {f.puerto_destino || '—'}
                      </Td>
                      <Td className="font-mono uppercase">{f.protocolo || '—'}</Td>
                      <Td encoge title={f.firma}>
                        {f.firma_es || f.firma || '—'}
                      </Td>
                      <Td className="text-right font-mono font-semibold" valor={f.alertas}>
                        {f.alertas.toLocaleString('es-EC')}
                      </Td>
                      <Td
                        className="font-mono text-xs text-ink-2"
                        valor={f.primera ? new Date(f.primera).getTime() : 0}
                      >
                        {formatearHoraCorta(f.primera, true)} → {formatearHoraCorta(f.ultima, false)}
                      </Td>
                      <Td className="font-mono text-xs" valor={f.duracion_s}>
                        {formatearDuracion(f.duracion_s)}
                      </Td>
                    </tr>
                  ))}
                </tbody>
              </Tabla>
              <Paginacion
                pagina={paginaSegura}
                paginas={paginas}
                total={filtradas.length}
                tamano={tamano}
                onPagina={setPagina}
                onTamano={(t) => {
                  setTamano(t)
                  setPagina(1)
                }}
                unidad="flujos"
              />
            </>
          )}
        </Tarjeta>
      )}
    </div>
  )
}
