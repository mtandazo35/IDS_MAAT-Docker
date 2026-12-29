import * as React from 'react'
import { useQuery } from '@tanstack/react-query'
import { ChevronLeft, ChevronRight, Code2, Fingerprint, Loader2, RotateCcw, Search } from 'lucide-react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { ErrorApi } from '../api/cliente'
import {
  obtenerDetalleEvento,
  obtenerEventos,
  type EventoFila,
  type FiltrosEventos,
} from '../api/lectura'
import { AccionesFila } from '../componentes/ui/AccionesFila'
import { Aviso } from '../componentes/ui/Aviso'
import { Boton } from '../componentes/ui/Boton'
import { Chip } from '../componentes/ui/Chip'
import { Copiar } from '../componentes/ui/Copiar'
import { Modal } from '../componentes/ui/Modal'
import { AvisoSinActualizar } from '../componentes/ui/AvisoSinActualizar'
import { EstadoVacio, Tabla, Td, Th } from '../componentes/ui/Tabla'
import { Cargando } from '../componentes/ui/Cargando'
import { Tarjeta, TarjetaCuerpo } from '../componentes/ui/Tarjeta'
import { useSesion } from '../contexto/SesionContexto'
import { esPublica } from '../lib/ip'
import { formatearFechaHora } from '../lib/fechas'

const TIPOS_EVENTO = [
  { valor: 'alert', etiqueta: 'Alertas' },
  { valor: 'dns', etiqueta: 'DNS' },
  { valor: 'http', etiqueta: 'HTTP' },
  { valor: 'stats', etiqueta: 'Estadísticas' },
  { valor: 'todos', etiqueta: 'Todos' },
]

const DIRECCIONES = [
  { valor: '', etiqueta: 'origen o destino' },
  { valor: 'src', etiqueta: 'origen' },
  { valor: 'dst', etiqueta: 'destino' },
]

const SEVERIDADES = [
  { valor: '', etiqueta: 'Todas' },
  { valor: '1', etiqueta: '1 (Alta)' },
  { valor: '2', etiqueta: '2 (Media)' },
  { valor: '3', etiqueta: '3 (Baja)' },
  { valor: '4', etiqueta: '4 (Info)' },
]

const TAMANOS_PAGINA = ['10', '20', '30', '40', '50', '100', 'todos']

const CAMPOS_URL: (keyof FiltrosEventos)[] = [
  'desde',
  'hasta',
  'tipo',
  'firma',
  'sev',
  'ip',
  'ipdir',
  'puerto',
  'pdir',
  'proto',
  'por',
  'cursor',
]

function formatearFechaEc(iso: string | number): string {
  // los números de los eventos vienen en microsegundos
  return formatearFechaHora(iso, { unidad: 'us', segundos: true, vacio: String(iso) })
}

function ipPuerto(ip: unknown, port: unknown): string {
  if (typeof ip !== 'string' || !ip) return ''
  if (typeof port === 'number' && Number.isFinite(port)) return `${ip}:${port}`
  return ip
}

function resumenEvento(ev: Record<string, unknown>): {
  texto: string
  sev?: number
  detalle: string
} {
  const tipo = String(ev.event_type ?? '')
  if (tipo === 'alert' && ev.alert && typeof ev.alert === 'object') {
    const al = ev.alert as Record<string, unknown>
    const sev = typeof al.severity === 'number' ? al.severity : undefined
    const sid = al.signature_id !== undefined ? `SID ${al.signature_id}` : ''
    const cat = typeof al.category === 'string' ? al.category : ''
    return {
      texto: String(al.signature ?? 'Alerta'),
      sev,
      detalle: [sid, sev !== undefined ? `sev ${sev}` : '', cat].filter(Boolean).join(' · '),
    }
  }
  if (tipo === 'dns' && ev.dns && typeof ev.dns === 'object') {
    const dns = ev.dns as Record<string, unknown>
    let q = typeof dns.rrname === 'string' ? dns.rrname : ''
    if (!q && Array.isArray(dns.queries) && dns.queries[0] && typeof dns.queries[0] === 'object') {
      q = String((dns.queries[0] as Record<string, unknown>).rrname ?? '')
    }
    const extra = [dns.type, dns.rrtype, dns.rcode]
      .filter((x): x is string => typeof x === 'string' && Boolean(x))
      .join(' · ')
    return { texto: q || 'Consulta DNS', detalle: extra }
  }
  if (tipo === 'http' && ev.http && typeof ev.http === 'object') {
    const h = ev.http as Record<string, unknown>
    return {
      texto: `${String(h.hostname ?? '')}${String(h.url ?? '')}` || 'Petición HTTP',
      detalle: [h.http_method, h.status, h.http_user_agent].filter(Boolean).join(' · '),
    }
  }
  if (tipo === 'tls' && ev.tls && typeof ev.tls === 'object') {
    const s = ev.tls as Record<string, unknown>
    return {
      texto: String(s.sni ?? 'Sesión TLS'),
      detalle: String(s.version ?? ''),
    }
  }
  if (tipo === 'stats' && ev.stats && typeof ev.stats === 'object') {
    const s = ev.stats as Record<string, unknown>
    const cap = s.capture && typeof s.capture === 'object' ? (s.capture as Record<string, unknown>) : {}
    return {
      texto: `uptime ${String(s.uptime ?? '—')} s`,
      detalle: `paquetes ${String(cap.kernel_packets ?? '-')} · descartes ${String(cap.kernel_drops ?? '-')}`,
    }
  }
  return { texto: String(ev.app_proto ?? tipo ?? '—'), detalle: '' }
}

function leerFiltrosDeUrl(sp: URLSearchParams): FiltrosEventos {
  return {
    desde: sp.get('desde') || '',
    hasta: sp.get('hasta') || '',
    tipo: sp.get('tipo') || 'alert',
    firma: sp.get('firma') || '',
    sev: sp.get('sev') || '',
    ip: sp.get('ip') || '',
    ipdir: sp.get('ipdir') || '',
    puerto: sp.get('puerto') || '',
    pdir: sp.get('pdir') || '',
    proto: sp.get('proto') || '',
    por: sp.get('por') || '10',
    cursor: sp.get('cursor') || '',
  }
}

const inputCls =
  'h-9 w-full rounded-[8px] border border-line bg-surface px-2.5 text-sm text-ink placeholder:text-ink-3 focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/25'

/** Pantalla «Eventos»: buscador con filtros en URL, paginación por cursor y detalle JSON en modal. */
export function Eventos() {
  const { sesion, nodoActivo } = useSesion()
  const [searchParams, setSearchParams] = useSearchParams()
  const navigate = useNavigate()

  const filtrosUrl = React.useMemo(() => leerFiltrosDeUrl(searchParams), [searchParams])
  const [form, setForm] = React.useState<FiltrosEventos>(filtrosUrl)
  const [refSeleccionada, setRefSeleccionada] = React.useState<EventoFila | null>(null)
  const [avisoError, setAvisoError] = React.useState<string | null>(null)

  React.useEffect(() => {
    setForm(filtrosUrl)
  }, [filtrosUrl])

  const consulta = useQuery({
    queryKey: ['eventos', nodoActivo, filtrosUrl],
    queryFn: () => obtenerEventos(filtrosUrl, nodoActivo || undefined),
  })

  React.useEffect(() => {
    if (consulta.isError) {
      setAvisoError(
        consulta.error instanceof ErrorApi
          ? consulta.error.mensaje
          : 'No se pudieron consultar los eventos.',
      )
    }
  }, [consulta.isError, consulta.error])

  const consultaDetalle = useQuery({
    queryKey: ['evento-detalle', nodoActivo, refSeleccionada?.ref],
    queryFn: () => obtenerDetalleEvento(refSeleccionada!.ref, nodoActivo || undefined),
    enabled: refSeleccionada !== null,
  })

  const aplicarFiltros = (nuevos: FiltrosEventos, conservarCursor = false) => {
    const siguientes = new URLSearchParams()
    const nodo = searchParams.get('nodo')
    if (nodo) siguientes.set('nodo', nodo)
    for (const k of CAMPOS_URL) {
      if (k === 'cursor' && !conservarCursor) continue
      const v = nuevos[k]?.trim()
      if (v && !(k === 'tipo' && v === 'alert') && !(k === 'por' && v === '10')) {
        siguientes.set(k, v)
      }
    }
    setSearchParams(siguientes)
  }

  const limpiarFiltros = () => {
    const siguientes = new URLSearchParams()
    const nodo = searchParams.get('nodo')
    if (nodo) siguientes.set('nodo', nodo)
    setSearchParams(siguientes)
  }

  const irCursor = (cursor?: string | null) => {
    const siguientes = new URLSearchParams(searchParams)
    if (cursor) siguientes.set('cursor', cursor)
    else siguientes.delete('cursor')
    setSearchParams(siguientes)
  }

  const cambiarPor = (por: string) => {
    aplicarFiltros({ ...filtrosUrl, por, cursor: '' }, false)
  }

  const data = consulta.data
  const filas = data?.filas ?? []
  const mostrarPunto = nodoActivo === '_todos' || (sesion?.puntos.length ?? 0) > 1
  const nombresPuntos = React.useMemo(() => {
    const mapa = new Map<string, string>()
    for (const p of sesion?.puntos ?? []) mapa.set(p.id, p.nombre)
    return mapa
  }, [sesion?.puntos])

  const jsonDetalle = React.useMemo(() => {
    if (!consultaDetalle.data) return ''
    return JSON.stringify(consultaDetalle.data.evento, null, 2)
  }, [consultaDetalle.data])

  return (
    <div className="space-y-5">
      <div>
        <h2 className="text-[22px] font-extrabold tracking-tight text-ink">Eventos</h2>
        <p className="mt-1 text-xs text-ink-2">
          Eventos de Suricata (alertas, DNS, HTTP, estadísticas), más recientes primero.
        </p>
        {data?.disponible_desde && data.disponible_desde.length > 0 && (
          <p className="mt-1 text-xs text-ink-3" data-prueba="retencion-eventos">
            Eventos disponibles desde:{' '}
            {data.disponible_desde
              .map(
                (r) =>
                  `${nombresPuntos.get(r.pid) || r.pid} ${
                    r.desde ? formatearFechaHora(r.desde) : 'sin eventos'
                  }`,
              )
              .join(' · ')}
          </p>
        )}
      </div>

      <Tarjeta>
        <TarjetaCuerpo>
          <form
            onSubmit={(e) => {
              e.preventDefault()
              aplicarFiltros(form, false)
            }}
            className="grid grid-cols-2 gap-3 md:grid-cols-3 lg:grid-cols-6"
          >
            <label className="col-span-2 flex flex-col gap-1 text-xs font-medium text-ink-2 md:col-span-1">
              Desde
              <input
                type="datetime-local"
                step="1"
                value={form.desde ?? ''}
                onChange={(e) => setForm((prev) => ({ ...prev, desde: e.target.value }))}
                className={inputCls}
              />
            </label>
            <label className="col-span-2 flex flex-col gap-1 text-xs font-medium text-ink-2 md:col-span-1">
              Hasta
              <input
                type="datetime-local"
                step="1"
                value={form.hasta ?? ''}
                onChange={(e) => setForm((prev) => ({ ...prev, hasta: e.target.value }))}
                className={inputCls}
              />
            </label>
            <label className="flex flex-col gap-1 text-xs font-medium text-ink-2">
              Tipo
              <select
                value={form.tipo ?? 'alert'}
                onChange={(e) => setForm((prev) => ({ ...prev, tipo: e.target.value }))}
                className={inputCls}
              >
                {TIPOS_EVENTO.map((t) => (
                  <option key={t.valor} value={t.valor}>
                    {t.etiqueta}
                  </option>
                ))}
              </select>
            </label>
            <label className="flex flex-col gap-1 text-xs font-medium text-ink-2">
              Firma o SID
              <input
                type="text"
                value={form.firma ?? ''}
                onChange={(e) => setForm((prev) => ({ ...prev, firma: e.target.value }))}
                placeholder="texto o número"
                className={inputCls}
              />
            </label>
            <label className="flex flex-col gap-1 text-xs font-medium text-ink-2">
              Severidad
              <select
                value={form.sev ?? ''}
                onChange={(e) => setForm((prev) => ({ ...prev, sev: e.target.value }))}
                className={inputCls}
              >
                {SEVERIDADES.map((s) => (
                  <option key={s.valor} value={s.valor}>
                    {s.etiqueta}
                  </option>
                ))}
              </select>
            </label>
            <label className="flex flex-col gap-1 text-xs font-medium text-ink-2">
              Protocolo
              <input
                type="text"
                value={form.proto ?? ''}
                onChange={(e) => setForm((prev) => ({ ...prev, proto: e.target.value }))}
                placeholder="TCP"
                className={inputCls}
              />
            </label>

            <label className="flex flex-col gap-1 text-xs font-medium text-ink-2">
              IP
              <input
                type="text"
                value={form.ip ?? ''}
                onChange={(e) => setForm((prev) => ({ ...prev, ip: e.target.value }))}
                placeholder="192.0.2.10"
                className={inputCls}
              />
            </label>
            <label className="flex flex-col gap-1 text-xs font-medium text-ink-2">
              IP como
              <select
                value={form.ipdir ?? ''}
                onChange={(e) => setForm((prev) => ({ ...prev, ipdir: e.target.value }))}
                className={inputCls}
              >
                {DIRECCIONES.map((d) => (
                  <option key={d.valor} value={d.valor}>
                    {d.etiqueta}
                  </option>
                ))}
              </select>
            </label>
            <label className="flex flex-col gap-1 text-xs font-medium text-ink-2">
              Puerto
              <input
                type="text"
                inputMode="numeric"
                value={form.puerto ?? ''}
                onChange={(e) => setForm((prev) => ({ ...prev, puerto: e.target.value }))}
                placeholder="443"
                className={inputCls}
              />
            </label>
            <label className="flex flex-col gap-1 text-xs font-medium text-ink-2">
              Puerto como
              <select
                value={form.pdir ?? ''}
                onChange={(e) => setForm((prev) => ({ ...prev, pdir: e.target.value }))}
                className={inputCls}
              >
                {DIRECCIONES.map((d) => (
                  <option key={d.valor} value={d.valor}>
                    {d.etiqueta}
                  </option>
                ))}
              </select>
            </label>

            <div className="flex items-end gap-2 sm:col-span-2">
              <Boton type="submit" variante="primario">
                <Search className="size-4" aria-hidden="true" />
                Buscar
              </Boton>
              <Boton type="button" variante="contorno" onClick={limpiarFiltros}>
                <RotateCcw className="size-4" aria-hidden="true" />
                Limpiar
              </Boton>
            </div>
          </form>
        </TarjetaCuerpo>
      </Tarjeta>

      {data?.parcial && (
        <div className="flex flex-wrap items-center gap-2 text-xs text-ink-2">
          <Chip variante="warn">Resultado parcial</Chip>
          {data.motivo && (
            <span>
              Tope alcanzado ({data.motivo})
              {data.hasta_us ? ` · revisado hasta ${formatearFechaEc(data.hasta_us)}` : ''}
              {data.fichero_corte ? ` (${data.fichero_corte[1]})` : ''}
            </span>
          )}
          {data.omitidos.length > 0 && (
            <span>· {data.omitidos.length} fichero(s) omitido(s)</span>
          )}
          {data.sin_garantia && (
            <span>· Al continuar puede faltar algún evento escrito fuera de orden.</span>
          )}
        </div>
      )}

      <Tarjeta className="overflow-hidden">
        {consulta.isError && data && <AvisoSinActualizar error={consulta.error} />}
        {consulta.isLoading ? (
          <Cargando texto="Buscando eventos…" />
        ) : consulta.isError && !data ? (
          <TarjetaCuerpo>
            <EstadoVacio
              titulo="No se pudieron consultar los eventos"
              descripcion={
                consulta.error instanceof ErrorApi
                  ? consulta.error.mensaje
                  : 'Error al consultar la API.'
              }
            />
          </TarjetaCuerpo>
        ) : filas.length === 0 ? (
          <TarjetaCuerpo>
            <EstadoVacio
              titulo={data?.parcial ? 'Sin coincidencias en lo revisado' : 'Sin coincidencias'}
              descripcion={
                data?.parcial
                  ? 'La búsqueda fue parcial: puede haber eventos en lo que no se alcanzó a revisar.'
                  : 'Prueba ampliando el rango de fechas o quitando algún filtro.'
              }
            />
          </TarjetaCuerpo>
        ) : (
          <Tabla id="eventos-tabla" ordenLocal={false}>
            <thead>
              <tr>
                <Th sinOrden>Fecha</Th>
                {mostrarPunto && <Th sinOrden>Punto</Th>}
                <Th sinOrden>Tipo</Th>
                <Th sinOrden>Evento</Th>
                <Th sinOrden>Origen</Th>
                <Th sinOrden>Destino</Th>
                <Th sinOrden>Proto</Th>
                <Th sinOrden>
                  Detalle
                </Th>
              </tr>
            </thead>
            <tbody>
              {filas.map((fila) => {
                const ev = fila.evento
                const res = resumenEvento(ev)
                const origen = ipPuerto(ev.src_ip, ev.src_port)
                const destino = ipPuerto(ev.dest_ip, ev.dest_port)
                const proto = typeof ev.proto === 'string' ? ev.proto : '—'
                const tipo = String(ev.event_type ?? '—')
                // la de fuera: quien ataca o, si sale de un abonado, a quién contacta
                const ajena = [ev.src_ip, ev.dest_ip].find((x): x is string => typeof x === 'string' && esPublica(x))
                return (
                  <tr key={`${fila.pid}-${fila.fecha_us}-${fila.ref}`}>
                    <Td className="font-mono text-xs text-ink-2">{formatearFechaEc(fila.fecha)}</Td>
                    {mostrarPunto && (
                      <Td>
                        <Chip variante="nodo">{nombresPuntos.get(fila.pid) ?? fila.pid}</Chip>
                      </Td>
                    )}
                    <Td>
                      <Chip
                        variante={
                          res.sev === 1 ? 'bad' : res.sev === 2 ? 'warn' : 'muted'
                        }
                      >
                        {tipo}
                      </Chip>
                    </Td>
                    <Td encoge title={`${res.texto}${res.detalle ? ` · ${res.detalle}` : ''}`}>
                      <span className="font-medium text-ink">{res.texto}</span>
                      {res.detalle && <span className="ml-2 text-xs text-ink-2">{res.detalle}</span>}
                    </Td>
                    <Td>
                      <Copiar texto={origen} flotante />
                    </Td>
                    <Td>
                      <Copiar texto={destino} flotante className="text-brand-ink" />
                    </Td>
                    <Td className="font-mono uppercase">{proto}</Td>
                    <Td>
                      <AccionesFila
                        sujeto={res.texto}
                        acciones={[
                          {
                            texto: 'Ver JSON',
                            icono: Code2,
                            onSelect: () => setRefSeleccionada(fila),
                          },
                          ...(ajena
                            ? [
                                {
                                  texto: 'Analizar atacante',
                                  icono: Fingerprint,
                                  onSelect: () =>
                                    navigate(
                                      `/ataques?ip=${encodeURIComponent(ajena)}${nodoActivo ? `&nodo=${encodeURIComponent(nodoActivo)}` : ''}`,
                                    ),
                                },
                              ]
                            : []),
                        ]}
                      />
                    </Td>
                  </tr>
                )
              })}
            </tbody>
          </Tabla>
        )}

        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-line-2 px-4 py-3 text-sm">
          <div className="flex flex-wrap items-center gap-2">
            {filtrosUrl.cursor && (
              <Boton tamano="sm" variante="contorno" onClick={() => irCursor(null)}>
                <ChevronLeft className="size-4" aria-hidden="true" />
                Más recientes
              </Boton>
            )}
            {data?.siguiente && (
              <Boton tamano="sm" variante="contorno" onClick={() => irCursor(data.siguiente)}>
                {data.motivo && filas.length < Number(filtrosUrl.por || 10)
                  ? 'Continuar la búsqueda'
                  : 'Siguientes'}
                <ChevronRight className="size-4" aria-hidden="true" />
              </Boton>
            )}
            {filas.length > 0 && (
              <span className="text-xs text-ink-2">
                {filas.length} eventos · {formatearFechaEc(filas[0].fecha)} →{' '}
                {formatearFechaEc(filas[filas.length - 1].fecha)}
              </span>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-3 text-xs text-ink-2">
            {data && (
              <span>
                {data.ficheros} fichero(s), {(data.bytes / 1048576).toFixed(1)} MB leídos
              </span>
            )}
            <label className="flex items-center gap-2">
              Por página
              <select
                aria-label="Eventos por página"
                value={filtrosUrl.por || '10'}
                onChange={(e) => cambiarPor(e.target.value)}
                className="h-8 rounded-[8px] border border-line bg-surface px-2 text-sm text-ink focus:outline-none focus:ring-2 focus:ring-brand/40"
              >
                {TAMANOS_PAGINA.map((t) => (
                  <option key={t} value={t}>
                    {t === 'todos' ? 'Todos' : t}
                  </option>
                ))}
              </select>
            </label>
          </div>
        </div>
      </Tarjeta>

      <Modal
        abierto={refSeleccionada !== null}
        onCerrar={() => setRefSeleccionada(null)}
        titulo="Detalle del evento"
        descripcion={
          refSeleccionada
            ? `${nombresPuntos.get(refSeleccionada.pid) ?? refSeleccionada.pid} · ${formatearFechaEc(refSeleccionada.fecha)}`
            : undefined
        }
        tamano="xl"
        pie={
          <Boton variante="contorno" onClick={() => setRefSeleccionada(null)}>
            Cerrar
          </Boton>
        }
      >
        {consultaDetalle.isLoading ? (
          <div className="flex items-center justify-center gap-2 py-8 text-sm text-ink-2">
            <Loader2 className="size-4 animate-spin" aria-hidden="true" />
            Cargando JSON del evento…
          </div>
        ) : consultaDetalle.isError ? (
          <EstadoVacio
            titulo="No se pudo leer el evento"
            descripcion={
              consultaDetalle.error instanceof ErrorApi
                ? consultaDetalle.error.mensaje
                : 'La referencia ya no es válida.'
            }
          />
        ) : consultaDetalle.data ? (
          <div className="min-w-0 space-y-3">
            <div className="font-mono text-xs text-ink-2">
              Fichero: {consultaDetalle.data.fichero} · byte {consultaDetalle.data.offset}
            </div>
            {/* el JSON una sola vez, con salto de línea y su botón de copiar: antes salía también en una
                línea junto al botón y estiraba el modal más allá de su borde (2026-12-25) */}
            <Copiar texto={jsonDetalle} bloque className="max-h-[55vh] overflow-auto" />
          </div>
        ) : null}
      </Modal>

      <Aviso
        abierto={avisoError !== null}
        onCerrar={() => setAvisoError(null)}
        titulo="Error al buscar eventos"
        mensaje={avisoError}
        tono="bad"
      />
    </div>
  )
}
