import * as React from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  AlertTriangle,
  Eye,
  Loader2,
  Play,
  Plus,
  Search,
  Square,
  Trash2,
} from 'lucide-react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { ErrorApi } from '../api/cliente'
import {
  accionServicioPunto,
  ESTADOS_PUNTO,
  formatearBytes,
  formatearEdadIso,
  formatearRetencion,
  generarTokenOp,
  obtenerPuntos,
  RETENCION_OBJETIVO_DIAS,
  textoSalud,
  tonoEtapa,
  varianteSalud,
  varianteVpn,
  type PuntoListaItem,
} from '../api/puntos'
import { ModalAltaPunto } from '../componentes/puntos/ModalAltaPunto'
import { ModalBajaPunto } from '../componentes/puntos/ModalBajaPunto'
import { ModalOperacion } from '../componentes/puntos/ModalOperacion'
import { AccionesFila, type AccionFila } from '../componentes/ui/AccionesFila'
import { Aviso } from '../componentes/ui/Aviso'
import { Boton } from '../componentes/ui/Boton'
import { Chip } from '../componentes/ui/Chip'
import { Confirmar } from '../componentes/ui/Confirmar'
import { Copiar } from '../componentes/ui/Copiar'
import { Kpi } from '../componentes/ui/Kpi'
import { Punto } from '../componentes/ui/Punto'
import { EstadoVacio, Paginacion, Tabla, Td, Th } from '../componentes/ui/Tabla'
import { Tarjeta } from '../componentes/ui/Tarjeta'
import { useSesion } from '../contexto/SesionContexto'

const CLAVE_TAMANO_PAG = 'ids-puntos-tamano'

function leerTamanoInicial(): number {
  try {
    const raw = localStorage.getItem(CLAVE_TAMANO_PAG)
    const n = raw !== null ? Number(raw) : 20
    return [5, 10, 20, 50, 100, 0].includes(n) ? n : 20
  } catch {
    return 20
  }
}

/** Pantalla principal de Puntos (`/puntos`): KPIs, cola del orquestador, tabla, alta y baja. */
export function Puntos() {
  const { puede, sesion } = useSesion()
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const [searchParams, setSearchParams] = useSearchParams()

  const puedeVer = puede('puntos.ver')
  const puedeCrear = puede('puntos.crear')
  const puedeBorrar = puede('puntos.borrar')
  const puedeArrancar = puede('puntos.arrancar')

  const [filtro, setFiltro] = React.useState('')
  const [pagina, setPagina] = React.useState(1)
  const [tamano, setTamano] = React.useState<number>(() => leerTamanoInicial())

  const [altaAbierta, setAltaAbierta] = React.useState(() => searchParams.get('alta') === '1' && puedeCrear)
  const [puntoBaja, setPuntoBaja] = React.useState<{ id: string; nombre: string } | null>(null)
  const [accionConfirmar, setAccionConfirmar] = React.useState<{
    pid: string
    nombre: string
    accion: 'arrancar' | 'parar'
  } | null>(null)
  const [opActiva, setOpActiva] = React.useState<{ id: string; titulo: string; nota?: string } | null>(null)
  const [avisoError, setAvisoError] = React.useState<string | null>(null)

  React.useEffect(() => {
    if (searchParams.get('alta') === '1' && puedeCrear) {
      setAltaAbierta(true)
      const siguientes = new URLSearchParams(searchParams)
      siguientes.delete('alta')
      setSearchParams(siguientes, { replace: true })
    }
  }, [searchParams, setSearchParams, puedeCrear])

  const hayModalAbierto = Boolean(altaAbierta || puntoBaja || accionConfirmar || opActiva || avisoError)

  const consulta = useQuery({
    queryKey: ['puntos-lista'],
    queryFn: obtenerPuntos,
    enabled: puedeVer,
    refetchInterval: hayModalAbierto ? false : 30_000,
    refetchIntervalInBackground: false,
  })

  const mutServicio = useMutation({
    mutationFn: ({ pid, accion }: { pid: string; accion: 'arrancar' | 'parar' }) =>
      accionServicioPunto(pid, accion, generarTokenOp()),
    onSuccess: (res, vars) => {
      setAccionConfirmar(null)
      setOpActiva({
        id: res.op_id,
        titulo: vars.accion === 'arrancar' ? `Iniciar ${vars.pid}` : `Detener ${vars.pid}`,
      })
    },
    onError: (err) => {
      setAccionConfirmar(null)
      setAvisoError(err instanceof ErrorApi ? err.mensaje : 'No se pudo encolar la orden.')
    },
  })

  const cambiarTamano = (nuevo: number) => {
    setTamano(nuevo)
    setPagina(1)
    try {
      localStorage.setItem(CLAVE_TAMANO_PAG, String(nuevo))
    } catch {
      // Sin acceso a localStorage.
    }
  }

  const datos = consulta.data

  const edadEstadoSeg = React.useMemo(() => {
    if (!datos?.estado_actualizado) return null
    const t = Date.parse(datos.estado_actualizado)
    if (Number.isNaN(t)) return null
    return Math.max(0, Math.floor((Date.now() - t) / 1000))
  }, [datos?.estado_actualizado])

  const colaTexto = React.useMemo(() => {
    if (!datos?.cola) return ''
    const en = datos.cola.en_curso
    const enCurso = en
      ? `en curso: ${en.orden || 'orden'} ${en.pid || ''} ${en.paso ? `(${en.paso})` : ''}`.trim()
      : 'libre'
    const partes = [`Cola del orquestador: ${enCurso}`]
    if (typeof datos.cola.pendientes === 'number') {
      partes.push(`pendientes: ${datos.cola.pendientes}`)
    }
    const cap = datos.capacidad
    if (cap && Object.keys(cap).length > 0) {
      const caben = Object.entries(cap)
        .map(([k, v]) => `${k} ${v}`)
        .join(', ')
      partes.push(`caben más puntos: ${caben}`)
    }
    return partes.join(' · ')
  }, [datos?.cola, datos?.capacidad])

  const puntos = datos?.puntos ?? []

  const resumenDisco = React.useMemo(() => {
    let total: number | null = null
    let libre: number | null = null
    let usado: number | null = null
    let librePct: number | null = null

    if (datos?.disco && datos.disco.total > 0) {
      total = datos.disco.total
      libre = datos.disco.libre
      usado = datos.disco.usado
      librePct =
        typeof datos.disco.srv_ids_libre_pct === 'number'
          ? Math.round(datos.disco.srv_ids_libre_pct)
          : Math.round((libre / total) * 100)
    } else {
      const conDisco = puntos.find(
        (p) =>
          typeof p.retencion?.disco_total === 'number' &&
          p.retencion.disco_total > 0 &&
          typeof p.retencion?.disco_libre === 'number',
      )
      if (conDisco?.retencion?.disco_total && conDisco.retencion.disco_libre != null) {
        total = conDisco.retencion.disco_total
        libre = conDisco.retencion.disco_libre
        usado = Math.max(0, total - libre)
        librePct = Math.round((libre / total) * 100)
      }
    }

    if (total === null || usado === null || librePct === null) return null
    return {
      texto: `Disco del IDS: ${formatearBytes(usado)} de ${formatearBytes(total)} usados (${librePct.toLocaleString('es-EC')} % libre)`,
      librePct: datos?.disco && datos.disco.total > 0 ? (datos.disco.libre / datos.disco.total) * 100 : null,
    }
  }, [datos?.disco, puntos])

  const librePctDisco =
    resumenDisco?.librePct ??
    (typeof datos?.disco?.srv_ids_libre_pct === 'number' ? datos.disco.srv_ids_libre_pct : null)

  const maxBytes = React.useMemo(
    () =>
      puntos.reduce(
        (max, p) => (typeof p.retencion?.bytes === 'number' && p.retencion.bytes > max ? p.retencion.bytes : max),
        0,
      ),
    [puntos],
  )

  if (!puedeVer) {
    return (
      <Tarjeta className="p-6">
        <h2 className="text-lg font-bold text-ink">Sin permiso</h2>
        <p className="mt-1 text-sm text-ink-2">
          Tus permisos no incluyen el apartado de Puntos. Si lo necesitas, pídeselo a un administrador.
        </p>
      </Tarjeta>
    )
  }

  const q = filtro.trim().toLowerCase()
  const filtrados = q
    ? puntos.filter(
        (p) =>
          p.nombre.toLowerCase().includes(q) ||
          p.id.toLowerCase().includes(q) ||
          (p.estado || '').toLowerCase().includes(q),
      )
    : puntos

  const totalFiltrados = filtrados.length
  const paginas = tamano > 0 ? Math.max(1, Math.ceil(totalFiltrados / tamano)) : 1
  const paginaSegura = Math.min(pagina, paginas)
  const tramo: [number, number] | undefined =
    tamano > 0 ? [(paginaSegura - 1) * tamano, paginaSegura * tamano] : undefined

  const construirAcciones = (p: PuntoListaItem): AccionFila[] => {
    const lista: AccionFila[] = [
      {
        texto: 'Ver ficha',
        icono: Eye,
        onSelect: () => navigate(`/puntos/${p.id}`),
      },
    ]
    if (puedeArrancar) {
      const parado = p.estado === 'parado' || p.vpn.clave === 'parada'
      lista.push({
        texto: parado ? 'Iniciar' : 'Detener',
        icono: parado ? Play : Square,
        onSelect: () =>
          setAccionConfirmar({
            pid: p.id,
            nombre: p.nombre,
            accion: parado ? 'arrancar' : 'parar',
          }),
      })
    }
    if (puedeBorrar) {
      lista.push({
        texto: 'Eliminar',
        icono: Trash2,
        peligro: true,
        separadoAntes: true,
        onSelect: () => setPuntoBaja({ id: p.id, nombre: p.nombre }),
      })
    }
    return lista
  }

  // Barra de la retención: escala relativa al punto que más ocupa (ese llena la barra); con un relleno
  // mínimo para que un punto pequeño se vea. El color lo da el libre del disco del IDS (≥ 30 % verde,
  // 15–30 % ámbar, < 15 % rojo: es lo que dispara el borrado anticipado).
  const anchoBarra = (bytes: number | null): number => {
    if (bytes === null || bytes <= 0 || maxBytes <= 0) return 0
    return Math.min(100, Math.max(8, (bytes / maxBytes) * 100))
  }
  const librePctFila = (dePunto: number | null): number | null => librePctDisco ?? dePunto
  const colorLibre = (libre: number | null): string =>
    libre === null || libre >= 30 ? 'bg-ok' : libre >= 15 ? 'bg-warn' : 'bg-bad'

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="space-y-1">
          <h2 className="text-[22px] font-extrabold tracking-tight text-ink">Puntos</h2>
          <p className="text-xs text-ink-2">
            Cada punto es un MikroTik con su propia VPN (o directo por la red local) y su propio Suricata.
            {colaTexto && <span className="ml-1.5 text-ink">{colaTexto}</span>}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Link
            to="/ajustes"
            className="inline-flex h-9 items-center justify-center rounded-[9px] border border-line bg-surface px-4 text-sm font-semibold text-ink transition-colors hover:bg-surface-2"
          >
            Volver a Ajustes
          </Link>
          {puedeCrear && (
            <Boton onClick={() => setAltaAbierta(true)}>
              <Plus className="size-4" aria-hidden="true" />
              Agregar punto
            </Boton>
          )}
        </div>
      </div>

      {datos && (edadEstadoSeg === null || edadEstadoSeg > 60) && (
        <div className="flex items-start gap-2.5 rounded-[12px] border border-[#f2d3ad] bg-warn-soft px-4 py-3 text-xs text-warn dark:border-warn/30">
          <AlertTriangle className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
          <p>
            {edadEstadoSeg === null
              ? 'No se puede leer el estado del orquestador (estado.json). Si acabas de instalar, espera unos segundos; si sigue, revisa el servicio ids-orq en el servidor.'
              : `El estado tiene ${formatearEdadIso(datos.estado_actualizado) ?? `${edadEstadoSeg} s`}: el orquestador no lo está actualizando (debería ser cada 15 s).`}
          </p>
        </div>
      )}

      {datos && (
        <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
          <Kpi
            valor={datos.totales.puntos.toLocaleString('es-EC')}
            etiqueta="Puntos registrados"
            tono="brand"
          />
          <Kpi
            valor={`${datos.totales.operativos.toLocaleString('es-EC')} / ${datos.totales.puntos.toLocaleString('es-EC')}`}
            etiqueta="Operativos (salud por etapas)"
            tono={
              datos.totales.puntos > 0 && datos.totales.operativos === datos.totales.puntos
                ? 'ok'
                : datos.totales.puntos > 0
                  ? 'warn'
                  : 'muted'
            }
          />
          <Kpi
            valor={`${datos.totales.vpn_conectadas.toLocaleString('es-EC')} / ${datos.totales.puntos.toLocaleString('es-EC')}`}
            etiqueta="MikroTik conectados"
            tono={
              datos.totales.puntos > 0 && datos.totales.vpn_conectadas === datos.totales.puntos
                ? 'ok'
                : 'warn'
            }
          />
          <Kpi
            valor={datos.totales.alertas_24h.toLocaleString('es-EC')}
            etiqueta={sesion?.puede_todos ? 'Alertas 24 h (todos los puntos)' : 'Alertas 24 h (tus puntos)'}
            tono="muted"
          />
        </div>
      )}

      {resumenDisco && (
        <p className="text-xs font-medium text-ink-2">{resumenDisco.texto}</p>
      )}

      <Tarjeta className="overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line-2 px-4 py-3">
          <div className="relative w-full max-w-xs">
            <Search
              className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-ink-3"
              aria-hidden="true"
            />
            <input
              type="search"
              value={filtro}
              onChange={(e) => {
                setFiltro(e.target.value)
                setPagina(1)
              }}
              aria-label="Filtrar puntos"
              placeholder="Filtrar por nombre, ID o estado…"
              className="h-8 w-full rounded-[8px] border border-line bg-surface pl-9 pr-3 text-sm text-ink placeholder:text-ink-3 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50"
            />
          </div>
          {consulta.isFetching && !consulta.isLoading && (
            <span className="inline-flex items-center gap-1.5 text-xs text-ink-3">
              <Loader2 className="size-3.5 animate-spin" aria-hidden="true" />
              Actualizando…
            </span>
          )}
        </div>

        {consulta.isLoading ? (
          <div className="flex items-center justify-center gap-2 py-12 text-sm text-ink-2">
            <Loader2 className="size-5 animate-spin text-brand" aria-hidden="true" />
            <span>Cargando puntos…</span>
          </div>
        ) : consulta.isError ? (
          <div className="p-6 text-center text-sm text-bad">
            {consulta.error instanceof ErrorApi
              ? consulta.error.mensaje
              : 'No se pudo cargar la lista de puntos.'}
          </div>
        ) : filtrados.length === 0 ? (
          <EstadoVacio
            titulo={puntos.length === 0 ? 'Todavía no hay puntos' : 'Sin puntos que coincidan con el filtro'}
            descripcion={
              puntos.length === 0
                ? puedeCrear
                  ? 'Pulsa «Agregar punto» para dar de alta el primero.'
                  : 'Los puntos los da de alta un administrador.'
                : 'Prueba con otro término de búsqueda.'
            }
          />
        ) : (
          <>
            <Tabla id="puntos-lista-v3" tramo={tramo}>
              <thead>
                <tr>
                  <Th>Punto</Th>
                  <Th>Estado</Th>
                  <Th title="Salud por etapas">Salud</Th>
                  <Th>Conexión</Th>
                  <Th>Espejo</Th>
                  <Th>Suricata</Th>
                  <Th>Alertas 24 h</Th>
                  <Th title="Lo que ocupan los datos del punto y su parte del disco del IDS">Uso</Th>
                  <Th title="Desde cuándo hay datos y el máximo de días que guarda el punto">Retención</Th>
                  <Th sinOrden>
                    Acciones
                  </Th>
                </tr>
              </thead>
              <tbody>
                {filtrados.map((p) => {
                  const estadoTxt = p.estado ? (ESTADOS_PUNTO[p.estado] ?? p.estado) : '—'
                  const edadEspejo = formatearEdadIso(p.espejo_ultimo)
                  const ret = formatearRetencion(p.retencion)
                  return (
                    <tr key={p.id}>
                      <Td valor={p.nombre}>
                        <div className="flex flex-col items-center gap-0.5">
                          <Link
                            to={`/puntos/${p.id}`}
                            className="font-semibold text-brand-ink hover:underline"
                          >
                            {p.nombre}
                          </Link>
                          <Copiar texto={p.id} flotante className="text-xs text-ink-3" />
                        </div>
                      </Td>
                      <Td valor={estadoTxt}>
                        <span>{estadoTxt}</span>
                      </Td>
                      <Td valor={textoSalud(p.salud)}>
                        <div className="flex flex-col items-center gap-1" title={p.salud.nota || undefined}>
                          <Chip variante={varianteSalud(p.salud.estado)}>{textoSalud(p.salud)}</Chip>
                          {p.salud.etapas.length > 0 && (
                            <span className="inline-flex items-center gap-1">
                              {p.salud.etapas.map((et) => (
                                <Punto
                                  key={et.id || et.nombre}
                                  tono={tonoEtapa(et.estado)}
                                  title={`${et.nombre}: ${et.estado}${et.detalle ? ` — ${et.detalle}` : ''}`}
                                />
                              ))}
                            </span>
                          )}
                        </div>
                      </Td>
                      <Td valor={p.vpn.texto}>
                        <Chip variante={varianteVpn(p.vpn.clave)} title={p.vpn.motivo}>
                          <Punto tono={varianteVpn(p.vpn.clave)} />
                          {p.vpn.texto}
                        </Chip>
                      </Td>
                      <Td valor={p.espejo_pps ?? -1} className="font-mono text-xs">
                        {p.espejo_pps !== null ? `${Math.round(p.espejo_pps)} paq/s` : '—'}
                        {edadEspejo && <span className="mt-0.5 block font-sans text-ink-3">hace {edadEspejo}</span>}
                      </Td>
                      <Td valor={p.suricata}>{p.suricata || '—'}</Td>
                      <Td valor={p.alertas_24h} className="font-mono font-semibold">
                        <Link
                          to={`/eventos?nodo=${encodeURIComponent(p.id)}`}
                          className="text-brand-ink hover:underline"
                        >
                          {p.alertas_24h.toLocaleString('es-EC')}
                        </Link>
                      </Td>
                      <Td valor={ret.bytes ?? -1}>
                        {ret.bytesTexto !== null ? (
                          <div
                            className="mx-auto grid w-[12.75rem] grid-cols-[4rem_4.5rem_3.25rem] items-center gap-x-2 whitespace-nowrap text-xs"
                            title={`Lo que ocupan los datos de este punto. La barra compara con el punto que más ocupa; el color sigue al libre del disco${librePctFila(ret.librePct) !== null ? ` (${Math.round(librePctFila(ret.librePct) ?? 0).toLocaleString('es-EC')} % libre)` : ''}.`}
                          >
                            <span
                              className="relative h-2 w-16 overflow-hidden rounded-full bg-ink-3/30 ring-1 ring-inset ring-ink-3/20"
                              aria-hidden="true"
                              data-barra-disco=""
                            >
                              <span
                                className={`absolute inset-y-0 left-0 rounded-full ${colorLibre(librePctFila(ret.librePct))}`}
                                style={{ width: `${anchoBarra(ret.bytes)}%` }}
                              />
                            </span>
                            <span className="text-right font-semibold tabular-nums text-ink">{ret.bytesTexto}</span>
                            <span className="text-right tabular-nums text-ink-2" title="del disco del IDS">
                              {ret.pctDisco !== null
                                ? `${ret.pctDisco.toLocaleString('es-EC', { minimumFractionDigits: 1, maximumFractionDigits: 1 })} %`
                                : '—'}
                            </span>
                          </div>
                        ) : (
                          <span className="text-xs text-ink-3">—</span>
                        )}
                      </Td>
                      <Td valor={ret.dias ?? -1}>
                        <div className="mx-auto w-[8.5rem] text-left text-xs">
                          <div className="whitespace-nowrap text-ink-2">
                            {ret.desdeTexto !== null ? `Desde ${ret.desdeTexto}` : 'Sin eventos todavía'}
                          </div>
                          <div className="inline-flex items-center gap-1 whitespace-nowrap">
                            <span className="font-semibold tabular-nums text-ink">
                              {ret.dias !== null ? `${ret.dias} de ${ret.objetivo} días` : `Máx. ${ret.objetivo} días`}
                            </span>
                            {ret.avisoAnticipado && (
                              <span role="img" title={ret.tituloAnticipado} aria-label={ret.tituloAnticipado}>
                                <AlertTriangle className="size-3.5 shrink-0 text-warn" aria-hidden="true" />
                              </span>
                            )}
                          </div>
                        </div>
                      </Td>
                      <Td>
                        <AccionesFila acciones={construirAcciones(p)} sujeto={p.nombre} />
                      </Td>
                    </tr>
                  )
                })}
              </tbody>
            </Tabla>
            <Paginacion
              pagina={paginaSegura}
              paginas={paginas}
              total={totalFiltrados}
              tamano={tamano}
              onPagina={setPagina}
              onTamano={cambiarTamano}
              unidad="puntos"
            />
          </>
        )}
      </Tarjeta>

      <p className="text-xs text-ink-2">
        Retención: cada punto guarda como mucho los días que dice su ficha ({RETENCION_OBJETIVO_DIAS} por defecto,
        hasta 90); la columna muestra desde cuándo hay datos reales y cuántos días son de ese máximo (si el
        disco se llena, se borran antes los más viejos). La captura es reducida:
        los primeros 10 KB de cada conexión de los prefijos elegidos.
      </p>

      <ModalAltaPunto
        abierto={altaAbierta}
        capacidad={datos?.capacidad}
        onCerrar={() => setAltaAbierta(false)}
        onCreado={(opId, nombre) => {
          setAltaAbierta(false)
          setOpActiva({ id: opId, titulo: `Crear punto · ${nombre}` })
        }}
      />

      <ModalBajaPunto
        punto={puntoBaja}
        onCerrar={() => setPuntoBaja(null)}
        onEncolada={(opId, nota) => {
          const nombre = puntoBaja?.nombre || ''
          setPuntoBaja(null)
          setOpActiva({
            id: opId,
            titulo: `Dar de baja · ${nombre}`,
            nota: nota || undefined,
          })
        }}
      />

      <Confirmar
        abierto={Boolean(accionConfirmar)}
        onCerrar={() => setAccionConfirmar(null)}
        onConfirmar={() => {
          if (accionConfirmar) {
            mutServicio.mutate({ pid: accionConfirmar.pid, accion: accionConfirmar.accion })
          }
        }}
        titulo={accionConfirmar?.accion === 'arrancar' ? 'Iniciar punto' : 'Detener punto'}
        mensaje={
          accionConfirmar?.accion === 'arrancar'
            ? `Se arrancará la VPN (o receptor) y el Suricata de ${accionConfirmar.nombre}.`
            : `Se parará la VPN (o receptor) y el Suricata de ${accionConfirmar?.nombre}: dejará de vigilarse hasta que lo inicies.`
        }
        textoConfirmar={accionConfirmar?.accion === 'arrancar' ? 'Iniciar' : 'Detener'}
        peligro={accionConfirmar?.accion === 'parar'}
        ocupado={mutServicio.isPending}
      />

      <ModalOperacion
        opId={opActiva?.id ?? null}
        titulo={opActiva?.titulo}
        notaInicial={opActiva?.nota}
        onCerrar={() => setOpActiva(null)}
        onTerminada={() => {
          void queryClient.invalidateQueries({ queryKey: ['puntos-lista'] })
          void queryClient.invalidateQueries({ queryKey: ['sesion'] })
        }}
      />

      <Aviso
        abierto={Boolean(avisoError)}
        onCerrar={() => setAvisoError(null)}
        titulo="No se pudo completar la acción"
        mensaje={avisoError ?? ''}
        tono="bad"
      />
    </div>
  )
}
