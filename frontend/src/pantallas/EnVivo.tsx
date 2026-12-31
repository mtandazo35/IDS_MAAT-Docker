import * as React from 'react'
import * as DropdownMenu from '@radix-ui/react-dropdown-menu'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ArrowRight, Loader2 } from 'lucide-react'
import { Link, useSearchParams } from 'react-router-dom'
import { ErrorApi } from '../api/cliente'
import {
  cambiarVentanaResumen,
  obtenerEstadoResumen,
  obtenerResumen,
  type AtacantesDestino,
  type ParBarra,
} from '../api/resumen'
import { HistorialRango } from '../componentes/envivo/HistorialRango'
import { LineaTiempo } from '../componentes/envivo/LineaTiempo'
import { MapaDestinos } from '../componentes/envivo/MapaDestinos'
import { etiquetaRango, RANGOS_LARGOS, RANGOS_VIVOS, type Rango } from '../componentes/envivo/rangos'
import { SelectorRango } from '../componentes/envivo/SelectorRango'
import { Aviso } from '../componentes/ui/Aviso'
import { Boton } from '../componentes/ui/Boton'
import { Chip } from '../componentes/ui/Chip'
import { Copiar } from '../componentes/ui/Copiar'
import { Kpi } from '../componentes/ui/Kpi'
import { Punto } from '../componentes/ui/Punto'
import { EstadoVacio, Tabla, Td, Th } from '../componentes/ui/Tabla'
import { Cargando } from '../componentes/ui/Cargando'
import { Tarjeta, TarjetaCabecera, TarjetaCuerpo, TarjetaTitulo } from '../componentes/ui/Tarjeta'
import { useSesion } from '../contexto/SesionContexto'
import { copiarTexto } from '../lib/copiar'
import { formatearFechaHora, paraFiltro } from '../lib/fechas'
import { COLOR_NIVEL, nivelRelativo } from '../lib/niveles'

interface FilaRanking {
  principal: string
  punto: string
  puerto: string
  /** «+N» puertos más, además del principal. */
  otros: string
  valor: number
}

function filaRanking([etq, valor]: ParBarra): FilaRanking {
  if (typeof etq === 'string') return { principal: etq, punto: '', puerto: '', otros: '', valor }
  const [ip, punto, puerto, otros] = etq
  return { principal: ip, punto, puerto, otros: otros ?? '', valor }
}

/** Ruta de Detalle filtrada por una IP; la ventana es la del punto, así que se respeta sola. */
function rutaDetalle(campo: 'destino' | 'origen', ip: string, nodo: string, punto = '') {
  const q = new URLSearchParams({ [campo]: ip })
  if (punto) q.set('punto', punto)
  if (nodo) q.set('nodo', nodo)
  return `/detalle?${q.toString()}`
}

/** El atacante principal de un destino y, en «+N», los demás con sus alertas. */
function AtacadoPor({ destino, datos }: { destino: string; datos?: AtacantesDestino }) {
  const { nodoActivo } = useSesion()
  const principal = datos?.top[0]
  if (!datos || !principal) return <>—</>
  const [ip, punto, alertas] = principal
  const otros = datos.total - 1
  return (
    <span className="inline-grid grid-cols-[15ch_4ch] items-center gap-x-5 text-left font-mono text-xs">
      <span title={`${punto ? `${punto} · ` : ''}${alertas.toLocaleString('es-EC')} alertas`}>
        <Copiar texto={ip} flotante className="text-xs text-brand-ink" />
      </span>
      {/* también con un solo atacante: el menú lleva «Ver todo en Detalle» */}
        <DropdownMenu.Root>
          <DropdownMenu.Trigger
            aria-label={`Ver quién ataca a ${destino}${otros > 0 ? `: ${otros} más` : ''}`}
            className="toque relative cursor-pointer justify-self-start rounded px-0.5 font-mono text-xs text-ink-2 hover:text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50"
          >
            {otros > 0 ? `+${otros}` : '⋯'}
          </DropdownMenu.Trigger>
          <DropdownMenu.Portal>
            <DropdownMenu.Content
              align="end"
              sideOffset={4}
              className="z-[60] max-h-72 min-w-[15rem] overflow-y-auto rounded-[12px] border border-line bg-surface p-1 text-xs text-ink shadow-[var(--ids-shadow-2)]"
            >
              <DropdownMenu.Label className="px-2.5 py-1.5 font-semibold text-ink-2">
                Atacan a {destino} · tocar para copiar
              </DropdownMenu.Label>
              {datos.top.map(([otraIp, otroPunto, n]) => (
                <DropdownMenu.Item
                  key={`${otroPunto}-${otraIp}`}
                  onSelect={() => void copiarTexto(otraIp)}
                  className="flex cursor-pointer items-center gap-3 rounded-[8px] px-2.5 py-1.5 outline-none data-[highlighted]:bg-surface-2"
                >
                  <span className="font-mono text-brand-ink">{otraIp}</span>
                  {otroPunto && <span className="text-ink-2">{otroPunto}</span>}
                  <span className="ml-auto font-mono font-semibold">{n.toLocaleString('es-EC')}</span>
                </DropdownMenu.Item>
              ))}
              {datos.total > datos.top.length && (
                <DropdownMenu.Label className="px-2.5 py-1.5 text-ink-2">
                  y {datos.total - datos.top.length} más
                </DropdownMenu.Label>
              )}
              <DropdownMenu.Separator className="my-1 h-px bg-line-2" />
              <DropdownMenu.Item asChild>
                <Link
                  to={rutaDetalle('destino', destino, nodoActivo)}
                  className="flex cursor-pointer items-center justify-center gap-2 rounded-[8px] px-2.5 py-2 font-semibold text-brand-ink outline-none data-[highlighted]:bg-surface-2"
                >
                  Ver todo en Detalle
                  <ArrowRight className="size-3.5" aria-hidden="true" />
                </Link>
              </DropdownMenu.Item>
            </DropdownMenu.Content>
          </DropdownMenu.Portal>
        </DropdownMenu.Root>
      {/* en «Todos» la misma IP privada existe en varios puntos: sin el nombre no se sabe cuál es */}
      {punto && <span className="col-span-2 truncate font-sans text-[11px] text-ink-3">{punto}</span>}
    </span>
  )
}

/** Los 10 primeros de un ranking en tabla. Punto y Puerto solo salen si el ranking los trae. */
function TablaRanking({
  id,
  titulo,
  columna,
  datos,
  esIp = true,
  atacantes,
}: {
  id: string
  titulo: string
  columna: string
  datos: ParBarra[]
  esIp?: boolean
  /** Solo en destinos: añade la columna «Atacado por». */
  atacantes?: Record<string, AtacantesDestino>
}) {
  const { nodoActivo } = useSesion()
  // en las tablas de atacantes, cada IP origen lleva el acceso a sus flujos
  const enlaceOrigen = id === 'origenes' || id === 'puertos'
  const filas = datos.slice(0, 10).map(filaRanking)
  const maxVal = filas.reduce((m, f) => Math.max(m, f.valor), 0) || 1
  const conPunto = filas.some((f) => f.punto)
  const conPuerto = filas.some((f) => f.puerto)
  // puerto y «+N» en dos huecos del ancho del texto más largo: quedan en columna sin ensanchar la tabla
  const anchoPuerto = Math.max(1, ...filas.map((f) => f.puerto?.length ?? 0))
  const anchoOtros = Math.max(0, ...filas.map((f) => f.otros?.length ?? 0))
  const huecosPuerto = anchoOtros ? `${anchoPuerto}ch ${anchoOtros}ch` : `${anchoPuerto}ch`

  return (
    <Tarjeta className="flex min-w-0 flex-col overflow-hidden">
      <TarjetaCabecera>
        <TarjetaTitulo>{titulo}</TarjetaTitulo>
      </TarjetaCabecera>
      {filas.length === 0 ? (
        <TarjetaCuerpo>
          <p className="py-6 text-center text-sm text-ink-2">Sin datos en esta ventana.</p>
        </TarjetaCuerpo>
      ) : (
        // las preferencias de columnas se guardan por número de columna: con y sin Punto son tablas distintas
        <Tabla
          id={`envivo-${id}${conPunto ? '-punto' : ''}-${atacantes ? 'v3' : 'v2'}`}
          pareja
          aria-label={titulo}
          className="text-[13px]"
        >
          <thead>
            <tr>
              {/* los pesos suman 6,25 en los cuatro cuadros: «Alertas» y «Nivel» caen en la misma vertical */}
              <Th peso={4.35 - (conPunto ? (conPuerto ? 1.9 : 2.35) : 0) - (conPuerto ? 0.95 : 0) - (atacantes ? 1.8 : 0)}>{columna}</Th>
              {atacantes && <Th peso={1.8}>Atacado por</Th>}
              {conPunto && <Th peso={conPuerto ? 1.9 : 2.35}>Punto</Th>}
              {conPuerto && <Th peso={0.95}>Puerto</Th>}
              <Th>Alertas</Th>
              <Th peso={0.9}>Nivel</Th>
            </tr>
          </thead>
          <tbody>
            {filas.map((f, i) => (
              <tr key={`${f.principal}-${f.punto}-${f.puerto}-${i}`}>
                <Td title={f.principal}>
                  {esIp ? (
                    <span className="inline-flex items-center gap-1">
                      <span className="inline-block w-[15ch] text-left font-mono text-xs">
                        <Copiar texto={f.principal} flotante className="text-xs text-brand-ink" />
                      </span>
                      {enlaceOrigen && (
                        <Link
                          to={rutaDetalle('origen', f.principal, nodoActivo, f.punto)}
                          aria-label={`Ver en Detalle los flujos de ${f.principal}`}
                          title="Ver en Detalle"
                          className="toque relative rounded text-ink-3 hover:text-brand-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50"
                        >
                          <ArrowRight className="size-3" aria-hidden="true" />
                        </Link>
                      )}
                    </span>
                  ) : (
                    f.principal
                  )}
                </Td>
                {atacantes && (
                  <Td valor={atacantes[f.principal]?.top[0]?.[0] ?? ''}>
                    <AtacadoPor destino={f.principal} datos={atacantes[f.principal]} />
                  </Td>
                )}
                {conPunto && <Td title={f.punto || undefined}>{f.punto || '—'}</Td>}
                {conPuerto && (
                  <Td className="font-mono text-xs">
                    <span className="inline-grid gap-x-1.5 text-left" style={{ gridTemplateColumns: huecosPuerto }}>
                      <span>{f.puerto || '—'}</span>
                      {f.otros && (
                        <span className="text-ink-2" title={`${f.otros} puertos más`}>
                          {f.otros}
                        </span>
                      )}
                    </span>
                  </Td>
                )}
                <Td valor={f.valor} className="font-mono font-semibold">
                  {f.valor.toLocaleString('es-EC')}
                </Td>
                <Td valor={f.valor}>
                  <div className="mx-auto h-2 w-full max-w-20 overflow-hidden rounded-full bg-surface-2" aria-hidden="true">
                    <div
                      className="barra-crece h-full rounded-full"
                      style={{
                        width: `${Math.max(3, Math.round((f.valor / maxVal) * 100))}%`,
                        backgroundColor: COLOR_NIVEL[nivelRelativo(f.valor / maxVal)],
                      }}
                    />
                  </div>
                </Td>
              </tr>
            ))}
          </tbody>
        </Tabla>
      )}
    </Tarjeta>
  )
}

/** Pantalla principal «En vivo» con KPIs, línea de tiempo, mapa, tablas y sondeo cada 20 s. */
export function EnVivo() {
  const { nodoActivo, puede } = useSesion()
  const queryClient = useQueryClient()
  const [avisoError, setAvisoError] = React.useState<string | null>(null)
  const versionVistaRef = React.useRef<string | null>(null)
  // el rango largo vive en la dirección (?dias=7): es de quien mira, no de todo el panel
  const [parametros, setParametros] = useSearchParams()
  const diasUrl = Number(parametros.get('dias'))
  const dias = puede('resumen.historico') && RANGOS_LARGOS.some((r) => r.dias === diasUrl) ? diasUrl : null

  const consultaResumen = useQuery({
    queryKey: ['resumen', nodoActivo],
    queryFn: () => obtenerResumen(nodoActivo || undefined),
    // sin un primer resumen nada más volvería a pedirlo: se insiste mientras se genera o falla
    refetchInterval: (q) =>
      q.state.data?.pendiente || q.state.status === 'error' || (!q.state.data && q.state.errorUpdateCount > 0)
        ? 5_000
        : false,
  })

  const consultaEstado = useQuery({
    queryKey: ['resumen-estado', nodoActivo],
    queryFn: () => obtenerEstadoResumen(nodoActivo || undefined),
    // mientras se genera otra ventana, el avance («3 de 9») cada 1 s; si no, cada 20 s
    refetchInterval: (q) => (q.state.data?.pendiente ? 1_000 : 20_000),
    refetchIntervalInBackground: false,
  })

  const resumenData = consultaResumen.data
  const versionActual =
    resumenData && !resumenData.pendiente ? resumenData.version : null

  React.useEffect(() => {
    if (versionActual) {
      versionVistaRef.current = versionActual
    }
  }, [versionActual])

  React.useEffect(() => {
    const nuevaV = consultaEstado.data?.v
    if (nuevaV && versionVistaRef.current && nuevaV !== versionVistaRef.current) {
      void queryClient.invalidateQueries({ queryKey: ['resumen', nodoActivo] })
    }
  }, [consultaEstado.data?.v, nodoActivo, queryClient])

  const mutVentana = useMutation({
    mutationFn: (min: number) => cambiarVentanaResumen(min, nodoActivo || undefined),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['resumen-estado', nodoActivo] })
      void queryClient.invalidateQueries({ queryKey: ['resumen', nodoActivo] })
    },
    onError: (err) => {
      setAvisoError(err instanceof ErrorApi ? err.mensaje : 'No se pudo cambiar la ventana.')
    },
  })

  const estado = consultaEstado.data ?? (resumenData && !resumenData.pendiente ? resumenData.estado : undefined)
  const ventanaActual = resumenData && !resumenData.pendiente ? resumenData.ventana : (estado?.elegida ?? 1440)
  const mostrandoOtro =
    Boolean(estado?.pendiente) &&
    estado?.generada !== undefined &&
    estado?.elegida !== undefined &&
    estado.generada !== estado.elegida

  const puedeVentana = puede('ajustes.ventana')
  const actual: Rango = { min: ventanaActual, etiqueta: etiquetaRango(ventanaActual) }
  const opciones = [
    ...(puedeVentana ? RANGOS_VIVOS : [actual]),
    ...(puede('resumen.historico') ? RANGOS_LARGOS : []),
  ]
  const rangoLargo = RANGOS_LARGOS.find((r) => r.dias === dias)

  function elegirRango(r: Rango) {
    setParametros((previos) => {
      const q = new URLSearchParams(previos)
      if (r.dias) q.set('dias', String(r.dias))
      else q.delete('dias')
      return q
    })
    if (r.min && r.min !== ventanaActual && puedeVentana) mutVentana.mutate(r.min)
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex flex-wrap items-center gap-2.5">
            <h2 className="text-[22px] font-extrabold tracking-tight text-ink">
              {resumenData && !resumenData.pendiente ? resumenData.nombre : 'Resumen en vivo'}
            </h2>
            {dias ? (
              <Chip variante="warn">HISTORIAL</Chip>
            ) : (
              <Chip variante="envivo">
                <Punto tono="bad" late />
                EN VIVO
              </Chip>
            )}
            {!dias && estado?.pendiente && (
              <Chip variante="warn">
                <Loader2 className="size-3 animate-spin" aria-hidden="true" />
                {mostrandoOtro
                  ? `Generando… (mostrando ${etiquetaRango(estado.generada!).toLowerCase()}) · ${estado.listos ?? 0} de ${estado.total ?? 0}`
                  : 'Generando…'}
              </Chip>
            )}
          </div>
          {!dias && resumenData && !resumenData.pendiente && (
            <p className="mt-0.5 text-xs text-ink-2">
              {resumenData.cobertura} · {resumenData.resumen.alertas.toLocaleString('es-EC')} alertas graves · generado{' '}
              {formatearFechaHora(resumenData.generado)}
            </p>
          )}
        </div>

        {(puedeVentana || puede('resumen.historico')) && (
          <div className="flex items-center gap-2">
            <span className="text-xs font-semibold text-ink-2">Ventana</span>
            <SelectorRango
              opciones={opciones}
              activa={(r) => (dias ? r.dias === dias : r.min === ventanaActual)}
              etiqueta={rangoLargo?.etiqueta ?? actual.etiqueta}
              nota={
                puedeVentana
                  ? 'Hasta 24 horas cambia la ventana del panel para todos; con menos de 30 minutos se ve menos y nadie sale de cuarentena. Los rangos en días son solo de consulta.'
                  : 'Los rangos en días son solo de consulta.'
              }
              deshabilitado={mutVentana.isPending}
              onElegir={elegirRango}
            />
          </div>
        )}
      </div>

      {dias ? (
        <HistorialRango dias={dias} nodo={nodoActivo} />
      ) : !resumenData && consultaResumen.errorUpdateCount > 0 ? (
        <Tarjeta>
          <TarjetaCuerpo className="space-y-3 text-center">
            <EstadoVacio
              titulo="No se pudo cargar el resumen"
              descripcion={
                consultaResumen.error instanceof ErrorApi
                  ? consultaResumen.error.mensaje
                  : 'Error al consultar la API. Se vuelve a intentar solo.'
              }
            />
            <div className="flex justify-center">
              <Boton variante="contorno" onClick={() => void consultaResumen.refetch()}>
                Reintentar
              </Boton>
            </div>
          </TarjetaCuerpo>
        </Tarjeta>
      ) : consultaResumen.isLoading ? (
        <Tarjeta>
          <Cargando texto="Cargando resumen…" />
        </Tarjeta>
      ) : !resumenData || resumenData.pendiente ? (
        <Tarjeta>
          <TarjetaCuerpo>
            <EstadoVacio
              titulo="Generando…"
              descripcion="El resumen de este punto se está calculando. Se actualizará automáticamente en cuanto esté listo."
            />
          </TarjetaCuerpo>
        </Tarjeta>
      ) : (
        <>
          <section
            aria-label="Indicadores principales"
            className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5"
          >
            <Kpi
              valor={resumenData.resumen.alertas.toLocaleString('es-EC')}
              etiqueta="Alertas graves"
              ayuda={`Total de alertas en ${resumenData.cobertura}, excluyendo ruido informativo.`}
            />
            <Kpi
              valor={resumenData.resumen.origenes.toLocaleString('es-EC')}
              etiqueta="IPs origen (atacantes)"
              tono="bad"
              ayuda="IPs de origen distintas que dispararon al menos una alerta en la ventana."
            />
            <Kpi
              valor={resumenData.resumen.destinos.toLocaleString('es-EC')}
              etiqueta="IPs destino (objetivos)"
              tono="warn"
              ayuda="IPs de destino distintas hacia donde se dirigió el tráfico alertado."
            />
            <Kpi
              valor={`${resumenData.resumen.ips_vistas.toLocaleString('es-EC')}${resumenData.resumen.ips_vistas_limite ? '+' : ''}`}
              etiqueta="IPs únicas vistas"
              tono="brand"
              ayuda="Todas las IPs distintas vistas por el sensor en todo el tráfico."
            />
            <Kpi
              valor={resumenData.resumen.puertos.toLocaleString('es-EC')}
              etiqueta="Puertos destino distintos"
              tono="warn"
              ayuda="Puertos de destino distintos que aparecieron en las alertas."
            />
          </section>

          <LineaTiempo
            intervalos={resumenData.resumen.intervalos}
            intervaloS={resumenData.resumen.intervalo_s}
            ventanaMin={resumenData.ventana_min}
            cobertura={resumenData.cobertura}
            generado={resumenData.generado}
            enlaceEventos={
              puede('resumen.eventos')
                ? // el filtro incluye entero el minuto final
                  (desde, hasta) =>
                    `/eventos?tipo=alert&desde=${encodeURIComponent(paraFiltro(desde))}&hasta=${encodeURIComponent(paraFiltro(hasta - 60))}`
                : undefined
            }
          />

          <MapaDestinos mapa={resumenData.resumen.mapa} />

          <section aria-label="Tablas de distribución" className="grid gap-4 xl:grid-cols-2">
            <TablaRanking
              id="puertos"
              titulo="Atacantes por puerto"
              columna="IP origen"
              datos={resumenData.resumen.atacantes_puerto}
            />
            <TablaRanking
              id="origenes"
              titulo="IPs origen (atacantes)"
              columna="IP origen"
              datos={resumenData.resumen.origenes_top}
            />
            <TablaRanking
              id="destinos"
              titulo="IPs destino (objetivos)"
              columna="IP destino"
              datos={resumenData.resumen.destinos_top}
              atacantes={resumenData.resumen.atacantes_destino}
            />
            <TablaRanking
              id="firmas"
              titulo="Firmas más frecuentes"
              columna="Firma"
              datos={resumenData.resumen.firmas_top}
              esIp={false}
            />
          </section>
        </>
      )}

      <Aviso
        abierto={avisoError !== null}
        onCerrar={() => setAvisoError(null)}
        titulo="No se pudo cambiar la ventana"
        mensaje={avisoError}
        tono="bad"
      />
    </div>
  )
}
