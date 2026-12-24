import * as React from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Check, Eye, EyeOff, KeyRound, Loader2, RefreshCw, ShieldAlert, X } from 'lucide-react'
import {
  cambiarActivoDnsIds,
  cambiarPropioDnsIds,
  decidirDominioDnsIds,
  regenerarTokenDnsIds,
  useDnsIds,
  type ParDominioDnsIds,
} from '../../api/ajustes'
import { ErrorApi } from '../../api/cliente'
import { useSesion } from '../../contexto/SesionContexto'
import { formatearFechaHoraCorta } from '../../lib/fechas'
import { AccionesFila } from '../ui/AccionesFila'
import { Aviso, type TonoAviso } from '../ui/Aviso'
import { Boton } from '../ui/Boton'
import { Chip } from '../ui/Chip'
import { ChipsPuntos } from '../ui/ChipsPuntos'
import { Confirmar } from '../ui/Confirmar'
import { Copiar } from '../ui/Copiar'
import { Punto } from '../ui/Punto'
import { EstadoVacio, Paginacion, Tabla, Td, Th } from '../ui/Tabla'
import { Tarjeta, TarjetaCabecera, TarjetaCuerpo, TarjetaTitulo } from '../ui/Tarjeta'
import { CabeceraAjuste, SinPermisoAjuste, formatearFechaAjuste } from './CabeceraAjuste'

/** Sub-ruta `/ajustes/dns-ids`: Dominios para tu DNS (RPZ Unbound y DNS del IDS). */
export function AjusteDnsIds() {
  const { sesion, puede } = useSesion()
  const queryClient = useQueryClient()
  const permitido = puede('ajustes.dnsids')

  const consulta = useDnsIds(permitido)

  const [paginaDe, setPaginaDe] = React.useState<Partial<Record<'propuestos' | 'aprobados', number>>>({})
  const [tamano, setTamano] = React.useState(20)
  const [verToken, setVerToken] = React.useState(false)
  const [confirmarToken, setConfirmarToken] = React.useState(false)
  const [confirmarPropio, setConfirmarPropio] = React.useState(false)
  const [dominioRechazar, setDominioRechazar] = React.useState<{
    dominio: string
    esRetirar: boolean
  } | null>(null)

  const [aviso, setAviso] = React.useState<{
    titulo: string
    mensaje: string
    tono: TonoAviso
  } | null>(null)

  React.useEffect(() => {
    if (consulta.error) {
      setAviso({
        titulo: 'No se pudo cargar Dominios para tu DNS',
        mensaje:
          consulta.error instanceof ErrorApi
            ? consulta.error.mensaje
            : 'Error al consultar el estado de Dominios para tu DNS.',
        tono: 'bad',
      })
    }
  }, [consulta.error])

  const recargar = () => {
    void queryClient.invalidateQueries({ queryKey: ['ajustes-dns-ids'] })
  }

  const mutActivo = useMutation({
    mutationFn: (activo: boolean) => cambiarActivoDnsIds(activo),
    onSuccess: (res) => {
      recargar()
      setAviso({
        titulo: 'Estado actualizado',
        mensaje: res.mensaje || 'Se actualizó la publicación de la lista.',
        tono: 'ok',
      })
    },
    onError: (err) => {
      setAviso({
        titulo: 'No se pudo cambiar el estado',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al cambiar el estado.',
        tono: 'bad',
      })
    },
  })

  const mutPropio = useMutation({
    mutationFn: (activo: boolean) => cambiarPropioDnsIds(activo),
    onSuccess: (res) => {
      setConfirmarPropio(false)
      recargar()
      setAviso({
        titulo: 'DNS del IDS actualizado',
        mensaje: res.mensaje || 'Cambio del DNS del IDS solicitado.',
        tono: 'ok',
      })
    },
    onError: (err) => {
      setConfirmarPropio(false)
      setAviso({
        titulo: 'No se pudo cambiar el DNS del IDS',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al pedir el cambio al orquestador.',
        tono: 'bad',
      })
    },
  })

  const mutToken = useMutation({
    mutationFn: () => regenerarTokenDnsIds(),
    onSuccess: (res) => {
      setConfirmarToken(false)
      setVerToken(true)
      recargar()
      setAviso({
        titulo: 'Token generado',
        mensaje:
          res.mensaje ||
          'Token nuevo generado: el anterior ya no vale. Actualízalo en el sources.conf del DNS.',
        tono: 'ok',
      })
    },
    onError: (err) => {
      setConfirmarToken(false)
      setAviso({
        titulo: 'No se pudo generar el token',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al generar el token.',
        tono: 'bad',
      })
    },
  })

  const mutDecidir = useMutation({
    mutationFn: ({ dominio, accion }: { dominio: string; accion: 'aprobar' | 'rechazar' }) =>
      decidirDominioDnsIds(dominio, accion),
    onSuccess: (res) => {
      setDominioRechazar(null)
      recargar()
      setAviso({
        titulo: 'Decisión guardada',
        mensaje: res.mensaje || 'Lista de dominios actualizada.',
        tono: 'ok',
      })
    },
    onError: (err) => {
      setDominioRechazar(null)
      setAviso({
        titulo: 'No se pudo aplicar la decisión',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al decidir sobre el dominio.',
        tono: 'bad',
      })
    },
  })

  if (!permitido) {
    return <SinPermisoAjuste permiso="ajustes.dnsids" />
  }

  const datos = consulta.data
  const propuestos = datos?.dominios.propuesto ?? []
  const aprobados = datos?.dominios.aprobado ?? []
  const rechazados = datos?.dominios.rechazado ?? []

  const mapaNombresPuntos = new Map(
    (sesion?.puntos ?? []).map((p) => [p.id, p.nombre || p.id]),
  )

  const origenUrl =
    typeof window !== 'undefined' && window.location.origin
      ? window.location.origin
      : 'https://<panel>'
  const lineaSourcesConf = `ids|${origenUrl}/dns/ids-dominios.txt?token=__IDS_TOKEN__|plain-list|ids-maat|nxdomain|live,wildcard`

  const renderTablaDominios = (
    idTabla: string,
    filas: ParDominioDnsIds[],
    modo: 'propuestos' | 'aprobados',
  ) => {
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

    const paginas = tamano > 0 ? Math.max(1, Math.ceil(filas.length / tamano)) : 1
    const pagina = Math.min(paginaDe[modo] ?? 1, paginas)

    return (
      <>
        <Tabla
          id={`${idTabla}-v2`}
          centrada
          tramo={tamano > 0 ? [(pagina - 1) * tamano, pagina * tamano] : undefined}
        >
          <thead>
            <tr>
              <Th>Dominio</Th>
              <Th encoge>Por qué</Th>
              <Th>Clientes</Th>
              <Th>Abonados</Th>
              <Th>Consultas</Th>
              <Th>Visto</Th>
              <Th sinOrden className="text-center">
                Acciones
              </Th>
            </tr>
          </thead>
          <tbody>
            {filas.map(([dominio, info]) => {
              const firmaTxt = (info.por || '').replace(/^firma:\s*/i, '') || '—'
              const clientes = (info.puntos ?? []).map((pid) => mapaNombresPuntos.get(pid) ?? pid)

              return (
                <tr key={dominio}>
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
                  <Td encoge valor={firmaTxt} title={info.sid ? `${firmaTxt} (SID ${info.sid})` : firmaTxt}>
                    <span className="text-xs">{firmaTxt}</span>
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
                  <Td>
                    {modo === 'propuestos' ? (
                      <AccionesFila
                        sujeto={dominio}
                        principal={
                          <Boton
                            type="button"
                            tamano="sm"
                            disabled={mutDecidir.isPending}
                            onClick={() =>
                              mutDecidir.mutate({ dominio, accion: 'aprobar' })
                            }
                          >
                            <Check className="size-3.5" aria-hidden="true" />
                            Aprobar
                          </Boton>
                        }
                        acciones={[
                          {
                            texto: 'Rechazar',
                            icono: X,
                            peligro: true,
                            deshabilitada: mutDecidir.isPending,
                            onSelect: () =>
                              setDominioRechazar({ dominio, esRetirar: false }),
                          },
                        ]}
                      />
                    ) : (
                      <AccionesFila
                        sujeto={dominio}
                        acciones={[
                          {
                            texto: 'Retirar',
                            icono: X,
                            peligro: true,
                            deshabilitada: mutDecidir.isPending,
                            onSelect: () =>
                              setDominioRechazar({ dominio, esRetirar: true }),
                          },
                        ]}
                      />
                    )}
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
          onPagina={(p) => setPaginaDe((v) => ({ ...v, [modo]: p }))}
          onTamano={(t) => {
            setTamano(t)
            setPaginaDe({})
          }}
          unidad="dominios"
        />
      </>
    )
  }

  return (
    <div className="space-y-5">
      <CabeceraAjuste
        titulo="Dominios para tu DNS"
        icono={ShieldAlert}
        descripcion="El IDS propone dominios sospechosos detectados exclusivamente por firmas de Suricata (con al menos 2 abonados distintos o 3 consultas). Solo los dominios que apruebes aquí se publican en la lista RPZ que descarga tu Unbound o bloquea el DNS del IDS. Revisa cada uno antes de aprobarlo."
      />

      {consulta.isLoading ? (
        <Tarjeta>
          <TarjetaCuerpo className="flex items-center justify-center gap-2 py-12 text-sm text-ink-2">
            <Loader2 className="size-4 animate-spin" aria-hidden="true" />
            Cargando dominios para tu DNS…
          </TarjetaCuerpo>
        </Tarjeta>
      ) : (
        <>
          <div className="grid gap-4 lg:grid-cols-2">
            <Tarjeta>
              <TarjetaCabecera>
                <TarjetaTitulo>Publicación para Unbound (RPZ)</TarjetaTitulo>
                <Punto tono={datos?.activo ? 'ok' : 'muted'} className="text-xs font-bold">
                  {datos?.activo ? 'Encendido' : 'Apagado'}
                </Punto>
              </TarjetaCabecera>
              <TarjetaCuerpo className="space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex flex-wrap gap-1.5">
                    <Chip variante="ok">{aprobados.length} publicados</Chip>
                    <Chip variante="warn">{propuestos.length} propuestos</Chip>
                    <Chip variante="muted">{rechazados.length} rechazados</Chip>
                  </div>
                  <Boton
                    type="button"
                    variante={datos?.activo ? 'contorno' : 'primario'}
                    tamano="sm"
                    disabled={mutActivo.isPending}
                    onClick={() => mutActivo.mutate(!datos?.activo)}
                  >
                    {datos?.activo ? 'Apagar lista' : 'Encender lista'}
                  </Boton>
                </div>

                <div className="space-y-2 border-t border-line-2 pt-3">
                  <span className="block text-xs font-semibold text-ink-2">Token del DNS</span>
                  {datos?.tiene_token ? (
                    <div className="space-y-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <div className="flex h-9 min-w-[12rem] flex-1 items-center rounded-[8px] border border-line bg-surface-2 px-3 font-mono text-xs text-ink">
                          {verToken && datos.token ? (
                            <Copiar texto={datos.token} className="truncate" />
                          ) : (
                            <span className="tracking-widest text-ink-3">••••••••••••••••••••••••</span>
                          )}
                        </div>
                        <Boton
                          type="button"
                          variante="contorno"
                          tamano="sm"
                          onClick={() => setVerToken((v) => !v)}
                        >
                          {verToken ? <EyeOff className="size-3.5" /> : <Eye className="size-3.5" />}
                          {verToken ? 'Ocultar' : 'Ver'}
                        </Boton>
                        {datos.token && !verToken && (
                          <Copiar texto={datos.token} className="text-xs" />
                        )}
                        <Boton
                          type="button"
                          variante="contorno"
                          tamano="sm"
                          disabled={mutToken.isPending}
                          onClick={() => setConfirmarToken(true)}
                        >
                          <RefreshCw className="size-3.5" aria-hidden="true" />
                          Regenerar
                        </Boton>
                      </div>
                      <p className="text-xs text-ink-3">
                        Trátalo como una clave: 8 intentos con un token erróneo en 10 min bloquean la
                        IP, igual que el acceso al panel.
                      </p>
                    </div>
                  ) : (
                    <div className="flex flex-wrap items-center gap-2">
                      <Boton
                        type="button"
                        tamano="sm"
                        disabled={mutToken.isPending}
                        onClick={() => mutToken.mutate()}
                      >
                        <KeyRound className="size-3.5" aria-hidden="true" />
                        Generar el token del DNS
                      </Boton>
                      <span className="text-xs text-ink-3">
                        Sin token, el DNS no puede descargar la lista.
                      </span>
                    </div>
                  )}
                </div>

                <div className="space-y-1.5">
                  <span className="block text-xs font-semibold text-ink-2">
                    Línea para el <code className="font-mono">sources.conf</code> del Unbound
                  </span>
                  <Copiar texto={lineaSourcesConf} bloque />
                  <p className="text-xs text-ink-3">
                    El instalador del DNS sustituye <code className="font-mono">__IDS_TOKEN__</code>{' '}
                    por el token. La lista se recalcula cada 5 minutos con el resumen.
                  </p>
                </div>
              </TarjetaCuerpo>
            </Tarjeta>

            <Tarjeta>
              <TarjetaCabecera>
                <TarjetaTitulo>DNS del IDS (puntos con túnel)</TarjetaTitulo>
                <Punto
                  tono={datos?.propio_real == null ? 'muted' : datos.propio_real ? 'ok' : 'muted'}
                  className="text-xs font-bold"
                >
                  {datos?.propio_real == null
                    ? 'Desconocido'
                    : datos.propio_real
                      ? 'Encendido'
                      : 'Apagado'}
                  {datos?.propio_real != null && datos.propio_real !== datos.propio
                    ? ' (cambio en curso)'
                    : ''}
                </Punto>
              </TarjetaCabecera>
              <TarjetaCuerpo className="space-y-3 text-xs leading-relaxed text-ink-2">
                <p>
                  El MikroTik de cada punto con túnel puede usar como resolutor DNS la IP del IDS
                  dentro del túnel. Configura siempre un DNS secundario de respaldo. Solo se bloquean
                  los dominios aprobados abajo; los puntos directos (sin VPN) no disponen de este DNS.
                </p>
                <div>
                  <Boton
                    type="button"
                    variante={datos?.propio ? 'contorno' : 'primario'}
                    tamano="sm"
                    disabled={mutPropio.isPending}
                    onClick={() => setConfirmarPropio(true)}
                  >
                    {datos?.propio ? 'Apagar DNS del IDS' : 'Encender DNS del IDS'}
                  </Boton>
                </div>
                <div className="space-y-1.5 pt-2">
                  <span className="block font-semibold text-ink">
                    Orden para el MikroTik de cada punto:
                  </span>
                  {datos?.puntos?.length ? (
                    <Tabla>
                      <thead>
                        <tr>
                          <Th>Punto</Th>
                          <Th>DNS</Th>
                          <Th>Comando MikroTik</Th>
                        </tr>
                      </thead>
                      <tbody>
                        {datos.puntos.map((p) => (
                          <tr key={p.pid}>
                            <Td>{p.nombre}</Td>
                            <Td className="font-mono">{p.sensor}</Td>
                            <Td>
                              <Copiar
                                texto={`/ip dns set servers=${p.sensor},<DNS-secundario> allow-remote-requests=yes`}
                              />
                            </Td>
                          </tr>
                        ))}
                      </tbody>
                    </Tabla>
                  ) : (
                    <p className="text-ink-3">No hay puntos de túnel con dirección disponible.</p>
                  )}
                </div>
              </TarjetaCuerpo>
            </Tarjeta>
          </div>

          <Tarjeta>
            <TarjetaCabecera>
              <div>
                <TarjetaTitulo>Propuestos: esperan tu decisión ({propuestos.length})</TarjetaTitulo>
                <p className="mt-0.5 max-w-4xl text-xs leading-relaxed text-ink-2">
                  Dominios sospechosos que consultaron tus abonados. <b>Todavía no se bloquea ninguno.</b>{' '}
                  <b className="text-ink">Aprobar</b> lo pone en la lista que tu DNS bloquea, para todos los
                  clientes que usan ese DNS. <b className="text-ink">Rechazar</b> lo descarta y no vuelve a
                  proponerse. Si no decides, sale solo tras 7 días sin verse.
                </p>
                {datos && !datos.activo && !datos.propio && (
                  <p className="mt-1 text-xs font-semibold text-warn">
                    La lista y el DNS del IDS están apagados: lo que apruebes no bloqueará nada hasta que
                    enciendas uno de los dos (arriba).
                  </p>
                )}
              </div>
            </TarjetaCabecera>
            {renderTablaDominios('ajustes-dnsids-propuestos', propuestos, 'propuestos')}
          </Tarjeta>

          <Tarjeta>
            <TarjetaCabecera>
              <div>
                <TarjetaTitulo>Publicados: en la lista de bloqueo ({aprobados.length})</TarjetaTitulo>
                <p className="mt-0.5 text-xs text-ink-2">
                  Los que aprobaste. «Retirar» lo saca de la lista y no vuelve a proponerse.
                </p>
              </div>
            </TarjetaCabecera>
            {renderTablaDominios('ajustes-dnsids-aprobados', aprobados, 'aprobados')}
          </Tarjeta>
        </>
      )}

      <Confirmar
        abierto={confirmarToken}
        onCerrar={() => setConfirmarToken(false)}
        onConfirmar={() => mutToken.mutate()}
        titulo="Regenerar el token del DNS"
        mensaje="El token actual dejará de valer inmediatamente: tu DNS no podrá descargar la lista hasta que pongas el token nuevo (y 8 intentos fallidos bloquearán su IP 10 minutos)."
        textoConfirmar="Regenerar"
        peligro
        ocupado={mutToken.isPending}
      />

      <Confirmar
        abierto={confirmarPropio}
        onCerrar={() => setConfirmarPropio(false)}
        onConfirmar={() => mutPropio.mutate(!datos?.propio)}
        titulo="DNS del IDS"
        mensaje={`Se solicitará al orquestador ${datos?.propio ? 'apagar' : 'encender'} el servicio DNS del IDS para los puntos con túnel.`}
        textoConfirmar={datos?.propio ? 'Apagar' : 'Encender'}
        ocupado={mutPropio.isPending}
      />

      <Confirmar
        abierto={dominioRechazar !== null}
        onCerrar={() => setDominioRechazar(null)}
        onConfirmar={() => {
          if (dominioRechazar) {
            mutDecidir.mutate({ dominio: dominioRechazar.dominio, accion: 'rechazar' })
          }
        }}
        titulo={dominioRechazar?.esRetirar ? 'Retirar dominio publicado' : 'Rechazar dominio propuesto'}
        mensaje={
          dominioRechazar
            ? `El dominio ${dominioRechazar.dominio} pasará a rechazado: dejará de publicarse y no volverá a proponerse automáticamente.`
            : ''
        }
        textoConfirmar={dominioRechazar?.esRetirar ? 'Retirar' : 'Rechazar'}
        peligro
        ocupado={mutDecidir.isPending}
      />

      <Aviso
        abierto={aviso !== null}
        onCerrar={() => setAviso(null)}
        titulo={aviso?.titulo ?? ''}
        mensaje={aviso?.mensaje ?? ''}
        tono={aviso?.tono ?? 'info'}
      />
    </div>
  )
}
