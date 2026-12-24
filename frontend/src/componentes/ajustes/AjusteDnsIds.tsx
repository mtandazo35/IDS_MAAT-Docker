import * as React from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Eye, EyeOff, KeyRound, Loader2, RefreshCw, ShieldAlert } from 'lucide-react'
import {
  cambiarActivoDnsIds,
  cambiarDnsPunto,
  decidirDominiosDnsIds,
  regenerarTokenDnsIds,
  useDnsIds,
  type PuntoDnsIds,
} from '../../api/ajustes'
import { ErrorApi } from '../../api/cliente'
import { useSesion } from '../../contexto/SesionContexto'
import { Aviso, type TonoAviso } from '../ui/Aviso'
import { Boton } from '../ui/Boton'
import { Chip } from '../ui/Chip'
import { Confirmar } from '../ui/Confirmar'
import { Copiar } from '../ui/Copiar'
import { Punto } from '../ui/Punto'
import { Tarjeta, TarjetaCabecera, TarjetaCuerpo, TarjetaTitulo } from '../ui/Tarjeta'
import { CabeceraAjuste, SinPermisoAjuste } from './CabeceraAjuste'
import { TablaDnsPuntos } from './TablaDnsPuntos'
import { TablaDominiosDns, type AccionDominio } from './TablaDominiosDns'

/** Sub-ruta `/ajustes/dns-ids`: Dominios para tu DNS (RPZ Unbound y DNS del IDS). */
export function AjusteDnsIds() {
  const { sesion, puede } = useSesion()
  const queryClient = useQueryClient()
  const permitido = puede('ajustes.dnsids')

  const consulta = useDnsIds(permitido)

  const [verToken, setVerToken] = React.useState(false)
  const [confirmarToken, setConfirmarToken] = React.useState(false)
  const [puntoCambiar, setPuntoCambiar] = React.useState<PuntoDnsIds | null>(null)
  const [porDecidir, setPorDecidir] = React.useState<{
    dominios: string[]
    accion: AccionDominio
    publicados: boolean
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

  const mutPunto = useMutation({
    mutationFn: (p: PuntoDnsIds) => cambiarDnsPunto(p.pid, !p.dns),
    onSuccess: () => {
      // la fila de la tabla enseña «Encendiendo…» hasta que termina: no hace falta otro aviso
      setPuntoCambiar(null)
      recargar()
    },
    onError: (err) => {
      setPuntoCambiar(null)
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
    mutationFn: ({ dominios, accion }: { dominios: string[]; accion: AccionDominio }) =>
      decidirDominiosDnsIds(dominios, accion),
    onSuccess: (res) => {
      setPorDecidir(null)
      recargar()
      setAviso({
        titulo: 'Decisión guardada',
        mensaje: res.mensaje || 'Lista de dominios actualizada.',
        tono: 'ok',
      })
    },
    onError: (err) => {
      setPorDecidir(null)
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

  const nombrePunto = (pid: string) => mapaNombresPuntos.get(pid) ?? pid
  const puntos = datos?.puntos ?? []
  const encendidos = puntos.filter((p) => p.dns).length

  const decidir = (dominios: string[], accion: AccionDominio, publicados: boolean) => {
    // aprobar uno es directo; varios de golpe, o quitar, se confirman
    if (accion === 'aprobar' && dominios.length === 1) mutDecidir.mutate({ dominios, accion })
    else setPorDecidir({ dominios, accion, publicados })
  }
  const cuantos = porDecidir?.dominios.length ?? 0
  const cuales = cuantos === 1 ? `el dominio ${porDecidir?.dominios[0]}` : `${cuantos} dominios`

  return (
    <div className="space-y-5">
      <CabeceraAjuste
        titulo="Dominios para tu DNS"
        icono={ShieldAlert}
        descripcion="El IDS propone dominios sospechosos detectados exclusivamente por firmas de Suricata (con al menos 2 abonados distintos o 3 consultas). Los que ya figuran en la lista de amenazas de HaGeZi (malware, C2 y phishing) se aprueban solos; el resto lo decides tú. Solo lo aprobado se bloquea."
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
          <div className="grid items-start gap-4 xl:grid-cols-2">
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
                <div>
                  <TarjetaTitulo>DNS del IDS por cliente</TarjetaTitulo>
                  <p className="mt-0.5 text-xs leading-relaxed text-ink-2">
                    Cada cliente se enciende por separado y no afecta a los demás. Solo bloquea los dominios
                    publicados abajo.
                  </p>
                </div>
                {puntos.length > 0 && (
                  <Chip variante={encendidos ? 'ok' : 'muted'}>
                    {encendidos} de {puntos.length} encendidos
                  </Chip>
                )}
              </TarjetaCabecera>
              {puntos.length ? (
                <>
                  <TablaDnsPuntos puntos={puntos} ocupado={mutPunto.isPending} onCambiar={setPuntoCambiar} />
                  <TarjetaCuerpo className="space-y-1.5 border-t border-line-2 text-xs leading-relaxed text-ink-2">
                    <p>
                      Orden para el MikroTik, con la dirección de su fila y <b>siempre un DNS secundario</b>:
                    </p>
                    <Copiar
                      bloque
                      texto="/ip dns set servers=<DNS-de-la-tabla>,<DNS-secundario> allow-remote-requests=yes"
                    />
                  </TarjetaCuerpo>
                </>
              ) : (
                <TarjetaCuerpo className="text-xs text-ink-3">
                  No hay puntos de túnel con dirección disponible.
                </TarjetaCuerpo>
              )}
            </Tarjeta>
          </div>

          <Tarjeta>
            <TarjetaCabecera>
              <div>
                <TarjetaTitulo>Propuestos: esperan tu decisión ({propuestos.length})</TarjetaTitulo>
                <p className="mt-0.5 max-w-4xl text-xs leading-relaxed text-ink-2">
                  Dominios sospechosos que consultaron tus abonados. <b>Todavía no se bloquea ninguno.</b>{' '}
                  <b className="text-ink">Aprobar</b> lo pone en la lista que tu DNS bloquea, para todos los
                  clientes que usan ese DNS. Ojo con las firmas genéricas («*.top», «.su»): señalan la
                  terminación, no prueban que el dominio sea malo. <b className="text-ink">Rechazar</b> lo descarta y no vuelve a
                  proponerse. Si no decides, sale solo tras 7 días sin verse.
                </p>
                {datos && !datos.activo && encendidos === 0 && (
                  <p className="mt-1 text-xs font-semibold text-warn">
                    La lista y el DNS del IDS están apagados: lo que apruebes no bloqueará nada hasta que
                    enciendas uno de los dos (arriba).
                  </p>
                )}
              </div>
            </TarjetaCabecera>
            <TablaDominiosDns
              id="ajustes-dnsids-propuestos-v3"
              modo="propuestos"
              filas={propuestos}
              nombrePunto={nombrePunto}
              ocupado={mutDecidir.isPending}
              onDecidir={(d, a) => decidir(d, a, false)}
            />
          </Tarjeta>

          <Tarjeta>
            <TarjetaCabecera>
              <div>
                <TarjetaTitulo>Publicados: en la lista de bloqueo ({aprobados.length})</TarjetaTitulo>
                <p className="mt-0.5 text-xs text-ink-2">
                  Los que aprobaste tú y los que confirmó la lista de amenazas. «Retirar» lo saca de la lista y no vuelve a proponerse.
                </p>
              </div>
            </TarjetaCabecera>
            <TablaDominiosDns
              id="ajustes-dnsids-aprobados-v3"
              modo="publicados"
              filas={aprobados}
              nombrePunto={nombrePunto}
              ocupado={mutDecidir.isPending}
              onDecidir={(d, a) => decidir(d, a, true)}
            />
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
        abierto={puntoCambiar !== null}
        onCerrar={() => setPuntoCambiar(null)}
        onConfirmar={() => {
          if (puntoCambiar) mutPunto.mutate(puntoCambiar)
        }}
        titulo={`${puntoCambiar?.dns ? 'Apagar' : 'Encender'} el DNS de ${puntoCambiar?.nombre ?? ''}`}
        mensaje={
          puntoCambiar?.dns
            ? `Si el MikroTik de ${puntoCambiar.nombre} usa ${puntoCambiar.sensor} como DNS, quítalo antes: dejará de responder. Los demás clientes no cambian.`
            : `Empezará a responder en ${puntoCambiar?.sensor ?? ''}. Los demás clientes no cambian.`
        }
        textoConfirmar={puntoCambiar?.dns ? 'Apagar' : 'Encender'}
        peligro={Boolean(puntoCambiar?.dns)}
        ocupado={mutPunto.isPending}
      />

      <Confirmar
        abierto={porDecidir !== null}
        onCerrar={() => setPorDecidir(null)}
        onConfirmar={() => {
          if (porDecidir) mutDecidir.mutate(porDecidir)
        }}
        titulo={
          porDecidir?.accion === 'aprobar'
            ? 'Aprobar dominios'
            : porDecidir?.publicados
              ? 'Retirar de la lista de bloqueo'
              : 'Rechazar propuestos'
        }
        mensaje={
          porDecidir?.accion === 'aprobar'
            ? `Se bloquearán ${cuales} y sus subdominios para todos los clientes que usan este DNS. Si alguno es una web legítima, dejará de abrirles.`
            : `Se quitará ${cuales}: no se bloqueará ni volverá a proponerse.`
        }
        textoConfirmar={
          porDecidir?.accion === 'aprobar' ? 'Aprobar' : porDecidir?.publicados ? 'Retirar' : 'Rechazar'
        }
        peligro={porDecidir?.accion !== 'aprobar'}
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
