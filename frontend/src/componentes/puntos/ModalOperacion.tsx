import * as React from 'react'
import { AlertCircle, CheckCircle2, KeyRound, Loader2, XCircle } from 'lucide-react'
import { useNavigate } from 'react-router-dom'
import { ErrorApi } from '../../api/cliente'
import {
  generarTokenOp,
  obtenerOperacion,
  ORDENES_TITULO,
  regenerarVpnPunto,
  type CredencialesOperacion,
  type EstadoOperacion,
} from '../../api/puntos'
import { useSesion } from '../../contexto/SesionContexto'
import { Boton } from '../ui/Boton'
import { Chip } from '../ui/Chip'
import { Copiar } from '../ui/Copiar'
import { Modal } from '../ui/Modal'
import { AvisosYRecomendaciones, BloqueComandos } from './SeccionVpnComandos'

/** Lo que entrega una operación con la clave de la VPN (alta o Regenerar): se ve UNA vez. */
function ResultadoClave({ credenciales: c }: { credenciales: CredencialesOperacion }) {
  return (
    <div className="min-w-0 space-y-3" data-prueba="resultado-clave">
      {!c.clave_guardada && (
        <div className="rounded-[10px] border border-[#f2d3ad] bg-warn-soft p-3 text-xs text-warn dark:border-warn/30">
          Copia ahora la clave: el panel no la pudo guardar (falta la clave maestra) y no la vuelve a mostrar. Si
          la pierdes, regenérala desde la ficha del punto.
        </div>
      )}
      <div className="grid gap-3 rounded-[10px] border border-line bg-surface-2 p-3 sm:grid-cols-2">
        <div>
          <div className="text-xs font-medium text-ink-3">Usuario de la VPN</div>
          <div className="mt-1 text-sm font-semibold text-ink">
            <Copiar texto={c.usuario || ''} className="[&>button]:opacity-100" />
          </div>
        </div>
        <div>
          <div className="text-xs font-medium text-ink-3">Clave de la VPN</div>
          <div className="mt-1 text-sm font-semibold text-ink">
            <Copiar texto={c.clave} className="[&>button]:opacity-100" />
          </div>
        </div>
      </div>
      {c.orden_set && (
        <div className="space-y-1.5">
          <p className="text-sm font-semibold text-ink">Si el router ya tiene la VPN</p>
          <p className="text-xs text-ink-2">
            Pega solo esta orden: cambia la clave de <code className="font-mono">ids-vpn</code> y el túnel vuelve a
            conectar.
          </p>
          <BloqueComandos titulo="Cambiar la clave en el MikroTik" texto={c.orden_set} />
          {c.certificado_renovado && (
            <p className="rounded-[10px] border border-[#f2d3ad] bg-warn-soft p-2.5 text-xs text-warn dark:border-warn/30">
              El servidor renovó además su certificado: antes, pega en el router las líneas de la CA del VPS del
              bloque de abajo.
            </p>
          )}
        </div>
      )}
      {c.comandos && (
        <div className="min-w-0 space-y-1.5">
          <AvisosYRecomendaciones avisos={c.avisos} recomendaciones={c.recomendaciones} />
          <BloqueComandos titulo="Comandos para el MikroTik" subtitulo="solo crean la VPN" texto={c.comandos} />
        </div>
      )}
    </div>
  )
}

const RE_SIGUIENTE_OP = /\/operaciones\/([0-9a-f-]{36})$/i

export interface PropsContenidoOperacion {
  opId: string
  notaInicial?: string
  onTerminada?: (estado: EstadoOperacion) => void
  onIrDestino?: () => void
  /** En la ventana, que ya tiene título: al terminar bien no se repite debajo. */
  enModal?: boolean
}

/** Seguimiento en vivo de una operación del orquestador o del panel (sondeo cada 1,5-2 s, 5 s pasado 1 min). */
export function ContenidoOperacion({
  opId,
  notaInicial,
  onTerminada,
  onIrDestino,
  enModal = false,
}: PropsContenidoOperacion) {
  const navigate = useNavigate()
  const { puede } = useSesion()
  const [opActual, setOpActual] = React.useState(opId)
  const [regenerando, setRegenerando] = React.useState(false)
  const [errorRegenerar, setErrorRegenerar] = React.useState<string | null>(null)
  const [estado, setEstado] = React.useState<EstadoOperacion | null>(null)
  const [errorRed, setErrorRed] = React.useState<string | null>(null)
  const [errorFatal, setErrorFatal] = React.useState<string | null>(null)
  const notificadaRef = React.useRef<string | null>(null)
  const onTerminadaRef = React.useRef(onTerminada)

  // «La clave no llegó al panel»: se regenera desde aquí y la ventana sigue la operación nueva
  const regenerar = async (pid: string) => {
    setRegenerando(true)
    setErrorRegenerar(null)
    try {
      const res = await regenerarVpnPunto(pid, generarTokenOp())
      setEstado(null)
      notificadaRef.current = null
      setOpActual(res.op_id)
    } catch (err) {
      setErrorRegenerar(err instanceof ErrorApi ? err.mensaje : 'No se pudo pedir la regeneración.')
    } finally {
      setRegenerando(false)
    }
  }

  React.useEffect(() => {
    onTerminadaRef.current = onTerminada
  }, [onTerminada])

  React.useEffect(() => {
    setOpActual(opId)
    setEstado(null)
    setErrorRed(null)
    setErrorFatal(null)
    notificadaRef.current = null
  }, [opId])

  React.useEffect(() => {
    let cancelado = false
    let temporizador: number | undefined
    const inicioMs = Date.now()

    const consultar = async () => {
      const tReq = Date.now()
      try {
        const res = await obtenerOperacion(opActual)
        if (cancelado) return
        setErrorRed(null)
        setEstado(res)

        if (res.terminada) {
          if (res.ok && res.siguiente) {
            const m = RE_SIGUIENTE_OP.exec(res.siguiente)
            if (m && m[1] !== opActual) {
              setOpActual(m[1])
              return
            }
          }
          if (notificadaRef.current !== opActual) {
            notificadaRef.current = opActual
            onTerminadaRef.current?.(res)
          }
          return
        }

        const tardo = Date.now() - tReq > 1500
        const pasadoMinuto = Date.now() - inicioMs > 60_000
        const esperaMs = tardo || pasadoMinuto ? 5000 : 1800
        temporizador = window.setTimeout(() => {
          void consultar()
        }, esperaMs)
      } catch (err) {
        if (cancelado) return
        if (err instanceof ErrorApi && err.estado === 404) {
          setErrorFatal(err.mensaje || 'Esa operación no existe o no la pediste tú.')
          return
        }
        setErrorRed(
          err instanceof ErrorApi
            ? `${err.mensaje} Se reintentará en 5 s.`
            : 'Sin respuesta del panel; se reintentará en 5 s.',
        )
        temporizador = window.setTimeout(() => {
          void consultar()
        }, 5000)
      }
    }

    void consultar()

    return () => {
      cancelado = true
      if (temporizador !== undefined) window.clearTimeout(temporizador)
    }
  }, [opActual])

  const irA = (ruta: string) => {
    onIrDestino?.()
    navigate(ruta)
  }

  if (errorFatal) {
    return (
      <div className="space-y-4">
        <div className="flex items-start gap-3 rounded-[10px] border border-[#f3c4c4] bg-bad-soft p-3 text-sm text-bad dark:border-bad/30">
          <AlertCircle className="mt-0.5 size-5 shrink-0" aria-hidden="true" />
          <p>{errorFatal}</p>
        </div>
        <div className="flex justify-end">
          <Boton variante="contorno" onClick={() => irA('/puntos')}>
            Volver a Puntos
          </Boton>
        </div>
      </div>
    )
  }

  const tituloOrden = estado
    ? estado.titulo || ORDENES_TITULO[estado.orden] || estado.orden
    : 'Operación en curso'
  const porcentaje =
    estado?.terminada ? 100 : typeof estado?.porcentaje === 'number' ? estado.porcentaje : null

  return (
    <div className="space-y-4">
      {notaInicial && <p className="text-xs text-ink-2">{notaInicial}</p>}

      {!estado ? (
        <div className="flex items-center gap-3 py-3 text-sm text-ink-2">
          <Loader2 className="size-5 animate-spin text-brand" aria-hidden="true" />
          <span>Consultando el avance de la operación…</span>
        </div>
      ) : (
        <>
          <div
            className={
              enModal && estado.terminada && estado.ok ? 'hidden' : 'flex flex-wrap items-center justify-between gap-2'
            }
          >
            <span className="text-sm font-semibold text-ink">
              {estado.terminada ? estado.titulo_fin || tituloOrden : tituloOrden}
            </span>
            {estado.terminada ? (
              <Chip variante={estado.ok ? 'ok' : 'bad'}>
                {estado.ok ? 'Completada' : 'Con error'}
              </Chip>
            ) : (
              <Chip variante="default">
                <Loader2 className="size-3 animate-spin" aria-hidden="true" />
                En curso
              </Chip>
            )}
          </div>

          {estado.aviso && (
            <div className="rounded-[10px] border border-[#f2d3ad] bg-warn-soft px-3 py-2 text-xs text-warn dark:border-warn/30">
              {estado.aviso}
            </div>
          )}

          {errorRed && (
            <div className="rounded-[10px] border border-[#f2d3ad] bg-warn-soft px-3 py-2 text-xs text-warn dark:border-warn/30">
              {errorRed}
            </div>
          )}

          {!estado.terminada && (
            <div className="space-y-2">
              <p className="text-sm text-ink-2">
                {estado.delante && estado.delante > 0
                  ? `En cola: ${estado.delante} operación(es) delante.`
                  : estado.etapa
                    ? `Paso actual: ${estado.etapa}${estado.avance && !estado.etapa.includes(estado.avance) ? ` (${estado.avance})` : ''}`
                    : 'Esperando al orquestador…'}
              </p>
              <div
                className="h-2.5 w-full overflow-hidden rounded-full bg-surface-2"
                role="progressbar"
                aria-valuemin={0}
                aria-valuemax={100}
                aria-valuenow={porcentaje ?? undefined}
                aria-label="Avance de la operación"
              >
                {porcentaje !== null ? (
                  <div
                    className="h-full rounded-full bg-brand transition-[width] duration-300"
                    style={{ width: `${Math.max(4, Math.min(100, porcentaje))}%` }}
                  />
                ) : (
                  <div className="h-full w-1/3 animate-pulse rounded-full bg-brand/70" />
                )}
              </div>
              {porcentaje !== null && (
                <p className="text-right font-mono text-xs text-ink-3">{porcentaje} %</p>
              )}
            </div>
          )}

          {estado.terminada && (
            <div
              className={
                estado.ok
                  ? 'flex items-start gap-2.5 rounded-[10px] border border-[#b7e0c2] bg-ok-soft p-3 text-sm text-ok dark:border-ok/30'
                  : 'flex items-start gap-2.5 rounded-[10px] border border-[#f3c4c4] bg-bad-soft p-3 text-sm text-bad dark:border-bad/30'
              }
            >
              {estado.ok ? (
                <CheckCircle2 className="mt-0.5 size-5 shrink-0" aria-hidden="true" />
              ) : (
                <XCircle className="mt-0.5 size-5 shrink-0" aria-hidden="true" />
              )}
              <div className="min-w-0 flex-1 space-y-1">
                <p className="font-medium">
                  {estado.mensaje || (estado.ok ? 'La operación terminó bien.' : 'La operación no terminó bien.')}
                </p>
                {estado.ok && estado.credenciales?.clave_guardada && (
                  <p className="text-xs opacity-90">
                    La clave de la VPN ya va puesta en los comandos de abajo; la ficha del punto los vuelve a dar.
                  </p>
                )}
                {estado.ok && estado.orden === 'punto.crear' && !estado.credenciales && (
                  <p className="text-xs opacity-90">
                    Los comandos de la VPN (con la clave puesta) o los datos del espejo están listos en la
                    ficha del punto.
                  </p>
                )}
                {estado.ok && estado.orden === 'punto.ajustar' && (
                  <p className="text-xs opacity-90">
                    Si tu espejo del MikroTik filtra por una address-list (p. ej. «Redes Privadas»), añade ahí
                    también los prefijos adicionales.
                  </p>
                )}
                {estado.ok && estado.orden === 'punto.borrar' && (
                  <p className="text-xs opacity-90">
                    Recuerda retirar a mano en el MikroTik la interfaz <code className="font-mono">ids-vpn</code>,
                    la CA del servidor y el usuario de la API si los creaste.
                  </p>
                )}
              </div>
            </div>
          )}

          {estado.terminada && !estado.ok && estado.logs && estado.logs.length > 0 && (
            <details className="rounded-[10px] border border-line bg-surface-2 p-3 text-xs">
              <summary className="cursor-pointer font-semibold text-ink">Ver los últimos logs</summary>
              <pre className="mt-2 max-h-[300px] overflow-auto rounded-[8px] border border-transparent bg-[#0f1720] p-3 dark:border-line font-mono text-[11.5px] leading-relaxed text-[#e6edf3]">
                {estado.logs.join('\n')}
              </pre>
            </details>
          )}

          {estado.terminada && estado.ok && estado.clave_no_llego && (
            <div
              role="alert"
              className="space-y-2.5 rounded-[10px] border border-[#f3c4c4] bg-bad-soft p-3 text-sm text-bad dark:border-bad/30"
            >
              <p>
                La clave no llegó al panel (el orquestador se reinició antes de entregarla) y ya no se puede
                recuperar. Regénérala: el MikroTik no puede conectar sin ella.
              </p>
              {estado.pid && puede('puntos.vpn_regenerar') && (
                <Boton
                  tamano="sm"
                  variante="peligro"
                  disabled={regenerando}
                  onClick={() => void regenerar(estado.pid as string)}
                >
                  <KeyRound className="size-3.5" aria-hidden="true" />
                  {regenerando ? 'Pidiendo…' : 'Regenerar la clave VPN'}
                </Boton>
              )}
              {errorRegenerar && <p className="text-xs">{errorRegenerar}</p>}
            </div>
          )}

          {estado.terminada && estado.ok && estado.credenciales && (
            <ResultadoClave credenciales={estado.credenciales} />
          )}

          {estado.pasos && estado.pasos.length > 0 && (
            <div className="space-y-1.5">
              <p className="text-xs font-semibold uppercase tracking-wider text-ink-3">Pasos</p>
              <ol className="space-y-1.5 rounded-[10px] border border-line bg-surface-2 p-3 text-xs">
                {estado.pasos.map((paso, idx) => (
                  <li key={`${paso.nombre}-${idx}`} className="flex flex-wrap items-baseline justify-between gap-2">
                    <span className="font-medium text-ink">
                      {idx + 1}. {paso.nombre}
                    </span>
                    <span className="text-ink-2">
                      {paso.estado === 'ok' ? 'hecho' : paso.estado === 'fallo' ? 'falló' : paso.estado}
                      {paso.dur_s !== undefined && ` · ${String(paso.dur_s).replace('.', ',')} s`}
                      {paso.detalle ? ` — ${paso.detalle}` : ''}
                    </span>
                  </li>
                ))}
              </ol>
            </div>
          )}

          {estado.terminada && (
            <div className="flex flex-wrap justify-end gap-2 pt-1">
              {estado.ok && estado.pid && estado.orden !== 'punto.borrar' && (
                <Boton
                  variante="primario"
                  onClick={() =>
                    irA(
                      estado.orden === 'punto.crear' || estado.orden === 'punto.vpn.regenerar'
                        ? `/puntos/${estado.pid}#vpn`
                        : `/puntos/${estado.pid}`,
                    )
                  }
                >
                  {estado.orden === 'punto.crear' || estado.orden === 'punto.vpn.regenerar'
                    ? 'Ver comandos en la ficha'
                    : 'Ir a la ficha del punto'}
                </Boton>
              )}
              {estado.ok && estado.orden === 'punto.borrar' && (
                <Boton variante="primario" onClick={() => irA('/puntos')}>
                  Volver a Puntos
                </Boton>
              )}
            </div>
          )}
        </>
      )}
    </div>
  )
}

export interface PropsModalOperacion {
  opId: string | null
  titulo?: string
  notaInicial?: string
  onCerrar: () => void
  onTerminada?: (estado: EstadoOperacion) => void
}

/** Modal de avance para operaciones de alta, baja, servicio y ajuste de puntos. */
export function ModalOperacion({
  opId,
  titulo = 'Avance de la operación',
  notaInicial,
  onCerrar,
  onTerminada,
}: PropsModalOperacion) {
  const [terminada, setTerminada] = React.useState(false)
  // con los comandos delante hace falta más ancho
  const [conComandos, setConComandos] = React.useState(false)

  React.useEffect(() => {
    setTerminada(false)
    setConComandos(false)
  }, [opId])

  const manejarFin = React.useCallback(
    (est: EstadoOperacion) => {
      setTerminada(true)
      setConComandos(Boolean(est.ok && est.credenciales))
      onTerminada?.(est)
    },
    [onTerminada],
  )

  return (
    <Modal
      abierto={Boolean(opId)}
      onCerrar={onCerrar}
      titulo={titulo}
      tamano={conComandos ? 'xl' : 'lg'}
      pieFijo
      pie={
        <Boton variante="contorno" onClick={onCerrar}>
          {terminada ? 'Entendido' : 'Seguir en segundo plano'}
        </Boton>
      }
    >
      {opId && (
        <ContenidoOperacion
          opId={opId}
          notaInicial={notaInicial}
          onTerminada={manejarFin}
          onIrDestino={onCerrar}
          enModal
        />
      )}
    </Modal>
  )
}
