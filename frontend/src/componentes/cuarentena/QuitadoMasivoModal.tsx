import * as React from 'react'
import { ErrorApi } from '../../api/cliente'
import { quitarDeCuarentena, type ListaCuarentena } from '../../api/proteccion'
import { cn } from '../../lib/utils'
import { Boton } from '../ui/Boton'
import { Modal } from '../ui/Modal'

export interface FilaQuitado {
  /** `lista|pid|IP`: la misma marca de la casilla. */
  token: string
  clave: string
  ip: string
  punto: string
  lista: ListaCuarentena
}

type EstadoFila = 'pendiente' | 'yendo' | 'ok' | 'fallo'

export interface PropsQuitadoMasivoModal {
  filas: FilaQuitado[] | null
  onCerrar: () => void
  /** Al terminar (antes de cerrar): cuántas salieron y cuáles hay que desmarcar. */
  onTerminado: (quitadas: string[], errores: number) => void
}

const SIMBOLO: Record<EstadoFila, string> = { pendiente: '·', yendo: '…', ok: '✓', fallo: '✗' }

/** «Quitar seleccionados»: confirma con la lista de IPs y las saca UNA POR UNA mostrando el avance
 * (barra y cada IP con ✓ o ✗). Si una falla no se detiene el resto; mientras corre no se cierra. */
export function QuitadoMasivoModal({ filas, onCerrar, onTerminado }: PropsQuitadoMasivoModal) {
  const [fase, setFase] = React.useState<'confirmar' | 'corriendo' | 'fin'>('confirmar')
  const [estados, setEstados] = React.useState<Record<string, { estado: EstadoFila; error?: string }>>({})
  const [hechas, setHechas] = React.useState(0)
  const itemsRef = React.useRef<Record<string, HTMLLIElement | null>>({})

  React.useEffect(() => {
    setFase('confirmar')
    setEstados({})
    setHechas(0)
  }, [filas])

  if (!filas) return null
  const total = filas.length
  const ok = Object.values(estados).filter((e) => e.estado === 'ok').length
  const mal = Object.values(estados).filter((e) => e.estado === 'fallo').length

  const marcar = (token: string, estado: EstadoFila, error?: string) =>
    setEstados((prev) => ({ ...prev, [token]: { estado, error } }))

  const quitar = async () => {
    setFase('corriendo')
    const quitadas: string[] = []
    let errores = 0
    for (let i = 0; i < filas.length; i += 1) {
      const f = filas[i]
      marcar(f.token, 'yendo')
      itemsRef.current[f.token]?.scrollIntoView?.({ block: 'nearest' })
      try {
        const res = await quitarDeCuarentena({ ips: [f.clave], lista: f.lista })
        const r = res.resultados[0]
        if (r && !r.ok) {
          errores += 1
          marcar(f.token, 'fallo', r.error || 'error')
        } else {
          quitadas.push(f.token)
          marcar(f.token, 'ok')
        }
      } catch (err) {
        errores += 1
        marcar(f.token, 'fallo', err instanceof ErrorApi ? err.mensaje : 'sin respuesta')
      }
      setHechas(i + 1)
    }
    setFase('fin')
    onTerminado(quitadas, errores)
  }

  const cerrar = () => {
    if (fase === 'corriendo') return
    onCerrar()
  }

  const porcentaje = total > 0 ? Math.round((hechas / total) * 100) : 0

  return (
    <Modal
      abierto
      onCerrar={cerrar}
      titulo={fase === 'corriendo' ? 'Quitando de la lista…' : 'Quitar de la lista'}
      tamano="md"
      pie={
        fase === 'confirmar' ? (
          <>
            <Boton variante="contorno" onClick={cerrar}>
              Cancelar
            </Boton>
            <Boton variante="peligro" onClick={() => void quitar()}>
              Quitar {total}
            </Boton>
          </>
        ) : (
          <Boton variante="primario" onClick={cerrar} disabled={fase === 'corriendo'}>
            {fase === 'corriendo' ? 'Quitando…' : 'Entendido'}
          </Boton>
        )
      }
    >
      <div className="space-y-3 text-sm text-ink-2">
        {fase === 'confirmar' ? (
          <p>
            Se sacarán del MikroTik {total} IP(s), cada una de su lista y en el router de su punto. Es
            reversible: puedes volver a enviarlas cuando quieras.
          </p>
        ) : (
          <div className="space-y-1.5">
            <p aria-live="polite">
              {fase === 'corriendo' ? (
                <>
                  Quitando <b className="text-ink">{hechas}</b> de <b className="text-ink">{total}</b>…
                </>
              ) : (
                <>
                  Listo: <b className="text-ink">{ok}</b> quitada(s)
                  {mal > 0 && (
                    <>
                      , <b className="text-bad">{mal}</b> con error (se quedan en la lista para reintentarlas)
                    </>
                  )}
                  .
                </>
              )}
            </p>
            <div
              className="h-2.5 w-full overflow-hidden rounded-full bg-surface-2"
              role="progressbar"
              aria-valuemin={0}
              aria-valuemax={100}
              aria-valuenow={porcentaje}
              aria-label="Avance del quitado"
            >
              <div
                className="h-full rounded-full bg-brand transition-[width] duration-300"
                style={{ width: `${porcentaje}%` }}
              />
            </div>
          </div>
        )}
        <ul className="max-h-64 space-y-1 overflow-y-auto rounded-[10px] border border-line bg-surface-2 p-2.5 font-mono text-xs">
          {filas.map((f) => {
            const e = estados[f.token]?.estado ?? 'pendiente'
            return (
              <li
                key={f.token}
                ref={(el) => {
                  itemsRef.current[f.token] = el
                }}
                className={cn(
                  'flex flex-wrap items-baseline gap-2',
                  e === 'yendo' && 'font-semibold text-ink',
                  e === 'ok' && 'text-ok',
                  e === 'fallo' && 'text-bad',
                )}
              >
                <span className="w-3 text-center" aria-label={e}>
                  {SIMBOLO[e]}
                </span>
                <span>
                  {f.ip}
                  {f.punto ? ` · ${f.punto}` : ''}
                  {f.lista === 'dns' ? '  (DNS)' : f.lista === 'graduada' ? '  (graduada)' : ''}
                </span>
                {estados[f.token]?.error && (
                  <span className="font-sans text-[11px]">{estados[f.token]?.error}</span>
                )}
              </li>
            )
          })}
        </ul>
      </div>
    </Modal>
  )
}
