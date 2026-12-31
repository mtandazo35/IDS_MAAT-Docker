import * as React from 'react'
import { useQuery } from '@tanstack/react-query'
import { AlertTriangle, Check, Copy, KeyRound, Loader2, RefreshCw } from 'lucide-react'
import { ErrorApi } from '../../api/cliente'
import { copiarTexto } from '../../lib/copiar'
import { obtenerComandosPunto, partirVersiones, textoRouterOs } from '../../api/puntos'
import { cn } from '../../lib/utils'
import { Boton } from '../ui/Boton'
import { Copiar } from '../ui/Copiar'

export interface PropsSeccionVpnComandos {
  pid: string
  directo: boolean
  puedeVerVpn: boolean
  puedeRegenerar: boolean
  onRegenerar: () => void
}

/** Las «# AVISO:» del script en rojo y la cabecera como «Recomendaciones antes de pegar», plegada y en
 * texto normal (dentro del bloque se leía como parte del script). */
export function AvisosYRecomendaciones({
  avisos = [],
  recomendaciones = [],
}: {
  avisos?: string[]
  recomendaciones?: string[]
}) {
  return (
    <>
      {avisos.length > 0 && (
        <div
          role="alert"
          className="flex items-start gap-2 rounded-[10px] border border-[#f3c4c4] bg-bad-soft p-3 text-xs text-bad dark:border-bad/30"
        >
          <AlertTriangle className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
          <p>
            <b>Aviso del servidor sobre este script:</b> {avisos.join(' ')}
          </p>
        </div>
      )}
      {recomendaciones.length > 0 && (
        <details className="rounded-[10px] border border-line bg-surface-2 p-3 text-xs text-ink-2">
          <summary className="cursor-pointer font-semibold text-ink">Recomendaciones antes de pegar</summary>
          <ul className="mt-2 list-disc space-y-1 pl-5">
            {recomendaciones.map((r) => (
              <li key={r}>{r}</li>
            ))}
          </ul>
        </details>
      )}
    </>
  )
}

export function BloqueComandos({
  titulo,
  subtitulo,
  texto,
}: {
  titulo: string
  subtitulo?: string
  texto: string
}) {
  const [copiado, setCopiado] = React.useState(false)
  const [version, setVersion] = React.useState<'v7' | 'v6'>('v7')
  const versiones = partirVersiones(texto)
  const visible = versiones ? versiones[version] : texto

  const alCopiar = async () => {
    // si no se puede, el bloque sigue siendo seleccionable
    if (!(await copiarTexto(visible))) return
    setCopiado(true)
    window.setTimeout(() => setCopiado(false), 1500)
  }

  return (
    <div className="min-w-0 space-y-1.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs font-semibold text-ink">{titulo}</span>
          {subtitulo && <span className="text-xs text-ink-3">{subtitulo}</span>}
        </div>
        <Boton tamano="sm" variante="contorno" onClick={() => void alCopiar()}>
          {copiado ? (
            <Check className="size-3.5 text-ok" aria-hidden="true" />
          ) : (
            <Copy className="size-3.5" aria-hidden="true" />
          )}
          {copiado ? 'Copiado' : 'Copiar comandos'}
        </Boton>
      </div>
      {versiones && (
        <div role="tablist" aria-label="Versión de RouterOS" className="inline-flex gap-1 rounded-[10px] border border-line bg-surface-2 p-1">
          {(['v7', 'v6'] as const).map((v) => (
            <button
              key={v}
              type="button"
              role="tab"
              aria-selected={version === v}
              onClick={() => {
                setVersion(v)
                setCopiado(false)
              }}
              className={cn(
                'cursor-pointer rounded-[7px] px-3 py-1 text-xs font-semibold focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50',
                version === v ? 'bg-brand text-white' : 'text-ink-2 hover:text-ink',
              )}
            >
              RouterOS {v}
            </button>
          ))}
        </div>
      )}
      {versiones?.soloV7 && version === 'v6' && (
        <p className="text-xs text-warn">Este punto está declarado RouterOS 7: el bloque v6 no conecta hasta cambiarlo a RouterOS 6.</p>
      )}
      <pre className="max-h-[380px] overflow-auto rounded-[10px] border border-transparent bg-[#0f1720] p-3 dark:border-line font-mono text-xs leading-relaxed text-[#e6edf3]">
        {visible}
      </pre>
    </div>
  )
}

/** Comandos de la VPN (con usuario y clave visibles) o datos del espejo si el punto es directo. */
export function SeccionVpnComandos({
  pid,
  directo,
  puedeVerVpn,
  puedeRegenerar,
  onRegenerar,
}: PropsSeccionVpnComandos) {
  const permitido = directo || puedeVerVpn

  const consulta = useQuery({
    queryKey: ['punto-comandos', pid],
    queryFn: () => obtenerComandosPunto(pid),
    enabled: permitido && Boolean(pid),
  })

  if (!permitido) {
    return (
      <p className="border-t border-line-2 pt-3 text-xs text-ink-2">
        Tu usuario no tiene permiso para ver los comandos ni la clave de la VPN.
      </p>
    )
  }

  if (consulta.isLoading) {
    return (
      <div className="flex items-center gap-2 border-t border-line-2 pt-4 text-xs text-ink-2">
        <Loader2 className="size-4 animate-spin text-brand" aria-hidden="true" />
        <span>Cargando comandos para el MikroTik…</span>
      </div>
    )
  }

  if (consulta.isError || !consulta.data) {
    return (
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-[10px] border border-[#f2d3ad] bg-warn-soft p-3 text-xs text-warn dark:border-warn/30">
        <span>
          {consulta.error instanceof ErrorApi
            ? consulta.error.mensaje
            : 'No se pudieron obtener los comandos del punto.'}
        </span>
        <Boton
          tamano="sm"
          variante="contorno"
          onClick={() => void consulta.refetch()}
          disabled={consulta.isFetching}
        >
          <RefreshCw className={consulta.isFetching ? 'size-3.5 animate-spin' : 'size-3.5'} aria-hidden="true" />
          Reintentar
        </Boton>
      </div>
    )
  }

  const datos = consulta.data

  if (datos.directo) {
    return (
      <div className="space-y-3 border-t border-line-2 pt-4">
        <p className="text-xs text-ink-2">
          Este punto no lleva VPN: el MikroTik manda el espejo por la red local y el panel entra a su API por
          la misma red. No hay nada que pegar para conectarlo; en las reglas del espejo del MikroTik usa estos
          datos.
        </p>
        <BloqueComandos titulo="Datos del espejo para el MikroTik" texto={datos.comandos} />
      </div>
    )
  }

  return (
    <div className="min-w-0 space-y-4 border-t border-line-2 pt-4">
      {datos.clave_puesta ? (
        <>
          <div className="grid gap-3 rounded-[10px] border border-line bg-surface-2 p-3 sm:grid-cols-2">
            <div>
              <div className="text-xs font-medium text-ink-3">Usuario de la VPN</div>
              <div className="mt-1 text-sm font-semibold text-ink">
                <Copiar texto={datos.usuario} className="[&>button]:opacity-100" />
              </div>
            </div>
            <div>
              <div className="text-xs font-medium text-ink-3">Clave de la VPN</div>
              <div className="mt-1 text-sm font-semibold text-ink">
                <Copiar texto={datos.clave} className="[&>button]:opacity-100" />
              </div>
            </div>
          </div>
          <p className="text-xs text-ink-2">
            Los comandos llevan la clave de la VPN puesta: cópialos y pégalos en el router tal cual. Solo
            crean la VPN.
          </p>
        </>
      ) : (
        <div className="space-y-2.5 rounded-[10px] border border-[#f2d3ad] bg-warn-soft p-3.5 text-xs text-warn dark:border-warn/30">
          <div className="flex items-start gap-2">
            <AlertTriangle className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
            <p>
              El panel no tiene la clave vigente de la VPN de este punto (se creó antes de que el panel la
              guardara, se regeneró desde la consola del servidor, o falta la clave maestra). Regenérala desde
              aquí: el panel te da la orden para el router con la clave puesta, y desde entonces estos comandos
              salen completos. No pegues <code className="font-mono">password=&lt;CLAVE-VPN&gt;</code> tal cual:
              el router se queda con ese texto de clave y no conecta.
            </p>
          </div>
          {puedeRegenerar && (
            <div>
              <Boton tamano="sm" onClick={onRegenerar}>
                <KeyRound className="size-3.5" aria-hidden="true" />
                Regenerar la clave VPN
              </Boton>
            </div>
          )}
        </div>
      )}

      <AvisosYRecomendaciones avisos={datos.avisos} recomendaciones={datos.recomendaciones} />

      <BloqueComandos
        titulo="Comandos para el MikroTik"
        subtitulo={datos.ros_version ? textoRouterOs(datos.ros_version) : undefined}
        texto={datos.comandos}
      />
    </div>
  )
}
