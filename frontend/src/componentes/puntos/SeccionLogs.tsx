import * as React from 'react'
import { useQuery } from '@tanstack/react-query'
import { Check, Copy, Loader2, RefreshCw } from 'lucide-react'
import { ErrorApi } from '../../api/cliente'
import { obtenerLogsPunto } from '../../api/puntos'
import { Boton } from '../ui/Boton'
import { Tarjeta, TarjetaCabecera, TarjetaCuerpo, TarjetaTitulo } from '../ui/Tarjeta'

export interface PropsSeccionLogs {
  pid: string
  directo: boolean
}

/** Sección de logs en vivo del punto (VPN / receptor y Suricata). */
export function SeccionLogs({ pid, directo }: PropsSeccionLogs) {
  const [parte, setParte] = React.useState<'vpn' | 'suricata'>('vpn')
  const [copiado, setCopiado] = React.useState(false)

  const consulta = useQuery({
    queryKey: ['punto-logs', pid, parte],
    queryFn: () => obtenerLogsPunto(pid, parte),
  })

  const textoLogs = consulta.data?.lineas ? consulta.data.lineas.join('\n') : ''

  const alCopiar = async () => {
    if (!textoLogs) return
    try {
      await navigator.clipboard.writeText(textoLogs)
      setCopiado(true)
      window.setTimeout(() => setCopiado(false), 1500)
    } catch {
      // Sin acceso al portapapeles; el bloque sigue siendo seleccionable.
    }
  }

  return (
    <Tarjeta id="logs">
      <TarjetaCabecera>
        <TarjetaTitulo>Logs del punto</TarjetaTitulo>
        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex rounded-[9px] border border-line bg-surface-2 p-0.5" role="tablist" aria-label="Origen de logs">
            <button
              type="button"
              role="tab"
              aria-selected={parte === 'vpn'}
              onClick={() => setParte('vpn')}
              className={
                parte === 'vpn'
                  ? 'cursor-pointer rounded-[7px] bg-surface px-3 py-1 text-xs font-semibold text-ink shadow-xs'
                  : 'cursor-pointer rounded-[7px] px-3 py-1 text-xs font-medium text-ink-2 hover:text-ink'
              }
            >
              {directo ? 'Receptor' : 'VPN'}
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={parte === 'suricata'}
              onClick={() => setParte('suricata')}
              className={
                parte === 'suricata'
                  ? 'cursor-pointer rounded-[7px] bg-surface px-3 py-1 text-xs font-semibold text-ink shadow-xs'
                  : 'cursor-pointer rounded-[7px] px-3 py-1 text-xs font-medium text-ink-2 hover:text-ink'
              }
            >
              Suricata
            </button>
          </div>
          <Boton
            variante="contorno"
            tamano="sm"
            onClick={() => void consulta.refetch()}
            disabled={consulta.isFetching}
          >
            <RefreshCw className={consulta.isFetching ? 'size-3.5 animate-spin' : 'size-3.5'} aria-hidden="true" />
            Actualizar
          </Boton>
        </div>
      </TarjetaCabecera>
      <TarjetaCuerpo className="space-y-2">
        {consulta.isLoading ? (
          <div className="flex items-center gap-2 py-6 text-sm text-ink-2">
            <Loader2 className="size-4 animate-spin text-brand" aria-hidden="true" />
            <span>Cargando logs de {parte === 'vpn' ? (directo ? 'receptor' : 'VPN') : 'Suricata'}…</span>
          </div>
        ) : consulta.isError ? (
          <div className="rounded-[10px] border border-[#f2d3ad] bg-warn-soft p-3 text-xs text-warn dark:border-warn/30">
            {consulta.error instanceof ErrorApi
              ? consulta.error.mensaje
              : 'No se pudieron obtener los logs del punto.'}
          </div>
        ) : consulta.data && consulta.data.lineas.length > 0 ? (
          <>
            <div className="flex items-center justify-between text-xs text-ink-2">
              <span>Últimas {consulta.data.lineas.length} líneas ({parte})</span>
              <Boton tamano="sm" variante="contorno" onClick={() => void alCopiar()}>
                {copiado ? (
                  <Check className="size-3.5 text-ok" aria-hidden="true" />
                ) : (
                  <Copy className="size-3.5" aria-hidden="true" />
                )}
                {copiado ? 'Copiado' : 'Copiar logs'}
              </Boton>
            </div>
            <pre className="max-h-[420px] overflow-auto rounded-[10px] border border-transparent bg-[#0f1720] p-3 dark:border-line font-mono text-xs leading-relaxed text-[#e6edf3]">
              {textoLogs}
            </pre>
          </>
        ) : (
          <p className="py-6 text-center text-sm text-ink-2">Sin líneas de log disponibles.</p>
        )}
      </TarjetaCuerpo>
    </Tarjeta>
  )
}
