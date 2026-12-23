import { useSyncExternalStore } from 'react'
import { useQuery } from '@tanstack/react-query'
import { WifiOff } from 'lucide-react'
import { consultarApi, estadoApi, observarApi } from '../api/cliente'

/** Modal bloqueante cuando la API no responde o devuelve 502/503/504. */
export function ModalApiCaida() {
  const caida = useSyncExternalStore(observarApi, estadoApi)
  useQuery({
    queryKey: ['recuperacion-api'],
    queryFn: () => consultarApi('/api/v1/salud'),
    enabled: caida,
    retry: false,
    refetchInterval: caida ? 3000 : false,
    refetchIntervalInBackground: true,
  })

  if (!caida) return null

  return (
    <div className="fixed inset-0 z-[100] grid place-items-center bg-black/60 p-4 backdrop-blur-[2px]">
      <div
        className="w-[min(92vw,26rem)] rounded-[16px] border border-line bg-surface p-6 text-ink shadow-[var(--ids-shadow-2)]"
        role="alertdialog"
        aria-modal="true"
        aria-labelledby="api-caida"
      >
        <div className="flex items-center gap-3">
          <span className="flex size-10 shrink-0 items-center justify-center rounded-full bg-bad-soft text-bad">
            <WifiOff className="size-5" aria-hidden="true" />
          </span>
          <div>
            <h2 id="api-caida" className="text-base font-bold text-ink">
              API no disponible — reintentando…
            </h2>
            <p className="mt-0.5 text-xs text-ink-2">
              Se perdió la conexión con el panel. Comprobando automáticamente cada 3 segundos.
            </p>
          </div>
        </div>
      </div>
    </div>
  )
}
