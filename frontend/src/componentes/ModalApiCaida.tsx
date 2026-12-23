import { useSyncExternalStore } from 'react'
import { useQuery } from '@tanstack/react-query'
import { consultarApi, estadoApi, observarApi } from '../api/cliente'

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
  return <div className="velo"><div className="modal" role="alertdialog" aria-modal="true" aria-labelledby="api-caida"><h2 id="api-caida">API no disponible — reintentando…</h2></div></div>
}
