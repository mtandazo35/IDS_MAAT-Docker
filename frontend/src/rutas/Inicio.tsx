import { useQuery } from '@tanstack/react-query'
import { consultarApi } from '../api/cliente'

type Version = { api: number; api_min: number; version: string }
export function Inicio() {
  const { data, isError } = useQuery({ queryKey: ['version'], queryFn: () => consultarApi<Version>('/api/v1/version'), retry: false, refetchInterval: 3000 })
  return <main><h1>IDS MAAT</h1><section className="tarjeta"><h2>Inicio</h2>{data ? <p>Versión del backend: {data.version}</p> : <p>{isError ? 'No se pudo obtener la versión.' : 'Consultando versión…'}</p>}</section></main>
}
