import * as React from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useLocation, useNavigate, useSearchParams } from 'react-router-dom'
import { observarNoSesion } from '../api/cliente'
import { cerrarSesion, obtenerSesion, type SesionDatos } from '../api/sesion'

const CLAVE_NODO = 'ids-nodo'
const CLAVE_INICIO_SESION = 'ids-sesion-inicio'
const DURACION_SESION_S = 12 * 3600

export interface ValorSesionContexto {
  sesion: SesionDatos | null
  cargando: boolean
  nodoActivo: string
  setNodoActivo: (nodo: string) => void
  puede: (permiso: string) => boolean
  /** Momento (ms) en que caduca la sesión; la cuenta atrás se pinta con useSegundosRestantes. */
  finSesionMs: number
  registrarInicioSesion: (datos: SesionDatos) => void
  salir: () => Promise<void>
}

const SesionContexto = React.createContext<ValorSesionContexto | null>(null)

function leerNodoGuardado(): string {
  try {
    return localStorage.getItem(CLAVE_NODO) || ''
  } catch {
    return ''
  }
}

function leerInicioSesion(): number {
  try {
    const raw = localStorage.getItem(CLAVE_INICIO_SESION)
    const n = raw ? Number(raw) : NaN
    if (Number.isFinite(n) && n > 0) return n
    const ahora = Date.now()
    localStorage.setItem(CLAVE_INICIO_SESION, String(ahora))
    return ahora
  } catch {
    return Date.now()
  }
}

function guardarInicioSesion(ms: number) {
  try {
    localStorage.setItem(CLAVE_INICIO_SESION, String(ms))
  } catch {
    // Sin acceso a localStorage.
  }
}

function limpiarInicioSesion() {
  try {
    localStorage.removeItem(CLAVE_INICIO_SESION)
  } catch {
    // Sin acceso a localStorage.
  }
}

/** Proveedor de sesión, permisos, punto activo y cuenta atrás de 12 h. */
export function ProveedorSesion({ children }: { children: React.ReactNode }) {
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const location = useLocation()
  const [searchParams, setSearchParams] = useSearchParams()

  const esRutaLogin = location.pathname === '/login'
  const nodoUrl = searchParams.get('nodo') || ''
  const nodoInicialConsulta = nodoUrl || leerNodoGuardado()

  const { data: sesion, isLoading } = useQuery({
    queryKey: ['sesion'],
    queryFn: () => obtenerSesion(nodoInicialConsulta || undefined),
    enabled: !esRutaLogin,
    retry: false,
    staleTime: 60_000,
  })

  const nodoActivo = React.useMemo(() => {
    if (nodoUrl) return nodoUrl
    const guardado = leerNodoGuardado()
    if (guardado) {
      const valido =
        (guardado === '_todos' && sesion?.puede_todos) ||
        sesion?.puntos.some((p) => p.id === guardado)
      if (valido || !sesion) return guardado
    }
    return sesion?.nodo_inicial || ''
  }, [nodoUrl, sesion])

  const setNodoActivo = React.useCallback(
    (nuevoNodo: string) => {
      try {
        if (nuevoNodo) localStorage.setItem(CLAVE_NODO, nuevoNodo)
        else localStorage.removeItem(CLAVE_NODO)
      } catch {
        // Sin acceso a localStorage.
      }
      const siguientes = new URLSearchParams(searchParams)
      if (nuevoNodo) siguientes.set('nodo', nuevoNodo)
      else siguientes.delete('nodo')
      setSearchParams(siguientes, { replace: true })
    },
    [searchParams, setSearchParams],
  )

  const puede = React.useCallback(
    (permiso: string) => {
      if (!sesion) return false
      if (permiso === 'sesion') return true
      if (permiso === 'admin') return sesion.rol === 'admin'
      return sesion.permisos.includes(permiso)
    },
    [sesion],
  )

  const [inicioMs, setInicioMs] = React.useState<number>(() => leerInicioSesion())
  const finSesionMs = inicioMs + DURACION_SESION_S * 1000

  const irALogin = React.useCallback(() => {
    // fuera todo lo cacheado: el siguiente que entre no debe ver datos de este
    queryClient.clear()
    queryClient.setQueryData(['sesion'], null)
    const destino = `${location.pathname}${location.search}`
    const volver = destino && destino !== '/login' ? `?volver=${encodeURIComponent(destino)}` : ''
    navigate(`/login${volver}`, { replace: true })
  }, [location.pathname, location.search, navigate, queryClient])

  React.useEffect(() => {
    return observarNoSesion(() => {
      if (location.pathname !== '/login') {
        irALogin()
      }
    })
  }, [irALogin, location.pathname])

  // se mira cada segundo sin guardar estado, para no volver a pintar toda la app
  React.useEffect(() => {
    if (!sesion || esRutaLogin) return
    const comprobar = () => {
      if (Date.now() < finSesionMs) return
      limpiarInicioSesion()
      irALogin()
    }
    comprobar()
    const timer = window.setInterval(comprobar, 1000)
    return () => window.clearInterval(timer)
  }, [esRutaLogin, irALogin, finSesionMs, sesion])

  const registrarInicioSesion = React.useCallback(
    (datos: SesionDatos) => {
      const ahora = Date.now()
      guardarInicioSesion(ahora)
      setInicioMs(ahora)
      queryClient.setQueryData(['sesion'], datos)
    },
    [queryClient],
  )

  const salir = React.useCallback(async () => {
    try {
      await cerrarSesion()
    } catch {
      // Aunque falle la red, limpiamos la sesión local.
    }
    limpiarInicioSesion()
    queryClient.clear()
    navigate('/login', { replace: true })
  }, [navigate, queryClient])

  const valor: ValorSesionContexto = React.useMemo(
    () => ({
      sesion: sesion ?? null,
      cargando: isLoading,
      nodoActivo,
      setNodoActivo,
      puede,
      finSesionMs,
      registrarInicioSesion,
      salir,
    }),
    [sesion, isLoading, nodoActivo, setNodoActivo, puede, finSesionMs, registrarInicioSesion, salir],
  )

  return <SesionContexto.Provider value={valor}>{children}</SesionContexto.Provider>
}

export function useSesion(): ValorSesionContexto {
  const ctx = React.useContext(SesionContexto)
  if (!ctx) throw new Error('useSesion debe usarse dentro de ProveedorSesion')
  return ctx
}

/** Cuenta atrás de la sesión: solo se vuelve a pintar quien la usa. */
export function useSegundosRestantes(): number {
  const { finSesionMs } = useSesion()
  const [ahoraMs, setAhoraMs] = React.useState(() => Date.now())
  React.useEffect(() => {
    const timer = window.setInterval(() => setAhoraMs(Date.now()), 1000)
    return () => window.clearInterval(timer)
  }, [])
  return Math.max(0, Math.ceil((finSesionMs - ahoraMs) / 1000))
}
