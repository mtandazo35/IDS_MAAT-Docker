import * as React from 'react'
import { AlertTriangle, Eye, EyeOff, Lock } from 'lucide-react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { ErrorApi } from '../api/cliente'
import { iniciarSesion } from '../api/sesion'
import { Boton } from '../componentes/ui/Boton'
import { useSesion } from '../contexto/SesionContexto'

function normalizarDestino(ruta: string | null | undefined): string {
  if (!ruta || !ruta.startsWith('/') || ruta.startsWith('//')) return '/'
  if (ruta === '/app' || ruta === '/app/') return '/'
  if (ruta.startsWith('/app/')) return ruta.slice(4)
  return ruta
}

/** Pantalla de inicio de sesión del panel IDS. */
export function Login() {
  const navigate = useNavigate()
  const [searchParams] = useSearchParams()
  const { registrarInicioSesion } = useSesion()

  const [usuario, setUsuario] = React.useState('')
  const [clave, setClave] = React.useState('')
  const [error, setError] = React.useState<string | null>(null)
  const [verClave, setVerClave] = React.useState(false)
  const [enviando, setEnviando] = React.useState(false)

  const sinCifrar =
    typeof window !== 'undefined' &&
    window.location.protocol !== 'https:' &&
    !['localhost', '127.0.0.1'].includes(window.location.hostname)

  const manejarEnvio = async (e: React.FormEvent) => {
    e.preventDefault()
    setError(null)
    setEnviando(true)
    try {
      const datos = await iniciarSesion(usuario.trim(), clave)
      registrarInicioSesion(datos)
      const volver = searchParams.get('volver')
      const destino = normalizarDestino(volver || datos.inicio)
      navigate(destino, { replace: true })
    } catch (err) {
      if (err instanceof ErrorApi) {
        setError(err.mensaje)
      } else {
        setError('No se pudo iniciar sesión.')
      }
    } finally {
      setEnviando(false)
    }
  }

  return (
    <div
      className="relative flex min-h-screen flex-col items-center justify-center px-4 py-8 text-white"
      style={{
        backgroundColor: '#0a0f1a',
        backgroundImage:
          'radial-gradient(circle at 18% 12%, rgba(42,120,214,0.28), transparent 45%), radial-gradient(circle at 85% 88%, rgba(27,175,122,0.20), transparent 42%), radial-gradient(rgba(255,255,255,0.05) 1px, transparent 1px), linear-gradient(140deg, #0a0f1a, #0d1a2e 55%, #0a0f1a)',
        backgroundSize: '100% 100%, 100% 100%, 24px 24px, 100% 100%',
      }}
    >
      <div className="ventana w-[360px] max-w-[94vw]">
        <div className="mb-5 flex justify-center">
          <img
            src={`${import.meta.env.BASE_URL}logo.png`}
            alt="IDS MAAT"
            className="w-[132px] h-auto select-none object-contain"
          />
        </div>

        <div className="rounded-[18px] border border-line bg-surface p-[26px_30px] text-ink shadow-[0_30px_70px_rgba(0,0,0,0.5)]">
          <h1 className="text-center text-xl font-extrabold tracking-tight text-ink">IDS MAAT</h1>
          <p className="mb-5 mt-0.5 text-center text-sm text-ink-2">Panel de detección de ataques</p>

          {sinCifrar && (
            <div
              role="note"
              className="mb-4 flex items-start gap-2 rounded-[9px] border border-[#f2d3ad] bg-warn-soft px-3 py-2 text-xs text-warn dark:border-warn/30"
            >
              <AlertTriangle className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
              <span>Conexión sin cifrar (HTTP). Usa HTTPS en producción.</span>
            </div>
          )}

          {error && (
            <div
              role="alert"
              className="mb-4 rounded-[9px] border border-[#f3c4c4] bg-[#fbeaea] px-3 py-2 text-xs font-medium text-[#c0392b] dark:border-bad/30 dark:bg-bad-soft dark:text-bad"
            >
              {error}
            </div>
          )}

          <form onSubmit={manejarEnvio} className="space-y-4">
            <div className="space-y-1.5">
              <label htmlFor="login-usuario" className="block text-xs font-semibold text-ink-2">
                Usuario
              </label>
              <input
                id="login-usuario"
                name="usuario"
                type="text"
                autoComplete="username"
                autoFocus
                required
                value={usuario}
                onChange={(e) => setUsuario(e.target.value)}
                className="h-10 w-full rounded-[8px] border border-[#d3d8de] bg-surface px-3 text-sm text-ink transition-shadow focus:border-brand focus:outline-none focus:ring-3 focus:ring-brand/20 dark:border-line"
              />
            </div>

            <div className="space-y-1.5">
              <label htmlFor="login-clave" className="block text-xs font-semibold text-ink-2">
                Clave
              </label>
              <div className="relative">
              <input
                id="login-clave"
                name="clave"
                type={verClave ? 'text' : 'password'}
                autoComplete="current-password"
                required
                value={clave}
                onChange={(e) => setClave(e.target.value)}
                className="h-10 w-full rounded-[8px] border border-[#d3d8de] bg-surface pl-3 pr-11 text-sm text-ink transition-shadow focus:border-brand focus:outline-none focus:ring-3 focus:ring-brand/20 dark:border-line"
              />
              <button
                type="button"
                onClick={() => setVerClave((v) => !v)}
                aria-label={verClave ? 'Ocultar lo escrito' : 'Mostrar lo escrito'}
                className="absolute right-1 top-1 grid size-8 cursor-pointer place-items-center rounded-[7px] text-ink-3 hover:text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50"
              >
                {verClave ? <EyeOff className="size-4" aria-hidden="true" /> : <Eye className="size-4" aria-hidden="true" />}
              </button>
              </div>
            </div>

            <Boton
              type="submit"
              disabled={enviando}
              className="h-10 w-full bg-gradient-to-b from-[#2a78d6] to-[#1f65bd] text-sm font-semibold text-white hover:from-[#246cc2] hover:to-[#1a56a3]"
            >
              {enviando ? 'Entrando…' : 'Entrar'}
            </Boton>
          </form>
        </div>

        <p className="mt-4 flex items-center justify-center gap-1.5 text-center text-xs text-slate-400">
          <Lock className="size-3.5" aria-hidden="true" />
          Acceso restringido
        </p>
      </div>
    </div>
  )
}
