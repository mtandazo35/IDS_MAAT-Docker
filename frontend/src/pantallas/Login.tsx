import * as React from 'react'
import { AlertTriangle, Eye, EyeOff, Globe2, Loader2, Lock, ShieldCheck, Waypoints } from 'lucide-react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { ErrorApi } from '../api/cliente'
import { iniciarSesion } from '../api/sesion'
import { Boton } from '../componentes/ui/Boton'
import { useSesion } from '../contexto/SesionContexto'
import { esTactil } from '../lib/equipo'
import { precargarArranque } from '../rutas/pantallas'

function normalizarDestino(ruta: string | null | undefined): string {
  if (!ruta || !ruta.startsWith('/') || ruta.startsWith('//')) return '/'
  if (ruta === '/app' || ruta === '/app/') return '/'
  if (ruta.startsWith('/app/')) return ruta.slice(4)
  return ruta
}

const VENTAJAS = [
  { icono: Globe2, titulo: 'Ataques en vivo', texto: 'Desde qué equipo salen, a qué país van y con qué fuerza.' },
  { icono: Waypoints, titulo: 'DNS de tus abonados', texto: 'Qué dominios piden y cuáles son peligrosos.' },
  { icono: ShieldCheck, titulo: 'Cuarentena', texto: 'Aparta a los equipos infectados desde el mismo panel.' },
]

/** Puntos del radar: posición en %, y el color de siempre (rojo alto, naranja medio, verde bajo). */
const ECOS = [
  { x: 68, y: 26, color: '#e34948', espera: '0s' },
  { x: 27, y: 40, color: '#eb6834', espera: '0.7s' },
  { x: 60, y: 72, color: '#1baf7a', espera: '1.3s' },
]

/** Dibujo de adorno: no representa datos reales. */
function Radar() {
  return (
    <div aria-hidden="true" data-prueba="radar" className="relative aspect-square w-[min(38vh,300px)] shrink-0">
      {[0, 17, 34].map((margen) => (
        <span key={margen} className="absolute rounded-full border border-white/12" style={{ inset: `${margen}%` }} />
      ))}
      <span className="absolute inset-x-0 top-1/2 h-px bg-white/10" />
      <span className="absolute inset-y-0 left-1/2 w-px bg-white/10" />
      <span className="barrido absolute inset-0 rounded-full" />
      {ECOS.map((e) => (
        <span key={e.color} className="absolute size-2.5" style={{ left: `${e.x}%`, top: `${e.y}%` }}>
          <span
            className="late absolute inset-0 rounded-full"
            style={{ backgroundColor: e.color, animationDelay: e.espera }}
          />
          <span className="absolute inset-0 rounded-full" style={{ backgroundColor: e.color }} />
        </span>
      ))}
    </div>
  )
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
  const [mayusculas, setMayusculas] = React.useState(false)
  // en el teléfono, enfocar solo el campo abriría el teclado y taparía media pantalla
  const [tactil] = React.useState(esTactil)
  const claveRef = React.useRef<HTMLInputElement>(null)

  // mientras se escribe la clave se va descargando el panel: al entrar ya está listo
  React.useEffect(() => {
    const t = window.setTimeout(() => precargarArranque(searchParams.get('volver') || '/'), 300)
    return () => window.clearTimeout(t)
  }, [searchParams])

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
        setError(
          err.codigo === 'SIN_SERVICIO'
            ? 'No hay conexión con el servidor. Revisa tu internet y vuelve a intentarlo.'
            : err.mensaje,
        )
        claveRef.current?.select()
      } else {
        setError('No se pudo iniciar sesión.')
      }
    } finally {
      setEnviando(false)
    }
  }

  return (
    <div
      className="relative flex min-h-dvh items-center justify-center gap-16 px-4 py-8 text-white xl:gap-28"
      style={{
        backgroundColor: '#0a0f1a',
        backgroundImage:
          'radial-gradient(circle at 18% 12%, rgba(42,120,214,0.28), transparent 45%), radial-gradient(circle at 85% 88%, rgba(27,175,122,0.20), transparent 42%), radial-gradient(rgba(255,255,255,0.05) 1px, transparent 1px), linear-gradient(140deg, #0a0f1a, #0d1a2e 55%, #0a0f1a)',
        backgroundSize: '100% 100%, 100% 100%, 24px 24px, 100% 100%',
      }}
    >
      {/* en teléfonos y tabletas sobra: allí lo primero es poder entrar */}
      <section aria-label="Qué hace el panel" className="ventana hidden max-w-[33rem] lg:block">
        <Radar />
        <h2 className="mt-8 text-[2.3rem] font-extrabold leading-tight tracking-tight">
          Mira los ataques de tu red en el momento en que pasan
        </h2>
        <ul className="mt-6 space-y-4">
          {VENTAJAS.map(({ icono: Icono, titulo, texto }) => (
            <li key={titulo} className="flex items-start gap-3">
              <span className="grid size-9 shrink-0 place-items-center rounded-[10px] bg-white/10 text-[#7db4f5]">
                <Icono className="size-[18px]" aria-hidden="true" />
              </span>
              <span className="text-sm leading-snug text-slate-300">
                <b className="block text-white">{titulo}</b>
                {texto}
              </span>
            </li>
          ))}
        </ul>
      </section>

      <div className="ventana w-[25.7rem] max-w-full">
        <div className="mb-5 flex justify-center">
          <img
            src={`${import.meta.env.BASE_URL}logo.png`}
            alt="IDS MAAT"
            width={300}
            height={218}
            className="h-auto w-[132px] select-none object-contain max-sm:w-[104px] [@media(max-height:620px)]:w-[84px]"
          />
        </div>

        <div className="rounded-[18px] border border-line bg-surface p-[26px_30px] max-sm:p-5 text-ink shadow-[0_30px_70px_rgba(0,0,0,0.5)]">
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
              key={error}
              role="alert"
              className="sacude mb-4 rounded-[9px] border border-[#f3c4c4] bg-[#fbeaea] px-3 py-2 text-xs font-medium text-[#c0392b] dark:border-bad/30 dark:bg-bad-soft dark:text-bad"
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
                autoFocus={!tactil}
                autoCapitalize="none"
                autoCorrect="off"
                spellCheck={false}
                enterKeyHint="next"
                required
                value={usuario}
                onChange={(e) => setUsuario(e.target.value)}
                className="h-11 w-full rounded-[8px] border border-[#d3d8de] bg-surface px-3 text-sm text-ink transition-shadow focus:border-brand focus:outline-none focus:ring-3 focus:ring-brand/20 dark:border-line"
              />
            </div>

            <div className="space-y-1.5">
              <label htmlFor="login-clave" className="block text-xs font-semibold text-ink-2">
                Clave
              </label>
              <div className="relative">
              <input
                ref={claveRef}
                id="login-clave"
                enterKeyHint="go"
                aria-describedby={mayusculas ? 'login-mayusculas' : undefined}
                onKeyUp={(e) => setMayusculas(e.getModifierState('CapsLock'))}
                name="clave"
                type={verClave ? 'text' : 'password'}
                autoComplete="current-password"
                required
                value={clave}
                onChange={(e) => setClave(e.target.value)}
                className="h-11 w-full rounded-[8px] border border-[#d3d8de] bg-surface pl-3 pr-11 text-sm text-ink transition-shadow focus:border-brand focus:outline-none focus:ring-3 focus:ring-brand/20 dark:border-line"
              />
              <button
                type="button"
                onClick={() => setVerClave((v) => !v)}
                aria-label={verClave ? 'Ocultar lo escrito' : 'Mostrar lo escrito'}
                className="toque absolute right-1.5 top-1.5 grid size-8 cursor-pointer place-items-center rounded-[7px] text-ink-3 hover:text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50"
              >
                {verClave ? <EyeOff className="size-4" aria-hidden="true" /> : <Eye className="size-4" aria-hidden="true" />}
              </button>
              </div>
              {mayusculas && (
                <p id="login-mayusculas" role="status" className="text-xs font-medium text-warn">
                  Tienes puestas las mayúsculas.
                </p>
              )}
            </div>

            <Boton
              type="submit"
              disabled={enviando}
              className="h-11 w-full bg-gradient-to-b from-[#2a78d6] to-[#1f65bd] text-sm font-semibold text-white hover:from-[#246cc2] hover:to-[#1a56a3]"
            >
              {enviando && <Loader2 className="animate-spin" aria-hidden="true" />}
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
