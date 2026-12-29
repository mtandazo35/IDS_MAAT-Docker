import * as React from 'react'
import * as DropdownMenu from '@radix-ui/react-dropdown-menu'
import { useQuery } from '@tanstack/react-query'
import {
  Activity,
  BookOpen,
  ChevronDown,
  Download,
  FileBarChart2,
  FilterX,
  History,
  KeyRound,
  ListFilter,
  LogOut,
  Moon,
  Network,
  Radio,
  ScrollText,
  Search,
  Server,
  Settings,
  ShieldAlert,
  Sun,
  TrendingUp,
  User,
  type LucideIcon,
} from 'lucide-react'
import { Link, NavLink, useLocation, useNavigate } from 'react-router-dom'
import { obtenerActualizacion } from '../../api/ajustes'
import { type AvisoSuscripcion } from '../../api/sesion'
import { useSesion } from '../../contexto/SesionContexto'
import { aplicarTema, leerTema } from '../../lib/tema'
import { cn } from '../../lib/utils'
import { Boton } from './Boton'
import { Chip } from './Chip'
import { Confirmar } from './Confirmar'
import { Punto, type TonoPunto } from './Punto'

export interface SeccionNav {
  ruta: string
  texto: string
  icono: LucideIcon
  permiso?: string | string[]
  sinSelectorPunto?: boolean
}

export const SECCIONES_NAV: SeccionNav[] = [
  { ruta: '/', texto: 'En vivo', icono: Activity, permiso: 'resumen.ver' },
  { ruta: '/top', texto: 'Top orígenes', icono: TrendingUp, permiso: 'resumen.ver' },
  { ruta: '/detalle', texto: 'Detalle', icono: ListFilter, permiso: 'resumen.ver' },
  { ruta: '/cuarentena', texto: 'Cuarentena', icono: ShieldAlert, permiso: 'cuarentena.ver' },
  {
    ruta: '/reputacion',
    texto: 'Consultar IP',
    icono: Search,
    permiso: ['reputacion.consultar', 'reputacion.ver'],
  },
  { ruta: '/historico', texto: 'Histórico', icono: History, permiso: 'resumen.historico' },
  { ruta: '/conducta', texto: 'Reporte', icono: FileBarChart2, permiso: 'resumen.conducta' },
  { ruta: '/eventos', texto: 'Eventos', icono: Radio, permiso: 'resumen.eventos' },
  {
    ruta: '/exclusiones',
    texto: 'Exclusiones',
    icono: FilterX,
    permiso: 'ajustes.exclusiones',
    sinSelectorPunto: true,
  },
  { ruta: '/puntos', texto: 'Puntos', icono: Network, permiso: 'puntos.ver', sinSelectorPunto: true },
  { ruta: '/dns', texto: 'DNS', icono: Server, permiso: 'dns.ver' },
  {
    ruta: '/registro',
    texto: 'Registro',
    icono: ScrollText,
    permiso: 'ajustes.bitacora',
    sinSelectorPunto: true,
  },
  {
    ruta: '/ajustes',
    texto: 'Ajustes',
    icono: Settings,
    permiso: [
      'admin',
      'usuarios.ver',
      'usuarios.editar',
      'ajustes.empresa',
      'ajustes.mikrotik',
      'ajustes.publicas',
      'ajustes.feeds',
      'ajustes.telegram',
      'ajustes.dns',
      'ajustes.dnsids',
      'ajustes.confianza',
      'ajustes.ventana',
      'ajustes.reglas',
      'ajustes.actualizar',
    ],
    sinSelectorPunto: true,
  },
  { ruta: '/documentacion', texto: 'Documentación', icono: BookOpen, sinSelectorPunto: true },
]

// Textos que solo se ven con el menú desplegado. Plegado quedan `invisible` (ocultos de verdad, no solo
// transparentes o recortados por la franja); `visibility` entra en la transición para que al plegar se
// oculten al terminar el fundido y al desplegar se muestren desde el principio.
const soloDesplegada =
  'md:invisible md:-translate-x-1 md:opacity-0 md:transition-[opacity,transform,visibility] md:duration-200 md:ease-out md:group-hover/barra:visible md:group-hover/barra:translate-x-0 md:group-hover/barra:opacity-100 md:group-hover/barra:delay-150 md:group-has-[:focus-visible]/barra:visible md:group-has-[:focus-visible]/barra:translate-x-0 md:group-has-[:focus-visible]/barra:opacity-100 motion-reduce:transition-none'

// Logo: en la franja plegada, el favicon (cuadrado); con el menú desplegado y en el teléfono, el logo completo
// (300×218, ancho), que en 28 px de franja quedaba diminuto.
const soloFranja =
  'hidden md:block md:group-hover/barra:hidden md:group-has-[:focus-visible]/barra:hidden'
const sinFranja = 'md:hidden md:group-hover/barra:block md:group-has-[:focus-visible]/barra:block'

function formatearCuentaAtras(segundos: number): string {
  const h = Math.floor(segundos / 3600)
  const m = Math.floor((segundos % 3600) / 60)
  const s = segundos % 60
  return `${String(h).padStart(2, '0')}:${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`
}

function inicialesDe(nombre: string): string {
  const partes = nombre.trim().split(/\s+/).filter(Boolean)
  if (partes.length === 0) return 'U'
  if (partes.length === 1) return partes[0].slice(0, 2).toUpperCase()
  return (partes[0][0] + partes[partes.length - 1][0]).toUpperCase()
}

function SelectorPunto() {
  const { sesion, nodoActivo, setNodoActivo, puede } = useSesion()
  if (!sesion || sesion.sin_puntos) return null

  if (sesion.puntos.length === 1 && !sesion.puede_todos) {
    const unico = sesion.puntos[0]
    return (
      <Chip variante="nodo" title={`Punto activo: ${unico.nombre}`} className="min-w-0 max-w-[9rem] sm:max-w-[16rem]">
        <Punto tono={unico.salud ?? 'ok'} />
        <span className="truncate">{unico.nombre}</span>
      </Chip>
    )
  }

  const puntoActual = sesion.puntos.find((p) => p.id === nodoActivo)
  const tono: TonoPunto =
    nodoActivo === '_todos' ? 'brand' : (puntoActual?.salud ?? 'ok')
  const etiquetaTodos = puede('resumen.todos')
    ? 'Todos los puntos (acumulado)'
    : 'Todos mis puntos'
  // el texto entero del elegido, en el title: en el teléfono el selector se corta con «…»
  const textoSeleccionado =
    nodoActivo === '_todos' ? etiquetaTodos : puntoActual ? `${puntoActual.nombre} (${puntoActual.id})` : undefined

  return (
    <div className="flex min-w-0 items-center gap-2 rounded-[9px] border border-line bg-surface px-2.5 py-1">
      <Punto tono={tono} />
      <select
        aria-label="Seleccionar punto"
        title={textoSeleccionado}
        value={nodoActivo}
        onChange={(e) => setNodoActivo(e.target.value)}
        className="h-7 w-full min-w-0 max-w-[9rem] cursor-pointer truncate bg-transparent text-sm font-medium text-ink focus:outline-none sm:max-w-[16rem]"
      >
        {sesion.puede_todos && <option value="_todos">{etiquetaTodos}</option>}
        {sesion.puntos.map((p) => (
          <option key={p.id} value={p.id}>
            {p.nombre} ({p.id})
          </option>
        ))}
      </select>
    </div>
  )
}

function MenuUsuario() {
  const { sesion, segundosRestantes, salir, puede } = useSesion()
  const navigate = useNavigate()
  const [fotoError, setFotoError] = React.useState(false)
  const [confirmarSalida, setConfirmarSalida] = React.useState(false)
  const [saliendo, setSaliendo] = React.useState(false)
  // el aviso de versión nueva, como la notificación de una app: solo al administrador
  const esAdmin = sesion?.rol === 'admin' && puede('ajustes.actualizar')
  const actualizacion = useQuery({
    queryKey: ['aviso-actualizacion'],
    queryFn: () => obtenerActualizacion(),
    enabled: esAdmin,
    refetchInterval: (q) => (q.state.data?.avance?.estado === 'en_curso' ? 10_000 : 300_000),
    refetchIntervalInBackground: false,
    retry: false,
  })

  if (!sesion) return null

  const nombre = sesion.nombre || sesion.usuario
  const iniciales = inicialesDe(nombre)
  const busqueda = esAdmin ? actualizacion.data?.busqueda : undefined
  const actualizando = esAdmin && actualizacion.data?.avance?.estado === 'en_curso'
  const disponible = Boolean(busqueda?.disponible && busqueda.objetivo)
  const nCambios = Number(busqueda?.n ?? 0)

  const confirmarCerrarSesion = async () => {
    setSaliendo(true)
    await salir()
    setSaliendo(false)
    setConfirmarSalida(false)
  }

  return (
    <>
    <DropdownMenu.Root modal={false}>
      <DropdownMenu.Trigger asChild>
        <button
          type="button"
          aria-label="Menú de usuario"
          className="flex h-9 cursor-pointer items-center gap-2 rounded-[9px] border border-line bg-surface px-2 text-sm font-medium text-ink transition-colors hover:bg-surface-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50"
        >
          <span className="relative">
            {!fotoError ? (
              <img
                src="/api/v1/yo/foto"
                alt=""
                onError={() => setFotoError(true)}
                className="size-6 rounded-full object-cover"
              />
            ) : (
              <span className="flex size-6 items-center justify-center rounded-full bg-brand-soft text-[11px] font-bold text-brand-ink">
                {iniciales}
              </span>
            )}
            {(disponible || actualizando) && (
              <span className="absolute -right-0.5 -top-0.5" title="Actualización disponible">
                <Punto tono="warn" late />
                <span className="sr-only">Actualización disponible</span>
              </span>
            )}
          </span>
          <span className="hidden max-w-[8rem] truncate sm:inline">{nombre}</span>
          <ChevronDown className="size-3.5 text-ink-3" aria-hidden="true" />
        </button>
      </DropdownMenu.Trigger>
      <DropdownMenu.Portal>
        <DropdownMenu.Content
          align="end"
          sideOffset={6}
          className="z-[60] min-w-[14rem] rounded-[12px] border border-line bg-surface p-1.5 text-sm text-ink shadow-[var(--ids-shadow-2)]"
        >
          <div className="border-b border-line-2 px-2.5 py-2">
            <p className="truncate font-semibold text-ink">{nombre}</p>
            <p className="truncate font-mono text-[11px] text-ink-3" title="Usuario con el que entras">
              {sesion.usuario}
            </p>
            <div className="mt-0.5 flex items-center justify-between gap-2 text-xs text-ink-2">
              <span className="capitalize">{sesion.rol}</span>
              <span
                className="font-mono text-[11px] text-ink-3"
                title="Tiempo restante de la sesión"
              >
                {formatearCuentaAtras(segundosRestantes)}
              </span>
            </div>
          </div>
          {(disponible || actualizando) && (
            <DropdownMenu.Item
              onSelect={() => navigate('/ajustes/actualizar')}
              className="mt-1 flex cursor-pointer select-none items-start gap-2 rounded-[8px] bg-warn-soft px-2.5 py-1.5 text-ink outline-none data-[highlighted]:bg-surface-2"
            >
              <Download className="mt-0.5 size-4 text-warn" aria-hidden="true" />
              <span className="flex flex-col">
                <b className="text-sm">{actualizando ? 'Actualizando el panel…' : 'Actualización disponible'}</b>
                <small className="text-xs text-ink-2">
                  {actualizando
                    ? 'Pulsa para ver el avance.'
                    : `${nCambios > 0 ? `${nCambios} cambio(s) nuevo(s)` : 'Hay una versión nueva'}: pulsa para ver las mejoras.`}
                </small>
              </span>
            </DropdownMenu.Item>
          )}
          <DropdownMenu.Item
            onSelect={() => navigate('/ajustes/perfil')}
            className="mt-1 flex cursor-pointer select-none items-center gap-2 rounded-[8px] px-2.5 py-1.5 text-ink outline-none data-[highlighted]:bg-surface-2"
          >
            <User className="size-4 text-ink-2" aria-hidden="true" />
            Mi cuenta
          </DropdownMenu.Item>
          <DropdownMenu.Item
            onSelect={() => navigate('/ajustes/perfil')}
            className="flex cursor-pointer select-none items-center gap-2 rounded-[8px] px-2.5 py-1.5 text-ink outline-none data-[highlighted]:bg-surface-2"
          >
            <KeyRound className="size-4 text-ink-2" aria-hidden="true" />
            Cambiar contraseña
          </DropdownMenu.Item>
          <DropdownMenu.Separator className="my-1 h-px bg-line-2" />
          <DropdownMenu.Item
            onSelect={() => setConfirmarSalida(true)}
            className="flex cursor-pointer select-none items-center gap-2 rounded-[8px] px-2.5 py-1.5 text-bad outline-none data-[highlighted]:bg-bad-soft"
          >
            <LogOut className="size-4" aria-hidden="true" />
            Cerrar sesión
          </DropdownMenu.Item>
        </DropdownMenu.Content>
      </DropdownMenu.Portal>
    </DropdownMenu.Root>
    <Confirmar
      abierto={confirmarSalida}
      onCerrar={() => setConfirmarSalida(false)}
      onConfirmar={confirmarCerrarSesion}
      titulo="Cerrar sesión"
      mensaje="¿Seguro que deseas cerrar la sesión actual?"
      textoConfirmar="Cerrar sesión"
      peligro
      ocupado={saliendo}
    />
    </>
  )
}

export interface PropsMarco {
  children: React.ReactNode
}

function BandaSuscripcion({ aviso }: { aviso: AvisoSuscripcion }) {
  const dias = `${aviso.dias} día${aviso.dias === 1 ? '' : 's'}`
  const texto =
    aviso.estado === 'por-vencer'
      ? aviso.dias === 0
        ? 'La suscripción vence hoy.'
        : `La suscripción vence en ${dias}.`
      : aviso.estado === 'gracia'
        ? `La suscripción venció. Quedan ${dias} de gracia.`
        : aviso.estado === 'vencida'
          ? 'La suscripción está vencida: no se pueden agregar puntos ni actualizar. La protección sigue activa.'
          : 'Este servidor no tiene una licencia válida: no se pueden agregar puntos ni actualizar.'
  const tono = aviso.estado === 'por-vencer' || aviso.estado === 'gracia' ? 'bg-warn-soft text-warn' : 'bg-bad-soft text-bad'
  return (
    <div role="status" className={`mb-4 rounded-[10px] px-3.5 py-2.5 text-xs font-medium ${tono}`}>
      {texto}{' '}
      <Link to="/ajustes/suscripcion" className="font-bold underline">
        Ver la suscripción
      </Link>
    </div>
  )
}

/** Estructura principal del panel: menú lateral desplegable, cabecera y área de contenido. */
export function Marco({ children }: PropsMarco) {
  const { sesion, puede } = useSesion()
  const { pathname } = useLocation()
  const [oscuro, setOscuro] = React.useState(() => leerTema() === 'dark')
  const [logoError, setLogoError] = React.useState(false)

  const seccionesVisibles = React.useMemo(
    () =>
      SECCIONES_NAV.filter((s) => {
        if (!s.permiso) return true
        if (Array.isArray(s.permiso)) return s.permiso.some((p) => puede(p))
        return puede(s.permiso)
      }),
    [puede],
  )

  const seccionActual = React.useMemo(() => {
    if (pathname === '/') return SECCIONES_NAV[0]
    return (
      SECCIONES_NAV.find((s) => s.ruta !== '/' && pathname.startsWith(s.ruta)) ?? SECCIONES_NAV[0]
    )
  }, [pathname])

  const alternarTema = () => {
    const nuevo = oscuro ? 'light' : 'dark'
    aplicarTema(nuevo)
    setOscuro(nuevo === 'dark')
  }

  return (
    <div className="min-h-screen md:flex">
      <div className="hidden md:block md:w-16 md:shrink-0" aria-hidden="true" />

      <aside
        aria-label="Navegación principal"
        className="group/barra peer/barra border-b border-white/10 bg-[linear-gradient(160deg,#0a1020_0%,#10213d_55%,#0a1020_100%)] text-slate-100 md:fixed md:inset-y-0 md:left-0 md:z-30 md:flex md:w-16 md:flex-col md:overflow-y-auto md:overflow-x-hidden md:border-b-0 md:border-r md:border-white/10 md:transition-[width,box-shadow] md:delay-100 md:duration-300 md:ease-[cubic-bezier(0.22,1,0.36,1)] md:hover:w-[240px] md:hover:delay-150 md:hover:shadow-[12px_0_40px_-8px_rgb(0_0_0/0.55)] md:has-[:focus-visible]:w-[240px] md:has-[:focus-visible]:delay-0 md:has-[:focus-visible]:shadow-[12px_0_40px_-8px_rgb(0_0_0/0.55)] motion-reduce:transition-none"
      >
        <div className="flex items-center gap-3 px-4 max-md:py-3 md:h-[56px] md:shrink-0 md:border-b md:border-white/10 md:px-[18px]">
          <img
            src={`${import.meta.env.BASE_URL}favicon.png`}
            alt="IDS MAAT"
            data-logo="franja"
            className={cn('size-7 shrink-0 object-contain', soloFranja)}
          />
          <img
            src={`${import.meta.env.BASE_URL}logo.png`}
            alt="IDS MAAT"
            data-logo="completo"
            className={cn('h-9 w-auto max-w-none shrink-0 object-contain', sinFranja)}
          />
          <div className={cn('whitespace-nowrap leading-tight', soloDesplegada)}>
            <p className="text-sm font-bold tracking-tight text-white">IDS MAAT</p>
            <p className="text-[11px] text-slate-400">Detección de ataques</p>
          </div>
        </div>

        <nav className="scrollbar-none flex gap-1 overflow-x-auto px-3 pb-2 [mask-image:linear-gradient(to_right,black_88%,transparent_100%)] md:flex-col md:gap-1 md:overflow-visible md:px-2.5 md:py-3 md:[mask-image:none]">
          {seccionesVisibles.map(({ ruta, texto, icono: Icono }) => (
            <NavLink
              key={ruta}
              to={ruta}
              end={ruta === '/'}
              aria-label={texto}
              title={texto}
              className={({ isActive }) =>
                cn(
                  'group relative flex items-center gap-3 whitespace-nowrap rounded-[9px] px-3 py-2 text-sm font-semibold transition-all duration-200 ease-out',
                  'hover:-translate-y-px hover:bg-[#2a78d6] hover:text-white active:scale-[0.99] motion-reduce:transition-none motion-reduce:hover:transform-none',
                  isActive
                    ? 'bg-[#2a78d6]/25 text-[#7ab5ff] ring-1 ring-[#3a8af0]/40'
                    : 'text-slate-300',
                )
              }
            >
              <Icono className="size-4 shrink-0" aria-hidden="true" />
              <span className={soloDesplegada}>{texto}</span>
            </NavLink>
          ))}
        </nav>

        {sesion?.version && (
          <div className={cn('mt-auto hidden w-[240px] border-t border-white/10 px-4 py-3 text-xs text-slate-400 md:block', soloDesplegada)}>
            <p>Versión {sesion.version}</p>
          </div>
        )}
      </aside>

      <div
        aria-hidden="true"
        className="pointer-events-none fixed inset-0 z-[25] hidden bg-black/25 opacity-0 backdrop-blur-0 transition-[opacity,backdrop-filter] delay-100 duration-300 ease-[cubic-bezier(0.22,1,0.36,1)] dark:bg-black/50 md:block md:peer-hover/barra:opacity-100 md:peer-hover/barra:backdrop-blur-[2px] md:peer-hover/barra:delay-150 md:peer-has-[:focus-visible]/barra:opacity-100 md:peer-has-[:focus-visible]/barra:backdrop-blur-[2px] md:peer-has-[:focus-visible]/barra:delay-0 motion-reduce:transition-none"
      />

      <div className="min-w-0 flex-1">
        <header className="sticky top-0 z-20 flex min-h-[56px] items-center gap-2 border-b border-line bg-surface/95 px-3 py-2 backdrop-blur-sm sm:gap-3 sm:px-4 md:px-6">
          <div className="flex min-w-0 items-center gap-3">
            <h1 className="truncate text-base font-bold tracking-tight text-ink sm:text-lg">
              {seccionActual.texto}
            </h1>
            {sesion?.empresa && (sesion.empresa.tiene_logo || sesion.empresa.nombre) && (
              <div className="hidden items-center gap-2 border-l border-line pl-3 lg:flex">
                {sesion.empresa.tiene_logo && !logoError && (
                  <img
                    src="/api/v1/empresa/logo"
                    alt={sesion.empresa.nombre || 'Logo de la empresa'}
                    onError={() => setLogoError(true)}
                    className="h-6 max-w-[100px] object-contain"
                  />
                )}
                {sesion.empresa.nombre && (
                  <span className="max-w-[12rem] truncate text-xs font-semibold text-ink-2">
                    {sesion.empresa.nombre}
                  </span>
                )}
              </div>
            )}
          </div>

          <div className="ml-auto flex shrink-0 items-center gap-1.5 sm:gap-2">
            {!seccionActual.sinSelectorPunto && <SelectorPunto />}
            <Boton
              variante="fantasma"
              tamano="icono"
              onClick={alternarTema}
              aria-label={oscuro ? 'Cambiar a tema claro' : 'Cambiar a tema oscuro'}
              title={oscuro ? 'Cambiar a tema claro' : 'Cambiar a tema oscuro'}
            >
              {oscuro ? <Sun className="size-4" /> : <Moon className="size-4" />}
            </Boton>
            <MenuUsuario />
          </div>
        </header>

        <main className="mx-auto w-full max-w-[1600px] p-4 md:p-6">
          {sesion?.suscripcion && <BandaSuscripcion aviso={sesion.suscripcion} />}
          {children}
        </main>
        {/* el enlace a DB-IP lo exige su licencia (CC-BY-4.0) donde se usen sus países */}
        <footer className="px-4 pb-4 text-center text-[11px] text-ink-3">
          <a href="https://db-ip.com" target="_blank" rel="noreferrer" className="hover:underline">
            IP Geolocation by DB-IP
          </a>
          {' · '}
          <a
            href={`${import.meta.env.BASE_URL}avisos-terceros.txt`}
            target="_blank"
            rel="noreferrer"
            className="hover:underline"
          >
            Avisos de terceros
          </a>
        </footer>
      </div>
    </div>
  )
}
