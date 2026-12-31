import * as React from 'react'
import * as DropdownMenu from '@radix-ui/react-dropdown-menu'
import { useIsFetching, useQuery } from '@tanstack/react-query'
import {
  Activity,
  BookOpen,
  ChevronDown,
  Crosshair,
  Download,
  FileBarChart2,
  FilterX,
  History,
  KeyRound,
  ListFilter,
  LogOut,
  Menu,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  Network,
  Radio,
  ScrollText,
  Search,
  Server,
  Settings,
  ShieldAlert,
  Sparkles,
  Sun,
  TrendingUp,
  User,
  X,
  type LucideIcon,
} from 'lucide-react'
import { Link, NavLink, useLocation, useNavigate } from 'react-router-dom'
import { obtenerActualizacion } from '../../api/ajustes'
import { type AvisoSuscripcion } from '../../api/sesion'
import { useSegundosRestantes, useSesion } from '../../contexto/SesionContexto'
import { hayMovimiento, ponerAnimaciones, useAnimacionesPuestas } from '../../lib/movimiento'
import { aplicarTema, leerTema } from '../../lib/tema'
import { cn } from '../../lib/utils'
import { precargar } from '../../rutas/pantallas'
import { Boton } from './Boton'
import { Chip } from './Chip'
import { Confirmar } from './Confirmar'
import { Punto, type TonoPunto } from './Punto'

export type GrupoNav = 'Vigilancia' | 'Respuesta' | 'Informes' | 'Sistema'

const GRUPOS_NAV: GrupoNav[] = ['Vigilancia', 'Respuesta', 'Informes', 'Sistema']

export interface SeccionNav {
  ruta: string
  grupo: GrupoNav
  texto: string
  icono: LucideIcon
  permiso?: string | string[]
  sinSelectorPunto?: boolean
}

export const SECCIONES_NAV: SeccionNav[] = [
  { ruta: '/', grupo: 'Vigilancia', texto: 'En vivo', icono: Activity, permiso: 'resumen.ver' },
  { ruta: '/ataques', grupo: 'Vigilancia', texto: 'Ataques', icono: Crosshair, permiso: 'resumen.ver' },
  { ruta: '/top', grupo: 'Vigilancia', texto: 'Top orígenes', icono: TrendingUp, permiso: 'resumen.ver' },
  { ruta: '/detalle', grupo: 'Vigilancia', texto: 'Detalle', icono: ListFilter, permiso: 'resumen.ver' },
  { ruta: '/cuarentena', grupo: 'Respuesta', texto: 'Cuarentena', icono: ShieldAlert, permiso: 'cuarentena.ver' },
  {
    ruta: '/reputacion',
    grupo: 'Respuesta',
    texto: 'Consultar IP',
    icono: Search,
    permiso: ['reputacion.consultar', 'reputacion.ver'],
  },
  { ruta: '/historico', grupo: 'Informes', texto: 'Histórico', icono: History, permiso: 'resumen.historico' },
  { ruta: '/conducta', grupo: 'Informes', texto: 'Reporte', icono: FileBarChart2, permiso: 'resumen.conducta' },
  { ruta: '/eventos', grupo: 'Vigilancia', texto: 'Eventos', icono: Radio, permiso: 'resumen.eventos' },
  {
    ruta: '/exclusiones',
    grupo: 'Respuesta',
    texto: 'Exclusiones',
    icono: FilterX,
    permiso: 'ajustes.exclusiones',
    sinSelectorPunto: true,
  },
  { ruta: '/puntos', grupo: 'Sistema', texto: 'Puntos', icono: Network, permiso: 'puntos.ver', sinSelectorPunto: true },
  { ruta: '/dns', grupo: 'Vigilancia', texto: 'DNS', icono: Server, permiso: 'dns.ver' },
  {
    ruta: '/registro',
    grupo: 'Sistema',
    texto: 'Registro',
    icono: ScrollText,
    permiso: 'ajustes.bitacora',
    sinSelectorPunto: true,
  },
  {
    ruta: '/ajustes',
    grupo: 'Sistema',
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
  { ruta: '/documentacion', grupo: 'Sistema', texto: 'Documentación', icono: BookOpen, sinSelectorPunto: true },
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

// Con el menú fijado (pantallas de 1280 px o más) los nombres se ven siempre; más estrecho, vale lo de arriba.
const textoFijo = 'xl:visible xl:translate-x-0 xl:opacity-100'

const CLAVE_MENU = 'ids-menu-fijo'

function leerMenuFijo(): boolean {
  try {
    return localStorage.getItem(CLAVE_MENU) === '1'
  } catch {
    return false
  }
}

function formatearCuentaAtras(segundos: number): string {
  const h = Math.floor(segundos / 3600)
  const m = Math.floor((segundos % 3600) / 60)
  const s = segundos % 60
  return `${String(h).padStart(2, '0')}:${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`
}

function CuentaAtras() {
  return <>{formatearCuentaAtras(useSegundosRestantes())}</>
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
  const { sesion, salir, puede } = useSesion()
  const navigate = useNavigate()
  const [fotoError, setFotoError] = React.useState(false)
  const [confirmarSalida, setConfirmarSalida] = React.useState(false)
  const [saliendo, setSaliendo] = React.useState(false)
  const animaciones = useAnimacionesPuestas()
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
                <CuentaAtras />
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
                    : `${busqueda?.area ? `${busqueda.area} · ` : ''}${nCambios > 0 ? `${nCambios} cambio(s) nuevo(s)` : 'Hay una versión nueva'}: pulsa para ver las mejoras.`}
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
          <DropdownMenu.CheckboxItem
            checked={animaciones}
            onCheckedChange={ponerAnimaciones}
            onSelect={(e) => e.preventDefault()}
            title="Quítalas si este equipo va lento. Se recuerda en este navegador."
            className="flex cursor-pointer select-none items-center gap-2 rounded-[8px] px-2.5 py-1.5 text-ink outline-none data-[highlighted]:bg-surface-2"
          >
            <Sparkles className="size-4 text-ink-2" aria-hidden="true" />
            Animaciones
            <span className="ml-auto text-xs font-semibold text-ink-2">{animaciones ? 'Sí' : 'No'}</span>
          </DropdownMenu.CheckboxItem>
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
  const [menuFijo, setMenuFijo] = React.useState(leerMenuFijo)
  // el cajón del teléfono guarda la dirección en la que se abrió: al ir a otra sección se cierra solo
  const [menuMovilEn, setMenuMovilEn] = React.useState<string | null>(null)
  const menuMovil = menuMovilEn === pathname
  // solo la primera carga: los refrescos automáticos no encienden la franja
  const cargandoDatos = useIsFetching({ predicate: (q) => q.state.status === 'pending' }) > 0
  const botonMenu = React.useRef<HTMLButtonElement>(null)
  const cerrarMenu = React.useRef<HTMLButtonElement>(null)

  React.useEffect(() => {
    if (!menuMovil) return
    const boton = botonMenu.current
    cerrarMenu.current?.focus()
    const alPulsar = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setMenuMovilEn(null)
    }
    document.addEventListener('keydown', alPulsar)
    return () => {
      document.removeEventListener('keydown', alPulsar)
      boton?.focus()
    }
  }, [menuMovil])

  const alternarMenuFijo = () => {
    const nuevo = !menuFijo
    setMenuFijo(nuevo)
    try {
      localStorage.setItem(CLAVE_MENU, nuevo ? '1' : '0')
    } catch {
      // Sin almacenamiento disponible: vale hasta recargar.
    }
  }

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

  React.useEffect(() => {
    document.title = `${seccionActual.texto} · IDS MAAT`
  }, [seccionActual])

  const alternarTema = () => {
    const nuevo = oscuro ? 'light' : 'dark'
    // los dos temas se funden en vez de saltar, donde el navegador sabe hacerlo
    if (document.startViewTransition && hayMovimiento()) document.startViewTransition(() => aplicarTema(nuevo))
    else aplicarTema(nuevo)
    setOscuro(nuevo === 'dark')
  }

  return (
    <div className="min-h-screen md:flex">
      {/* con el teclado, para no recorrer todo el menú en cada pantalla */}
      <a
        href="#contenido"
        className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-3 focus:z-[70] focus:rounded-[9px] focus:bg-brand focus:px-4 focus:py-2 focus:text-sm focus:font-semibold focus:text-white"
      >
        Saltar al contenido
      </a>
      <div className={cn('hidden md:block md:w-16 md:shrink-0', menuFijo && 'xl:w-[calc(208rem/14)]')} aria-hidden="true" />

      {menuMovil && (
        <div aria-hidden="true" onClick={() => setMenuMovilEn(null)} className="fixed inset-0 z-40 bg-black/50 md:hidden" />
      )}

      <aside
        aria-label="Navegación principal"
        className={cn(
          'group/barra peer/barra max-md:fixed max-md:inset-y-0 max-md:left-0 max-md:z-50 max-md:flex max-md:w-[270px] max-md:flex-col max-md:overflow-y-auto max-md:transition-[transform,visibility] max-md:duration-200',
          !menuMovil && 'max-md:invisible max-md:-translate-x-full',
          menuFijo &&
            'xl:w-[calc(208rem/14)] xl:hover:w-[calc(208rem/14)] xl:has-[:focus-visible]:w-[calc(208rem/14)] xl:hover:shadow-none xl:has-[:focus-visible]:shadow-none',
          'scrollbar-none bg-[linear-gradient(160deg,#0a1020_0%,#10213d_55%,#0a1020_100%)] text-slate-100 md:fixed md:inset-y-0 md:left-0 md:z-30 md:flex md:w-16 md:flex-col md:overflow-y-auto md:overflow-x-hidden md:border-r md:border-white/10 md:transition-[width,box-shadow] md:delay-100 md:duration-300 md:ease-[cubic-bezier(0.22,1,0.36,1)] md:hover:w-[calc(240rem/14)] md:hover:delay-150 md:hover:shadow-[12px_0_40px_-8px_rgb(0_0_0/0.55)] md:has-[:focus-visible]:w-[calc(240rem/14)] md:has-[:focus-visible]:delay-0 md:has-[:focus-visible]:shadow-[12px_0_40px_-8px_rgb(0_0_0/0.55)] motion-reduce:transition-none',
        )}
      >
        <div className="flex items-center gap-3 px-4 max-md:py-3 md:h-[4rem] md:shrink-0 md:border-b md:border-white/10 md:px-[18px]">
          <img
            src={`${import.meta.env.BASE_URL}favicon.png`}
            alt="IDS MAAT"
            data-logo="franja"
            className={cn('size-7 shrink-0 object-contain', soloFranja, menuFijo && 'xl:hidden')}
          />
          <img
            src={`${import.meta.env.BASE_URL}logo.png`}
            alt="IDS MAAT"
            data-logo="completo"
            className={cn('h-9 w-auto max-w-none shrink-0 object-contain', sinFranja, menuFijo && 'xl:block')}
          />
          <div className={cn('whitespace-nowrap leading-tight', soloDesplegada, menuFijo && textoFijo)}>
            <p className="text-sm font-bold tracking-tight text-white">IDS MAAT</p>
            <p className="text-[11px] text-slate-400">Detección de ataques</p>
          </div>
          <button
            ref={cerrarMenu}
            type="button"
            onClick={() => setMenuMovilEn(null)}
            aria-label="Cerrar el menú"
            className="ml-auto grid size-10 shrink-0 cursor-pointer place-items-center rounded-[9px] text-slate-300 hover:bg-white/10 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-white/60 md:hidden"
          >
            <X className="size-5" aria-hidden="true" />
          </button>
        </div>

        <nav className="flex flex-col gap-1 px-2.5 py-2 md:pb-3">
          {GRUPOS_NAV.map((grupo) => {
            const secciones = seccionesVisibles.filter((s) => s.grupo === grupo)
            if (secciones.length === 0) return null
            return (
              <div key={grupo} role="group" aria-label={grupo} className="flex flex-col gap-0.5">
                <p
                  aria-hidden="true"
                  className={cn(
                    'whitespace-nowrap px-3 pb-0.5 pt-2 text-[11px] font-semibold text-slate-400',
                    soloDesplegada,
                    menuFijo && textoFijo,
                  )}
                >
                  {grupo}
                </p>
                {secciones.map(({ ruta, texto, icono: Icono }) => (
                  <NavLink
                    key={ruta}
                    to={ruta}
                    end={ruta === '/'}
                    onClick={() => setMenuMovilEn(null)}
                    onMouseEnter={() => precargar(ruta)}
                    onFocus={() => precargar(ruta)}
                    aria-label={texto}
                    title={texto}
                    className={({ isActive }) =>
                      cn(
                        'group relative flex items-center gap-3 whitespace-nowrap rounded-[9px] px-3 py-2 text-sm font-semibold transition-all duration-200 ease-out max-md:py-2.5',
                        'hover:-translate-y-px hover:bg-[#2a78d6] hover:text-white active:scale-[0.99] motion-reduce:transition-none motion-reduce:hover:transform-none',
                        'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-white/60',
                        isActive ? 'bg-[#2a78d6]/25 text-[#7ab5ff] ring-1 ring-[#3a8af0]/40' : 'text-slate-300',
                      )
                    }
                  >
                    <Icono className="size-4 shrink-0" aria-hidden="true" />
                    <span className={cn(soloDesplegada, menuFijo && textoFijo)}>{texto}</span>
                  </NavLink>
                ))}
              </div>
            )
          })}
        </nav>

        <button
          type="button"
          onClick={alternarMenuFijo}
          aria-pressed={menuFijo}
          title={menuFijo ? 'Contraer el menú' : 'Dejar el menú abierto'}
          className="mx-2.5 mt-auto hidden cursor-pointer items-center gap-3 whitespace-nowrap rounded-[9px] px-3 py-2 text-xs font-medium text-slate-400 hover:bg-white/10 hover:text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-white/60 xl:flex"
        >
          {menuFijo ? (
            <PanelLeftClose className="size-4 shrink-0" aria-hidden="true" />
          ) : (
            <PanelLeftOpen className="size-4 shrink-0" aria-hidden="true" />
          )}
          <span className={cn(soloDesplegada, menuFijo && textoFijo)}>
            {menuFijo ? 'Contraer el menú' : 'Dejar el menú abierto'}
          </span>
        </button>
        {sesion?.version && (
          <div className={cn('px-[22px] pb-3 pt-1 text-xs text-slate-400 whitespace-nowrap', soloDesplegada, menuFijo && textoFijo)}>
            <p>Versión {sesion.version}</p>
          </div>
        )}
      </aside>

      <div
        aria-hidden="true"
        className={cn(
          'pointer-events-none fixed inset-0 z-[25] hidden bg-black/25 opacity-0 backdrop-blur-0 transition-[opacity,backdrop-filter] delay-100 duration-300 ease-[cubic-bezier(0.22,1,0.36,1)] dark:bg-black/50 md:block md:peer-hover/barra:opacity-100 md:peer-hover/barra:backdrop-blur-[2px] md:peer-hover/barra:delay-150 md:peer-has-[:focus-visible]/barra:opacity-100 md:peer-has-[:focus-visible]/barra:backdrop-blur-[2px] md:peer-has-[:focus-visible]/barra:delay-0 motion-reduce:transition-none',
          menuFijo && 'xl:hidden',
        )}
      />

      <div className="min-w-0 flex-1" inert={menuMovil}>
        <header className="sticky top-0 z-20 flex min-h-[4rem] items-center gap-2 border-b border-line bg-surface px-3 py-2 sm:gap-3 sm:px-4 md:px-6">
          <div className="flex min-w-0 items-center gap-2 sm:gap-3">
            <button
              ref={botonMenu}
              type="button"
              onClick={() => setMenuMovilEn(pathname)}
              aria-label="Abrir el menú"
              aria-expanded={menuMovil}
              className="-ml-1 grid size-10 shrink-0 cursor-pointer place-items-center rounded-[9px] text-ink-2 hover:bg-surface-2 hover:text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50 md:hidden"
            >
              <Menu className="size-5" aria-hidden="true" />
            </button>
            {/* dónde estás, en pequeño: el título grande lo pone cada pantalla y así no sale dos veces */}
            <p className="hidden shrink-0 text-sm text-ink-3 sm:block">
              {seccionActual.grupo}
              <span aria-hidden="true" className="ml-2 sm:ml-3">
                /
              </span>
            </p>
            <h1 className="truncate text-sm font-semibold text-ink max-sm:sr-only">{seccionActual.texto}</h1>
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
          {cargandoDatos && (
            <div aria-hidden="true" className="absolute inset-x-0 bottom-0 h-0.5 overflow-hidden">
              <div className="franja h-full w-1/4 rounded-full bg-brand" />
            </div>
          )}
        </header>

        <main id="contenido" tabIndex={-1} className="pantalla focus:outline-none mx-auto w-full max-w-[115rem] p-4 md:p-6">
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
