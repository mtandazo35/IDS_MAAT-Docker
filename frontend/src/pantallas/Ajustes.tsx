import * as React from 'react'
import {
  BookOpen,
  Building2,
  ChevronRight,
  Clock,
  Download,
  Globe,
  KeyRound,
  Network,
  Rss,
  ScrollText,
  Send,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  User,
  Users,
  type LucideIcon,
} from 'lucide-react'
import { Link, Navigate, Route, Routes } from 'react-router-dom'
import { AjusteConfianza } from '../componentes/ajustes/AjusteConfianza'
import { AjusteDnsIds } from '../componentes/ajustes/AjusteDnsIds'
import { AjusteTelegram } from '../componentes/ajustes/AjusteTelegram'
import { AjusteDns } from '../componentes/ajustes/AjusteResolutores'
import { AjusteEmpresa } from '../componentes/ajustes/AjusteEmpresa'
import { AjusteFeeds } from '../componentes/ajustes/AjusteFeeds'
import { AjusteIa } from '../componentes/ajustes/AjusteIa'
import { AjusteMikrotik } from '../componentes/ajustes/AjusteMikrotik'
import { AjustePerfil } from '../componentes/ajustes/AjustePerfil'
import { AjusteRoles } from '../componentes/ajustes/AjusteRoles'
import {
  AjusteActualizar,
  AjusteReglas,
  AjusteVentana,
} from '../componentes/ajustes/AjusteSistema'
import { AjusteSuscripcion } from '../componentes/ajustes/AjusteSuscripcion'
import { AjusteUsuarios } from '../componentes/ajustes/AjusteUsuarios'
import { Tarjeta } from '../componentes/ui/Tarjeta'
import { useSesion } from '../contexto/SesionContexto'

type GrupoAjustes = 'Cuenta y acceso' | 'Detección y respuesta' | 'DNS' | 'Sistema'

const GRUPOS_AJUSTES: GrupoAjustes[] = ['Cuenta y acceso', 'Detección y respuesta', 'DNS', 'Sistema']

export interface TarjetaIndiceAjustes {
  id: string
  grupo?: GrupoAjustes
  ruta: string
  titulo: string
  descripcion: string
  icono: LucideIcon
  visible: (puede: (permiso: string) => boolean, puedeTodos: boolean) => boolean
}

const TARJETAS_AJUSTES: readonly TarjetaIndiceAjustes[] = [
  {
    id: 'perfil',
    grupo: 'Cuenta y acceso',
    ruta: '/ajustes/perfil',
    titulo: 'Mi cuenta',
    descripcion: 'Tu foto de perfil y cambio de contraseña',
    icono: User,
    visible: (puede) => puede('sesion'),
  },
  {
    id: 'empresa',
    grupo: 'Cuenta y acceso',
    ruta: '/ajustes/empresa',
    titulo: 'Empresa',
    descripcion: 'Nombre y logo de la empresa en la barra',
    icono: Building2,
    visible: (puede) => puede('ajustes.empresa'),
  },
  {
    id: 'usuarios',
    grupo: 'Cuenta y acceso',
    ruta: '/ajustes/usuarios',
    titulo: 'Usuarios',
    descripcion: 'Altas, edición, rol, puntos y permisos de cada cuenta',
    icono: Users,
    visible: (puede) =>
      puede('usuarios.ver') || puede('usuarios.editar') || puede('usuarios.borrar'),
  },
  {
    id: 'roles',
    grupo: 'Cuenta y acceso',
    ruta: '/ajustes/roles',
    titulo: 'Roles y permisos',
    descripcion: 'Permisos por sección del catálogo para cada rol',
    icono: Shield,
    visible: (puede, puedeTodos) => puede('admin') && puedeTodos,
  },
  {
    id: 'confianza',
    grupo: 'Cuenta y acceso',
    ruta: '/ajustes/confianza',
    titulo: 'IPs de confianza',
    descripcion: 'Desde dónde se puede entrar al panel y bloqueos por fallos',
    icono: ShieldCheck,
    visible: (puede) => puede('ajustes.confianza'),
  },
  {
    id: 'feeds',
    grupo: 'Detección y respuesta',
    ruta: '/ajustes/feeds',
    titulo: 'Feeds y reputación',
    descripcion: 'Claves de abuse.ch y AbuseIPDB, estado y actualización',
    icono: Rss,
    visible: (puede) => puede('ajustes.feeds'),
  },
  {
    id: 'ia',
    grupo: 'Detección y respuesta',
    ruta: '/ajustes/ia',
    titulo: 'IA',
    descripcion: 'Proveedores, dominios bloqueados por la IA y revisar un dominio',
    icono: Sparkles,
    visible: (puede) => puede('ajustes.feeds') || puede('ajustes.dnsids'),
  },
  {
    id: 'dns',
    grupo: 'DNS',
    ruta: '/ajustes/dns',
    titulo: 'DNS resolutores',
    descripcion: 'Servidores DNS conocidos usados por los abonados',
    icono: Globe,
    visible: (puede) => puede('ajustes.dns'),
  },
  {
    id: 'telegram',
    grupo: 'Sistema',
    ruta: '/ajustes/telegram',
    titulo: 'Telegram',
    descripcion: 'Bot, detección de Chat ID, prueba y avisos diarios',
    icono: Send,
    visible: (puede) => puede('ajustes.telegram'),
  },
  {
    id: 'dns-ids',
    grupo: 'DNS',
    ruta: '/ajustes/dns-ids',
    titulo: 'DNS del IDS',
    descripcion: 'Listas RPZ que bloquea el DNS y DNS del IDS por cliente',
    icono: ShieldAlert,
    visible: (puede) => puede('ajustes.dnsids'),
  },
  {
    id: 'mikrotik',
    grupo: 'Detección y respuesta',
    ruta: '/ajustes/mikrotik',
    titulo: 'MikroTik',
    descripcion: 'Políticas, address-lists, reglas RouterOS y descargas .rsc',
    icono: Network,
    visible: (puede) => puede('ajustes.mikrotik'),
  },
  {
    id: 'reglas',
    grupo: 'Detección y respuesta',
    ruta: '/ajustes/reglas',
    titulo: 'Reglas de Suricata',
    descripcion: 'Actualizar ahora la base de firmas ET Open y reglas propias',
    icono: Shield,
    visible: (puede) => puede('ajustes.reglas'),
  },
  {
    id: 'actualizar',
    grupo: 'Sistema',
    ruta: '/ajustes/actualizar',
    titulo: 'Actualizar el panel',
    descripcion: 'Versión instalada, novedades en GitHub y avance en vivo',
    icono: Download,
    visible: (puede) => puede('ajustes.actualizar'),
  },
  {
    id: 'suscripcion',
    grupo: 'Sistema',
    ruta: '/ajustes/suscripcion',
    titulo: 'Suscripción',
    descripcion: 'Licencia de este servidor, puntos incluidos y vencimiento',
    icono: KeyRound,
    visible: (puede) => puede('ajustes.actualizar'),
  },
  {
    id: 'ventana',
    grupo: 'Detección y respuesta',
    ruta: '/ajustes/ventana',
    titulo: 'Ventana',
    descripcion: 'Amplitud temporal del resumen en vivo (30 min a 24 h)',
    icono: Clock,
    visible: (puede) => puede('ajustes.ventana'),
  },
]

const ACCESOS_RELACIONADOS: readonly TarjetaIndiceAjustes[] = [
  {
    id: 'puntos',
    ruta: '/puntos',
    titulo: 'Puntos',
    descripcion: 'Cada MikroTik con su VPN, API y sensor Suricata',
    icono: Network,
    visible: (puede) => puede('puntos.ver'),
  },
  {
    id: 'registro',
    ruta: '/registro',
    titulo: 'Registro',
    descripcion: 'Accesos y auditoría de cambios: quién, qué y cuándo',
    icono: ScrollText,
    visible: (puede) => puede('ajustes.bitacora'),
  },
  {
    id: 'documentacion',
    ruta: '/documentacion',
    titulo: 'Documentación',
    descripcion: 'Guía completa de operación y configuración del panel',
    icono: BookOpen,
    visible: () => true,
  },
]

function IndiceAjustes() {
  const { sesion, puede } = useSesion()
  const puedeTodos = Boolean(sesion?.puede_todos ?? true)

  const tarjetasVisibles = React.useMemo(
    () => TARJETAS_AJUSTES.filter((t) => t.visible(puede, puedeTodos)),
    [puede, puedeTodos],
  )

  const relacionadosVisibles = React.useMemo(
    () => ACCESOS_RELACIONADOS.filter((t) => t.visible(puede, puedeTodos)),
    [puede, puedeTodos],
  )

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-[22px] font-extrabold tracking-tight text-ink">Ajustes</h2>
        <p className="mt-0.5 text-xs text-ink-2">
          Selecciona un apartado para abrir su configuración. Solo se muestran las tarjetas
          habilitadas para tus permisos.
        </p>
      </div>

      <section aria-label="Tarjetas de configuración" className="space-y-6">
        {GRUPOS_AJUSTES.map((grupo) => {
          const tarjetas = tarjetasVisibles.filter((t) => t.grupo === grupo)
          if (tarjetas.length === 0) return null
          return (
            <div key={grupo} role="group" aria-label={grupo} className="space-y-2.5">
              <p className="text-sm font-bold text-ink-2">{grupo}</p>
              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
        {tarjetas.map(({ id, ruta, titulo, descripcion, icono: Icono }) => (
          <Link key={id} to={ruta} className="group block focus:outline-none">
            <Tarjeta className="flex h-full items-start gap-3.5 p-4 transition-all duration-150 group-hover:-translate-y-0.5 group-hover:border-brand group-hover:shadow-[var(--ids-shadow-2)] group-focus-visible:ring-2 group-focus-visible:ring-brand/50">
              <span className="grid size-11 shrink-0 place-items-center rounded-[11px] bg-brand-soft text-brand transition-colors group-hover:bg-brand group-hover:text-white">
                <Icono className="size-5" aria-hidden="true" />
              </span>
              <div className="min-w-0 flex-1">
                <div className="flex items-center justify-between gap-1">
                  <h3 className="truncate text-[15px] font-bold text-ink group-hover:text-brand-ink">
                    {titulo}
                  </h3>
                  <ChevronRight
                    className="size-4 shrink-0 text-ink-3 transition-transform group-hover:translate-x-0.5 group-hover:text-brand"
                    aria-hidden="true"
                  />
                </div>
                <p className="mt-0.5 text-xs leading-snug text-ink-2">{descripcion}</p>
              </div>
            </Tarjeta>
          </Link>
        ))}
              </div>
            </div>
          )
        })}
      </section>

      {relacionadosVisibles.length > 0 && (
        <section aria-label="Apartados relacionados" className="space-y-2.5 pt-2">
          <h3 className="text-sm font-bold text-ink-2">
            Apartados relacionados
          </h3>
          <div className="grid gap-3.5 sm:grid-cols-2 lg:grid-cols-3">
            {relacionadosVisibles.map(({ id, ruta, titulo, descripcion, icono: Icono }) => (
              <Link key={id} to={ruta} className="group block focus:outline-none">
                <Tarjeta className="flex h-full items-start gap-3.5 bg-surface-2/60 p-3.5 transition-all duration-150 group-hover:border-brand group-hover:bg-surface group-focus-visible:ring-2 group-focus-visible:ring-brand/50">
                  <span className="grid size-9 shrink-0 place-items-center rounded-[9px] bg-brand-soft text-brand">
                    <Icono className="size-4" aria-hidden="true" />
                  </span>
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center justify-between gap-1">
                      <span className="truncate text-sm font-bold text-ink">{titulo}</span>
                      <ChevronRight className="size-4 shrink-0 text-ink-3" aria-hidden="true" />
                    </div>
                    <p className="mt-0.5 text-xs leading-snug text-ink-2">{descripcion}</p>
                  </div>
                </Tarjeta>
              </Link>
            ))}
          </div>
        </section>
      )}
    </div>
  )
}

/** Pantalla «Ajustes» (`/ajustes/*`): índice de tarjetas por permiso y sub-rutas independientes. */
export function Ajustes() {
  return (
    <Routes>
      <Route index element={<IndiceAjustes />} />
      <Route path="perfil" element={<AjustePerfil />} />
      <Route path="empresa" element={<AjusteEmpresa />} />
      <Route path="usuarios" element={<AjusteUsuarios />} />
      <Route path="roles" element={<AjusteRoles />} />
      <Route path="confianza" element={<AjusteConfianza />} />
      <Route path="feeds" element={<AjusteFeeds />} />
      <Route path="ia" element={<AjusteIa />} />
      <Route path="dns" element={<AjusteDns />} />
      <Route path="telegram" element={<AjusteTelegram />} />
      <Route path="dns-ids" element={<AjusteDnsIds />} />
      <Route path="mikrotik" element={<AjusteMikrotik />} />
      <Route path="reglas" element={<AjusteReglas />} />
      <Route path="actualizar" element={<AjusteActualizar />} />
      <Route path="suscripcion" element={<AjusteSuscripcion />} />
      <Route path="ventana" element={<AjusteVentana />} />
      <Route path="*" element={<Navigate to="/ajustes" replace />} />
    </Routes>
  )
}
