import * as React from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  AlertTriangle,
  ArrowLeft,
  KeyRound,
  Loader2,
  Play,
  RotateCw,
  Send,
  ShieldOff,
  Square,
  Trash2,
} from 'lucide-react'
import { Link, useLocation, useNavigate, useParams } from 'react-router-dom'
import { ErrorApi } from '../api/cliente'
import {
  accionAtacantesPunto,
  accionServicioPunto,
  accionTelegramPunto,
  actualizarPrefijosPunto,
  AVISOS_PUNTO,
  cambiarRetencionPunto,
  desbanearPunto,
  ESTADOS_PUNTO,
  formatearEdadIso,
  formatearRetencion,
  generarTokenOp,
  obtenerFichaPunto,
  regenerarVpnPunto,
  RETENCION_MAX_DIAS,
  textoRouterOs,
  textoSalud,
  tonoEtapa,
  varianteSalud,
  varianteVpn,
} from '../api/puntos'
import { ModalBajaPunto } from '../componentes/puntos/ModalBajaPunto'
import { ModalOperacion } from '../componentes/puntos/ModalOperacion'
import { SeccionApi } from '../componentes/puntos/SeccionApi'
import { SeccionLogs } from '../componentes/puntos/SeccionLogs'
import { SeccionVpnComandos } from '../componentes/puntos/SeccionVpnComandos'
import { Aviso, type TonoAviso } from '../componentes/ui/Aviso'
import { AvisoSinActualizar } from '../componentes/ui/AvisoSinActualizar'
import { Boton } from '../componentes/ui/Boton'
import { Chip } from '../componentes/ui/Chip'
import { Confirmar } from '../componentes/ui/Confirmar'
import { Copiar } from '../componentes/ui/Copiar'
import { Modal } from '../componentes/ui/Modal'
import { Punto } from '../componentes/ui/Punto'
import { Tarjeta, TarjetaCabecera, TarjetaCuerpo, TarjetaTitulo } from '../componentes/ui/Tarjeta'
import { useSesion } from '../contexto/SesionContexto'
import { statsCallado, textoEdad, textoPct } from '../lib/descarte'
import { formatearFecha } from '../lib/fechas'

type AccionServicioConfirm = 'arrancar' | 'parar' | 'reiniciar' | 'regenerar'

const MODOS_ATACANTES: { valor: '' | 'auto' | 'manual'; texto: string }[] = [
  { valor: '', texto: 'Apagado' },
  { valor: 'auto', texto: 'Automático: el panel las manda cada 15 min' },
  { valor: 'manual', texto: 'Solo a mano: con «Enviar ahora» (aquí o en Histórico)' },
]

/** Ficha detallada de un punto (`/puntos/:pid`). */
export function PuntoFicha() {
  const { pid = '' } = useParams()
  const { puede } = useSesion()
  const navigate = useNavigate()
  const location = useLocation()
  const queryClient = useQueryClient()

  const puedeVer = puede('puntos.ver')
  const puedeArrancar = puede('puntos.arrancar')
  const puedeVerVpn = puede('puntos.vpn_ver')
  const puedeRegenerar = puede('puntos.vpn_regenerar')
  const puedeDesbanear = puede('puntos.desbanear')
  const puedeApi = puede('puntos.api')
  const puedePrefijos = puede('puntos.prefijos')
  const puedeTelegram = puede('puntos.telegram')
  const puedeAtacantes = puede('puntos.atacantes')
  const puedeLogs = puede('puntos.logs')
  const puedeBorrar = puede('puntos.borrar')

  const consulta = useQuery({
    queryKey: ['punto-ficha', pid],
    queryFn: () => obtenerFichaPunto(pid),
    enabled: puedeVer && Boolean(pid),
  })

  const punto = consulta.data?.punto

  const [redesTexto, setRedesTexto] = React.useState('')
  const [ipDesbanear, setIpDesbanear] = React.useState('')
  const [tgChat, setTgChat] = React.useState('')
  const [atacModo, setAtacModo] = React.useState<'' | 'auto' | 'manual'>('')
  const [sinLimpiarAtac, setSinLimpiarAtac] = React.useState(false)

  const [confirmarServicio, setConfirmarServicio] = React.useState<AccionServicioConfirm | null>(null)
  const [confirmarDesbanear, setConfirmarDesbanear] = React.useState(false)
  const [confirmarPrefijos, setConfirmarPrefijos] = React.useState(false)
  const [diasAbierto, setDiasAbierto] = React.useState(false)
  const [diasTexto, setDiasTexto] = React.useState('')
  const [confirmarQuitarTg, setConfirmarQuitarTg] = React.useState(false)
  const [confirmarApagarAtac, setConfirmarApagarAtac] = React.useState(false)
  const [bajaAbierta, setBajaAbierta] = React.useState(false)

  const [opActiva, setOpActiva] = React.useState<{ id: string; titulo: string; nota?: string } | null>(null)
  const [aviso, setAviso] = React.useState<{ titulo: string; mensaje: string; tono: TonoAviso } | null>(null)

  const prefijosRef = React.useRef<HTMLTextAreaElement>(null)

  React.useEffect(() => {
    if (!punto) return
    setRedesTexto((punto.prefijos.redes || []).join('\n'))
    setIpDesbanear(punto.vpn.ip_real || '')
    setTgChat(punto.telegram?.chat || '')
    const m = punto.atacantes?.modo
    setAtacModo(m === 'auto' || m === 'manual' ? m : '')
    setSinLimpiarAtac(false)
  }, [punto])

  React.useEffect(() => {
    if (!punto || !location.hash) return
    const id = location.hash.slice(1)
    const el = document.getElementById(id)
    if (el && typeof el.scrollIntoView === 'function') {
      el.scrollIntoView({ behavior: 'smooth', block: 'start' })
    }
  }, [punto, location.hash])

  const mutServicio = useMutation({
    mutationFn: (acc: AccionServicioConfirm) => {
      const tok = generarTokenOp()
      if (acc === 'regenerar') return regenerarVpnPunto(pid, tok)
      return accionServicioPunto(pid, acc, tok)
    },
    onSuccess: (res, acc) => {
      setConfirmarServicio(null)
      const titulos: Record<AccionServicioConfirm, string> = {
        arrancar: 'Arrancar el punto',
        reiniciar: 'Reiniciar el punto',
        parar: 'Parar el punto',
        regenerar: 'Regenerar la clave VPN',
      }
      setOpActiva({ id: res.op_id, titulo: titulos[acc] })
    },
    onError: (err) => {
      setConfirmarServicio(null)
      setAviso({
        titulo: 'No se pudo encolar la orden',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'No se pudo enviar la orden al orquestador.',
        tono: 'bad',
      })
    },
  })

  const mutDesbanear = useMutation({
    mutationFn: () => desbanearPunto(pid, ipDesbanear.trim(), generarTokenOp()),
    onSuccess: (res) => {
      setConfirmarDesbanear(false)
      setAviso({ titulo: 'Desbanear IP del MikroTik', mensaje: res.mensaje, tono: 'ok' })
    },
    onError: (err) => {
      setConfirmarDesbanear(false)
      setAviso({
        titulo: 'No se desbaneó',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'No se pudo desbanear la IP.',
        tono: 'bad',
      })
    },
  })

  const mutPrefijos = useMutation({
    mutationFn: () => actualizarPrefijosPunto(pid, redesTexto, generarTokenOp()),
    onSuccess: (res) => {
      setConfirmarPrefijos(false)
      setOpActiva({ id: res.op_id, titulo: 'Cambiar los prefijos' })
    },
    onError: (err) => {
      setConfirmarPrefijos(false)
      setAviso({
        titulo: 'No se cambiaron los prefijos',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'No se pudieron actualizar los prefijos.',
        tono: 'bad',
      })
    },
  })

  const mutRetencion = useMutation({
    mutationFn: (dias: number) => cambiarRetencionPunto(pid, dias, generarTokenOp()),
    onSuccess: (res) => {
      setDiasAbierto(false)
      setOpActiva({ id: res.op_id, titulo: 'Cambiar los días de retención' })
    },
    onError: (err) => {
      setDiasAbierto(false)
      setAviso({
        titulo: 'No se cambiaron los días',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'No se pudo enviar la orden al orquestador.',
        tono: 'bad',
      })
    },
  })

  const mutTelegram = useMutation({
    mutationFn: (acc: 'guardar' | 'probar' | 'quitar') =>
      accionTelegramPunto(pid, {
        accion: acc,
        chat: acc === 'quitar' ? '' : tgChat.trim(),
        op: generarTokenOp(),
      }),
    onSuccess: (res, acc) => {
      setConfirmarQuitarTg(false)
      if (acc !== 'probar') {
        void queryClient.invalidateQueries({ queryKey: ['punto-ficha', pid] })
      }
      const titulos = {
        guardar: 'Chat de Telegram del punto',
        probar: 'Probar el chat',
        quitar: 'Quitar el chat del punto',
      }
      setAviso({ titulo: titulos[acc], mensaje: res.mensaje, tono: 'ok' })
    },
    onError: (err) => {
      setConfirmarQuitarTg(false)
      setAviso({
        titulo: 'Error en Telegram',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'No se pudo completar la acción de Telegram.',
        tono: 'bad',
      })
    },
  })

  const mutAtacantes = useMutation({
    mutationFn: (acc: 'guardar' | 'enviar') =>
      accionAtacantesPunto(pid, {
        accion: acc,
        ...(acc === 'guardar' ? { modo: atacModo, sin_limpiar: sinLimpiarAtac } : {}),
        op: generarTokenOp(),
      }),
    onSuccess: (res, acc) => {
      setConfirmarApagarAtac(false)
      void queryClient.invalidateQueries({ queryKey: ['punto-ficha', pid] })
      setAviso({
        titulo: acc === 'enviar' ? 'Enviar al MikroTik' : 'Cortar atacantes de internet',
        mensaje: res.mensaje,
        tono: 'ok',
      })
    },
    onError: (err) => {
      setConfirmarApagarAtac(false)
      setAviso({
        titulo: 'No se pudo completar',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'No se pudo completar la acción de atacantes.',
        tono: 'bad',
      })
    },
  })

  if (!puedeVer) {
    return (
      <Tarjeta className="p-6">
        <h2 className="text-lg font-bold text-ink">Sin permiso</h2>
        <p className="mt-1 text-sm text-ink-2">
          Tus permisos no incluyen el apartado de Puntos. Si lo necesitas, pídeselo a un administrador.
        </p>
      </Tarjeta>
    )
  }

  if (consulta.isLoading) {
    return (
      <div className="flex items-center justify-center gap-2 py-16 text-sm text-ink-2">
        <Loader2 className="size-5 animate-spin text-brand" aria-hidden="true" />
        <span>Cargando ficha del punto…</span>
      </div>
    )
  }

  if (!punto) {
    return (
      <Tarjeta className="space-y-3 p-6">
        <h2 className="text-lg font-bold text-ink">Punto no disponible</h2>
        <p className="text-sm text-ink-2">
          {consulta.error instanceof ErrorApi
            ? consulta.error.mensaje
            : `No se encontró el punto ${pid}.`}
        </p>
        <div>
          <Boton variante="contorno" onClick={() => navigate('/puntos')}>
            <ArrowLeft className="size-4" aria-hidden="true" />
            Volver a Puntos
          </Boton>
        </div>
      </Tarjeta>
    )
  }

  const directo = punto.vpn.directo
  const ret = formatearRetencion(punto.resumen.retencion)
  const nDias = Number(diasTexto)
  const diasValidos = Number.isInteger(nDias) && nDias >= 1 && nDias <= RETENCION_MAX_DIAS ? nDias : null
  const edadEspejo = formatearEdadIso(punto.resumen.espejo_ultimo)
  const cob = punto.prefijos.cobertura
  const mostrarCobertura = Boolean(cob && cob.pct_fuera >= 20)
  const modoAtacActual = punto.atacantes?.modo || ''
  const apiListaParaAtacantes = Boolean(punto.api.usuario && punto.api.clave_guardada)
  const apiEnvioActivo = Boolean(punto.api.enviar)

  const anadirSugeridas = () => {
    if (!cob?.sugeridas?.length) return
    const actuales = redesTexto
      .split(/\s+/)
      .map((x) => x.trim())
      .filter(Boolean)
    const conjunto = new Set(actuales)
    cob.sugeridas.forEach((r) => conjunto.add(r))
    setRedesTexto(Array.from(conjunto).join('\n'))
    prefijosRef.current?.scrollIntoView({ behavior: 'smooth', block: 'center' })
    prefijosRef.current?.focus()
  }

  const parteTexto = directo ? 'el receptor del espejo' : 'la VPN'
  const mensajesServicio: Record<AccionServicioConfirm, { titulo: string; texto: string; boton: string; peligro: boolean }> = {
    arrancar: {
      titulo: 'Arrancar el punto',
      texto: `Arranca ${parteTexto} y el Suricata del punto.`,
      boton: 'Arrancar',
      peligro: false,
    },
    reiniciar: {
      titulo: 'Reiniciar el punto',
      texto: `Reinicia ${parteTexto} y el Suricata del punto: el espejo se corta unos segundos.`,
      boton: 'Reiniciar',
      peligro: false,
    },
    parar: {
      titulo: 'Parar el punto',
      texto: `Para ${parteTexto} y el Suricata del punto: deja de vigilarse hasta que lo arranques.`,
      boton: 'Parar',
      peligro: true,
    },
    regenerar: {
      titulo: 'Regenerar la clave VPN',
      texto:
        'Se crea una clave nueva para la VPN de este punto. El MikroTik se desconectará hasta que actualices su clave.',
      boton: 'Regenerar',
      peligro: false,
    },
  }

  const enlacesSeccion: { href: string; texto: string }[] = [
    { href: '#resumen', texto: 'Resumen' },
    { href: '#servicio', texto: 'Servicio' },
    { href: '#vpn', texto: directo ? 'Conexión' : 'VPN' },
    { href: '#api', texto: 'API' },
    { href: '#prefijos', texto: 'Prefijos' },
    ...(puedeAtacantes && punto.atacantes ? [{ href: '#atacantes', texto: 'Atacantes' }] : []),
    ...(puedeTelegram && punto.telegram ? [{ href: '#telegram', texto: 'Telegram' }] : []),
    ...(puedeLogs && punto.logs.disponible ? [{ href: '#logs', texto: 'Logs' }] : []),
    ...(puedeBorrar && punto.baja.disponible ? [{ href: '#baja', texto: 'Baja' }] : []),
  ]

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2.5">
          <h2 className="text-[22px] font-extrabold tracking-tight text-ink">{punto.nombre}</h2>
          <Chip variante="nodo">
            <Copiar texto={punto.id} className="text-xs" />
          </Chip>
          <Chip variante={varianteSalud(punto.resumen.salud.estado)}>
            {textoSalud(punto.resumen.salud)}
          </Chip>
        </div>
        <Link
          to="/puntos"
          className="inline-flex h-9 items-center justify-center gap-2 rounded-[9px] border border-line bg-surface px-4 text-sm font-semibold text-ink transition-colors hover:bg-surface-2"
        >
          <ArrowLeft className="size-4" aria-hidden="true" />
          Volver a Puntos
        </Link>
      </div>

      {consulta.isError && <AvisoSinActualizar error={consulta.error} />}

      <nav aria-label="Apartados de la ficha" className="flex flex-wrap gap-1.5">
        {enlacesSeccion.map((item) => (
          <a
            key={item.href}
            href={item.href}
            className="rounded-full border border-line bg-surface px-3 py-1 text-xs font-semibold text-ink-2 transition-colors hover:bg-surface-2 hover:text-ink"
          >
            {item.texto}
          </a>
        ))}
      </nav>

      {punto.resumen.estado === 'error' && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-[12px] border border-[#f3c4c4] bg-bad-soft px-4 py-3 text-sm text-bad dark:border-bad/30">
          <div className="flex items-center gap-2">
            <AlertTriangle className="size-4 shrink-0" aria-hidden="true" />
            <span>
              <strong>El punto está con error.</strong> Puedes reintentar el arranque para revisar los logs.
            </span>
          </div>
          {puedeArrancar && (
            <Boton tamano="sm" onClick={() => setConfirmarServicio('arrancar')}>
              Reintentar arranque
            </Boton>
          )}
        </div>
      )}

      {/* Resumen */}
      <Tarjeta id="resumen">
        <TarjetaCabecera>
          <TarjetaTitulo>Resumen</TarjetaTitulo>
          <Chip variante={varianteVpn(punto.vpn.situacion.clave)} title={punto.vpn.situacion.motivo}>
            <Punto tono={varianteVpn(punto.vpn.situacion.clave)} />
            {punto.vpn.situacion.texto}
          </Chip>
        </TarjetaCabecera>
        <TarjetaCuerpo className="space-y-5">
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            <div>
              <div className="text-xs font-medium text-ink-3">Estado</div>
              <div className="mt-0.5 text-sm font-semibold text-ink">
                {punto.resumen.estado
                  ? (ESTADOS_PUNTO[punto.resumen.estado] ?? punto.resumen.estado)
                  : 'Sin datos'}
              </div>
              {punto.resumen.avisos.length > 0 && (
                <ul className="mt-1 space-y-0.5 text-xs text-warn">
                  {punto.resumen.avisos.map((a) => (
                    <li key={a}>{AVISOS_PUNTO[a] ?? a}</li>
                  ))}
                </ul>
              )}
            </div>

            <div>
              <div className="text-xs font-medium text-ink-3">Espejo</div>
              <div className="mt-0.5 font-mono text-sm font-semibold text-ink">
                {punto.resumen.espejo_pps !== null
                  ? `${Math.round(punto.resumen.espejo_pps)} paq/s`
                  : 'Sin medida'}
              </div>
              {edadEspejo && <div className="text-xs text-ink-2">Último hace {edadEspejo}</div>}
            </div>

            <div>
              <div className="text-xs font-medium text-ink-3">Suricata</div>
              <div className="mt-0.5 text-sm font-semibold text-ink">
                {punto.resumen.suricata.estado || '—'}
              </div>
              <div className="font-mono text-xs text-ink-2">
                {punto.resumen.suricata.paquetes != null
                  ? `${punto.resumen.suricata.paquetes.toLocaleString('es-EC')} vistos / ${(punto.resumen.suricata.descartados ?? 0).toLocaleString('es-EC')} descartados`
                  : 'Sin contadores de paquetes'}
              </div>
              {/* issue #12: descarte real de los últimos minutos, edad del último stats y reglas */}
              <div className="text-xs text-ink-2" data-prueba="ficha-descarte">
                <span
                  className={
                    punto.resumen.suricata.descarte_nivel === 'critico'
                      ? 'font-semibold text-bad'
                      : punto.resumen.suricata.descarte_nivel === 'aviso'
                        ? 'font-semibold text-warn'
                        : undefined
                  }
                >
                  Descarte {textoPct(punto.resumen.suricata.descarte_ventana_pct ?? punto.resumen.suricata.descarte_pct)}
                </span>
                {' · '}
                {/* lo que se pierde antes de la captura: el receptor TZSP (socket UDP y envío a la veth) */}
                <span
                  data-prueba="ficha-descarte-tzsp"
                  title="Paquetes del espejo que llegan al receptor TZSP y el kernel tira antes de que Suricata los vea"
                  className={
                    punto.resumen.suricata.descarte_tzsp_nivel === 'critico'
                      ? 'font-semibold text-bad'
                      : punto.resumen.suricata.descarte_tzsp_nivel === 'aviso'
                        ? 'font-semibold text-warn'
                        : undefined
                  }
                >
                  antes de la captura{' '}
                  {textoPct(
                    punto.resumen.suricata.descarte_tzsp_ventana_pct ?? punto.resumen.suricata.descarte_tzsp_pct,
                  )}
                </span>
                {' · '}
                <span className={statsCallado(punto.resumen.suricata.stats_edad_s) ? 'text-warn' : undefined}>
                  stats {textoEdad(punto.resumen.suricata.stats_edad_s)}
                </span>
                {punto.resumen.suricata.reglas_fecha && (
                  <> · reglas del {formatearFecha(punto.resumen.suricata.reglas_fecha)}</>
                )}
              </div>
            </div>

            <div>
              <div className="text-xs font-medium text-ink-3">Alertas 24 h</div>
              <div className="mt-0.5 font-mono text-sm font-semibold">
                <Link
                  to={`/eventos?nodo=${encodeURIComponent(punto.id)}`}
                  className="text-brand-ink hover:underline"
                >
                  {punto.resumen.alertas_24h.toLocaleString('es-EC')}
                </Link>
              </div>
            </div>

            <div>
              <div className="text-xs font-medium text-ink-3">Retención efectiva</div>
              <div className="mt-0.5 text-sm font-medium text-ink">{ret.texto}</div>
              <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-ink-2">
                <span>
                  Guarda como mucho <b className="text-ink">{ret.objetivo} días</b>
                </span>
                {puedePrefijos && (
                  <Boton
                    tamano="sm"
                    variante="contorno"
                    onClick={() => {
                      setDiasTexto(String(ret.objetivo))
                      setDiasAbierto(true)
                    }}
                  >
                    Cambiar días
                  </Boton>
                )}
              </div>
            </div>

            <div>
              <div className="text-xs font-medium text-ink-3">Perfil / RouterOS</div>
              <div className="mt-0.5 text-sm font-medium text-ink">
                {punto.resumen.perfil || '—'} · {textoRouterOs(punto.resumen.ros_version)}
              </div>
            </div>

            <div className="sm:col-span-2 lg:col-span-3">
              <div className="text-xs font-medium text-ink-3">Prefijos espejados</div>
              <div className="mt-0.5 text-sm text-ink">
                Todas las redes privadas y el CGNAT
                {punto.prefijos.redes.length > 0 && (
                  <span className="ml-1 font-mono text-xs text-brand-ink">
                    + {punto.prefijos.redes.join(', ')}
                  </span>
                )}
              </div>
            </div>
          </div>

          {mostrarCobertura && cob && (
            <div className="space-y-2 rounded-[10px] border border-[#f2d3ad] bg-warn-soft p-3.5 text-xs text-warn dark:border-warn/30">
              <p className="font-semibold">
                {cob.dentro > 0
                  ? `El ${Math.round(cob.pct_fuera)} % del tráfico que llega por el espejo es de redes que no están en los prefijos de este punto.`
                  : 'Nada del tráfico que llega por el espejo pertenece a los prefijos de este punto.'}
              </p>
              <p className="text-ink-2">
                El Suricata ya las analiza, pero el panel solo trata como abonados los prefijos. Muestra:{' '}
                {cob.muestra.toLocaleString('es-EC')} IPs. Redes detectadas:{' '}
                <span className="font-mono text-ink">
                  {cob.sugeridas.length > 0
                    ? cob.sugeridas.join(', ')
                    : cob.fuera
                        .slice(0, 6)
                        .map(([r]) => r)
                        .join(', ')}
                </span>
                .
              </p>
              {puedePrefijos && cob.sugeridas.length > 0 && (
                <div>
                  <Boton tamano="sm" variante="contorno" onClick={anadirSugeridas}>
                    Añadir estas redes a los prefijos
                  </Boton>
                </div>
              )}
            </div>
          )}

          <div className="space-y-2 border-t border-line-2 pt-4">
            <h3 className="text-sm font-bold text-ink">Salud por etapas</h3>
            {punto.resumen.salud.etapas.length === 0 ? (
              <p className="text-xs text-ink-2">
                Sin medición por etapas todavía: estado{' '}
                <strong className="text-ink">{textoSalud(punto.resumen.salud)}</strong>.
              </p>
            ) : (
              <ul className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
                {punto.resumen.salud.etapas.map((et) => (
                  <li
                    key={et.id || et.nombre}
                    className="flex items-start gap-2 rounded-[10px] border border-line bg-surface-2 px-3 py-2 text-xs"
                  >
                    <Punto tono={tonoEtapa(et.estado)} className="mt-0.5" />
                    <div className="min-w-0">
                      <span className="font-semibold text-ink">{et.nombre}</span>{' '}
                      <span className="text-ink-2">· {et.estado}</span>
                      {et.detalle && <p className="mt-0.5 text-ink-3">{et.detalle}</p>}
                    </div>
                  </li>
                ))}
              </ul>
            )}
            {punto.resumen.salud.nota && (
              <p className="text-xs text-ink-2">{punto.resumen.salud.nota}</p>
            )}
          </div>
        </TarjetaCuerpo>
      </Tarjeta>

      {/* Servicio y Desbanear */}
      {(puedeArrancar || (puedeRegenerar && !directo) || (puedeDesbanear && !directo)) && (
        <Tarjeta id="servicio">
          <TarjetaCabecera>
            <TarjetaTitulo>Servicio</TarjetaTitulo>
          </TarjetaCabecera>
          <TarjetaCuerpo className="space-y-4">
            <div className="flex flex-wrap gap-2">
              {puedeArrancar && (
                <>
                  <Boton variante="contorno" onClick={() => setConfirmarServicio('arrancar')}>
                    <Play className="size-4" aria-hidden="true" />
                    Arrancar
                  </Boton>
                  <Boton variante="contorno" onClick={() => setConfirmarServicio('reiniciar')}>
                    <RotateCw className="size-4" aria-hidden="true" />
                    Reiniciar
                  </Boton>
                  <Boton variante="contorno" onClick={() => setConfirmarServicio('parar')}>
                    <Square className="size-4" aria-hidden="true" />
                    Parar
                  </Boton>
                </>
              )}
              {puedeRegenerar && !directo && (
                <Boton variante="contorno" onClick={() => setConfirmarServicio('regenerar')}>
                  <KeyRound className="size-4" aria-hidden="true" />
                  Regenerar la clave VPN
                </Boton>
              )}
            </div>

            {puedeDesbanear && !directo && (
              <div className="space-y-2 border-t border-line-2 pt-4">
                <h3 className="text-sm font-bold text-ink">Desbanear IP del MikroTik</h3>
                <form
                  onSubmit={(e) => {
                    e.preventDefault()
                    if (!ipDesbanear.trim()) {
                      setAviso({
                        titulo: 'IP requerida',
                        mensaje: 'Escribe la dirección IP pública del MikroTik que deseas desbanear.',
                        tono: 'bad',
                      })
                      return
                    }
                    setConfirmarDesbanear(true)
                  }}
                  className="flex flex-wrap items-center gap-2"
                >
                  <input
                    type="text"
                    aria-label="IP pública del MikroTik"
                    value={ipDesbanear}
                    onChange={(e) => setIpDesbanear(e.target.value)}
                    maxLength={45}
                    autoComplete="off"
                    placeholder="IP pública del MikroTik"
                    className="h-9 min-w-[200px] flex-1 rounded-[8px] border border-line bg-surface px-3 font-mono text-sm text-ink placeholder:text-ink-3 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50 sm:max-w-xs"
                  />
                  <Boton type="submit" variante="contorno">
                    <ShieldOff className="size-4" aria-hidden="true" />
                    Desbanear IP del MikroTik
                  </Boton>
                </form>
                <p className="text-xs text-ink-2">
                  Quita el ban de fail2ban (jaula <code className="font-mono">ids-vpn</code>) para esta IP en
                  la VPN de todos los puntos y en el panel.
                </p>
              </div>
            )}
          </TarjetaCuerpo>
        </Tarjeta>
      )}

      {/* VPN / Conexión */}
      <Tarjeta id="vpn">
        <TarjetaCabecera>
          <TarjetaTitulo>
            {directo ? 'Conexión directa (sin VPN)' : 'VPN del punto'}
          </TarjetaTitulo>
          <Chip variante={varianteVpn(punto.vpn.situacion.clave)}>
            <Punto tono={varianteVpn(punto.vpn.situacion.clave)} />
            {punto.vpn.situacion.texto}
          </Chip>
        </TarjetaCabecera>
        <TarjetaCuerpo className="space-y-3">
          <p className="text-xs text-ink-2">{punto.vpn.situacion.motivo}</p>
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            <div>
              <div className="text-xs font-medium text-ink-3">Contenedor</div>
              <div className="mt-0.5 text-sm font-medium text-ink">{punto.vpn.contenedor || '—'}</div>
            </div>
            {directo ? (
              <>
                <div>
                  <div className="text-xs font-medium text-ink-3">IP del MikroTik (LAN)</div>
                  <div className="mt-0.5 text-sm">
                    <Copiar texto={punto.vpn.mk_ip} />
                  </div>
                </div>
                <div>
                  <div className="text-xs font-medium text-ink-3">Receptor TZSP (sensor)</div>
                  <div className="mt-0.5 text-sm">
                    <Copiar
                      texto={
                        punto.vpn.sensor && punto.vpn.tzsp_puerto
                          ? `${punto.vpn.sensor}:${punto.vpn.tzsp_puerto}/udp`
                          : punto.vpn.sensor
                      }
                    />
                  </div>
                </div>
              </>
            ) : (
              <>
                <div>
                  <div className="text-xs font-medium text-ink-3">IP real del MikroTik</div>
                  <div className="mt-0.5 text-sm">
                    <Copiar texto={punto.vpn.ip_real} />
                  </div>
                </div>
                <div>
                  <div className="text-xs font-medium text-ink-3">Puerto VPN</div>
                  <div className="mt-0.5 text-sm">
                    <Copiar texto={punto.vpn.puerto ? `${punto.vpn.puerto}/tcp` : null} />
                  </div>
                </div>
                <div>
                  <div className="text-xs font-medium text-ink-3">Red del túnel</div>
                  <div className="mt-0.5 text-sm">
                    <Copiar texto={punto.vpn.red_tunel} />
                  </div>
                </div>
                {punto.vpn.origen && (
                  <div className="sm:col-span-2">
                    <div className="text-xs font-medium text-ink-3">Origen de la VPN</div>
                    {punto.vpn.origen.fijo ? (
                      <div className="mt-0.5 text-sm">
                        solo desde <span className="font-mono">{punto.vpn.origen.fijo}</span> (origen fijo)
                      </div>
                    ) : (
                      <div className="mt-0.5 space-y-1 text-sm">
                        <div>cualquiera</div>
                        {punto.vpn.origen.orden ? (
                          <p className="text-xs text-ink-2">
                            Si el MikroTik sale siempre por la misma IP pública, fíjala y nadie más podrá ocupar
                            las plazas de su VPN (en la consola del servidor):{' '}
                            <Copiar texto={punto.vpn.origen.orden} className="text-xs" />
                          </p>
                        ) : (
                          <p className="text-xs text-ink-2">
                            Si el MikroTik sale siempre por la misma IP pública, pídele al administrador que la
                            fije: nadie más podrá ocupar las plazas de su VPN.
                          </p>
                        )}
                      </div>
                    )}
                  </div>
                )}
              </>
            )}
          </div>
          <SeccionVpnComandos
            pid={punto.id}
            directo={directo}
            puedeVerVpn={puedeVerVpn}
            puedeRegenerar={puedeRegenerar}
            onRegenerar={() => setConfirmarServicio('regenerar')}
          />
        </TarjetaCuerpo>
      </Tarjeta>

      {/* API del MikroTik */}
      <SeccionApi punto={punto} puedeEditar={puedeApi} />

      {/* Prefijos */}
      <Tarjeta id="prefijos">
        <TarjetaCabecera>
          <TarjetaTitulo>Prefijos adicionales</TarjetaTitulo>
        </TarjetaCabecera>
        <TarjetaCuerpo className="space-y-3">
          {puedePrefijos ? (
            <form
              onSubmit={(e) => {
                e.preventDefault()
                setConfirmarPrefijos(true)
              }}
              className="space-y-3"
            >
              <p className="text-xs text-ink-2">
                <strong>Siempre incluidas</strong>, sin escribirlas: todas las redes privadas y el CGNAT (
                <code className="font-mono">10/8</code>, <code className="font-mono">172.16/12</code>,{' '}
                <code className="font-mono">192.168/16</code>, <code className="font-mono">100.64/10</code>),
                menos las que usa el propio servidor.
              </p>
              <div className="space-y-1.5">
                <label htmlFor="prefijos-redes" className="block text-xs font-semibold text-ink">
                  Prefijos adicionales (opcional, uno por línea)
                </label>
                <textarea
                  ref={prefijosRef}
                  id="prefijos-redes"
                  name="redes"
                  rows={4}
                  value={redesTexto}
                  onChange={(e) => setRedesTexto(e.target.value)}
                  placeholder="203.0.113.0/24"
                  className="w-full rounded-[8px] border border-line bg-surface p-3 font-mono text-xs text-ink placeholder:text-ink-3 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50"
                />
              </div>
              <Boton type="submit">Guardar prefijos</Boton>
              <p className="text-xs text-ink-2">
                Aquí solo van rangos públicos de abonados (si tienes). Si tu espejo del MikroTik filtra por
                una address-list, añade ahí también los prefijos adicionales.
              </p>
            </form>
          ) : (
            <div className="space-y-1 text-sm text-ink-2">
              <p className="font-mono text-xs text-ink">
                {punto.prefijos.redes.length > 0 ? punto.prefijos.redes.join(', ') : 'Ninguno.'}
              </p>
              <p className="text-xs">Tu usuario no tiene permiso para cambiarlos.</p>
            </div>
          )}
        </TarjetaCuerpo>
      </Tarjeta>

      {/* Cortar atacantes */}
      {puedeAtacantes && punto.atacantes && (
        <Tarjeta id="atacantes">
          <TarjetaCabecera>
            <TarjetaTitulo>Cortar atacantes de internet</TarjetaTitulo>
            <Chip variante={modoAtacActual ? 'ok' : 'muted'}>
              {modoAtacActual === 'auto'
                ? 'Automático (cada 15 min)'
                : modoAtacActual === 'manual'
                  ? 'Solo a mano'
                  : 'Apagado'}
            </Chip>
          </TarjetaCabecera>
          <TarjetaCuerpo className="space-y-4">
            <p className="text-xs text-ink-2">
              Envía al MikroTik de este punto, por la API, las IPs de internet que atacan a sus abonados
              (address-list <code className="font-mono">suricata-atacantes</code> con caducidad de 1 día).
              Al apagarlo se quitan del router las reglas y lo que puso el panel.
            </p>

            {!apiListaParaAtacantes ? (
              <div className="rounded-[10px] border border-[#f2d3ad] bg-warn-soft p-3 text-xs text-warn dark:border-warn/30">
                Este punto no tiene usuario y clave de la API guardados en «API del MikroTik»: sin ellos no
                se puede activar ni limpiar lo puesto en el router.
              </div>
            ) : !apiEnvioActivo ? (
              <div className="rounded-[10px] border border-[#f2d3ad] bg-warn-soft p-3 text-xs text-warn dark:border-warn/30">
                La API de este punto no tiene marcada la opción «Permitir enviar IPs a este MikroTik»:
                actívala primero en «API del MikroTik».
              </div>
            ) : null}

            <form
              onSubmit={(e) => {
                e.preventDefault()
                if (modoAtacActual && !atacModo) {
                  setConfirmarApagarAtac(true)
                  return
                }
                mutAtacantes.mutate('guardar')
              }}
              className="space-y-3"
            >
              <fieldset className="space-y-2">
                <legend className="sr-only">Modo de corte de atacantes</legend>
                {MODOS_ATACANTES.map((opcion) => (
                  <label
                    key={opcion.valor || 'off'}
                    className="flex cursor-pointer items-center gap-2.5 text-sm text-ink"
                  >
                    <input
                      type="radio"
                      name="modo-atacantes"
                      value={opcion.valor}
                      checked={atacModo === opcion.valor}
                      onChange={() => setAtacModo(opcion.valor)}
                      className="accent-brand"
                    />
                    <span>{opcion.texto}</span>
                  </label>
                ))}
              </fieldset>

              {modoAtacActual && (
                <label className="flex cursor-pointer items-center gap-2 text-xs text-ink-2">
                  <input
                    type="checkbox"
                    checked={sinLimpiarAtac}
                    onChange={(e) => setSinLimpiarAtac(e.target.checked)}
                    className="size-4 accent-brand"
                  />
                  <span>
                    Apagar sin limpiar el router (si ya no existe o no tiene API: lo puesto se quita a mano)
                  </span>
                </label>
              )}

              <div className="flex flex-wrap gap-2">
                <Boton type="submit" disabled={mutAtacantes.isPending}>
                  {mutAtacantes.isPending ? 'Aplicando…' : 'Guardar'}
                </Boton>
                {modoAtacActual && (
                  <Boton
                    type="button"
                    variante="contorno"
                    disabled={mutAtacantes.isPending}
                    onClick={() => mutAtacantes.mutate('enviar')}
                  >
                    <Send className="size-4" aria-hidden="true" />
                    Enviar ahora
                  </Boton>
                )}
              </div>
            </form>
          </TarjetaCuerpo>
        </Tarjeta>
      )}

      {/* Telegram del punto */}
      {puedeTelegram && punto.telegram && (
        <Tarjeta id="telegram">
          <TarjetaCabecera>
            <TarjetaTitulo>Avisos por Telegram</TarjetaTitulo>
            <Chip variante={punto.telegram.chat ? 'ok' : 'muted'}>
              {punto.telegram.chat ? `Chat: ${punto.telegram.chat}` : 'Sin chat propio'}
            </Chip>
          </TarjetaCabecera>
          <TarjetaCuerpo className="space-y-4">
            <p className="text-xs text-ink-2">
              El cliente agrega el bot del panel a su grupo o chat y aquí se indica su{' '}
              <strong>Chat ID</strong> (un número que empieza por <code className="font-mono">-100</code> o{' '}
              <code className="font-mono">@canal</code>). El chat global del administrador sigue recibiendo
              todo.
            </p>

            {!punto.telegram.bot_configurado && (
              <div className="rounded-[10px] border border-[#f2d3ad] bg-warn-soft p-3 text-xs text-warn dark:border-warn/30">
                El panel no tiene bot de Telegram configurado (Ajustes): puedes guardar el chat, pero no
                llegará ningún aviso hasta que lo configure un administrador.
              </div>
            )}

            <form
              onSubmit={(e) => {
                e.preventDefault()
                mutTelegram.mutate('guardar')
              }}
              className="space-y-3"
            >
              <div className="max-w-md space-y-1.5">
                <label htmlFor="tg-chat-id" className="block text-xs font-semibold text-ink">
                  Chat ID de Telegram
                </label>
                <input
                  id="tg-chat-id"
                  name="chat"
                  type="text"
                  maxLength={40}
                  autoComplete="off"
                  value={tgChat}
                  onChange={(e) => setTgChat(e.target.value)}
                  placeholder="-1001234567890 o @canal"
                  className="h-9 w-full rounded-[8px] border border-line bg-surface px-3 font-mono text-sm text-ink placeholder:text-ink-3 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50"
                />
              </div>
              <div className="flex flex-wrap gap-2">
                <Boton type="submit" disabled={mutTelegram.isPending}>
                  Guardar
                </Boton>
                {punto.telegram.bot_configurado && punto.telegram.chat && (
                  <Boton
                    type="button"
                    variante="contorno"
                    disabled={mutTelegram.isPending}
                    onClick={() => mutTelegram.mutate('probar')}
                  >
                    Probar
                  </Boton>
                )}
                {punto.telegram.chat && (
                  <Boton
                    type="button"
                    variante="contorno"
                    disabled={mutTelegram.isPending}
                    onClick={() => setConfirmarQuitarTg(true)}
                  >
                    Quitar
                  </Boton>
                )}
              </div>
            </form>
          </TarjetaCuerpo>
        </Tarjeta>
      )}

      {/* Logs */}
      {puedeLogs && punto.logs.disponible && <SeccionLogs pid={punto.id} directo={directo} />}

      {/* Baja */}
      {puedeBorrar && punto.baja.disponible && (
        <Tarjeta id="baja" className="border-[#f3c4c4] dark:border-bad/40">
          <TarjetaCabecera>
            <TarjetaTitulo className="text-bad">Dar de baja el punto</TarjetaTitulo>
          </TarjetaCabecera>
          <TarjetaCuerpo className="space-y-3">
            <p className="text-sm text-ink-2">
              Quita del servidor su VPN, su Suricata y <strong>todos sus datos</strong>, y del panel sus
              salidas, su conexión y sus registros. Esta acción no se puede deshacer.
            </p>
            <div>
              <Boton variante="peligro" onClick={() => setBajaAbierta(true)}>
                <Trash2 className="size-4" aria-hidden="true" />
                Dar de baja el punto
              </Boton>
            </div>
          </TarjetaCuerpo>
        </Tarjeta>
      )}

      {/* Modales */}
      <Confirmar
        abierto={Boolean(confirmarServicio)}
        onCerrar={() => setConfirmarServicio(null)}
        onConfirmar={() => {
          if (confirmarServicio) mutServicio.mutate(confirmarServicio)
        }}
        titulo={confirmarServicio ? mensajesServicio[confirmarServicio].titulo : ''}
        mensaje={confirmarServicio ? mensajesServicio[confirmarServicio].texto : ''}
        textoConfirmar={confirmarServicio ? mensajesServicio[confirmarServicio].boton : 'Confirmar'}
        peligro={confirmarServicio ? mensajesServicio[confirmarServicio].peligro : false}
        ocupado={mutServicio.isPending}
      />

      <Confirmar
        abierto={confirmarDesbanear}
        onCerrar={() => setConfirmarDesbanear(false)}
        onConfirmar={() => mutDesbanear.mutate()}
        titulo="Desbanear IP del MikroTik"
        mensaje={`Se quitará el ban de fail2ban (jaula ids-vpn) a ${ipDesbanear.trim()} en la VPN de todos los puntos y en el panel.`}
        textoConfirmar="Desbanear"
        ocupado={mutDesbanear.isPending}
      />

      <Confirmar
        abierto={confirmarPrefijos}
        onCerrar={() => setConfirmarPrefijos(false)}
        onConfirmar={() => mutPrefijos.mutate()}
        titulo="Cambiar los prefijos"
        mensaje="Se guardarán los prefijos adicionales del punto. El Suricata solo se reinicia si entra o sale un prefijo público."
        textoConfirmar="Cambiar"
        ocupado={mutPrefijos.isPending}
      />

      <Confirmar
        abierto={confirmarQuitarTg}
        onCerrar={() => setConfirmarQuitarTg(false)}
        onConfirmar={() => mutTelegram.mutate('quitar')}
        titulo="Quitar el chat del punto"
        mensaje="Este punto dejará de mandar sus avisos a ese chat. El chat del administrador sigue recibiendo todo."
        textoConfirmar="Quitar"
        peligro
        ocupado={mutTelegram.isPending}
      />

      <Confirmar
        abierto={confirmarApagarAtac}
        onCerrar={() => setConfirmarApagarAtac(false)}
        onConfirmar={() => mutAtacantes.mutate('guardar')}
        titulo="Apagar «Cortar atacantes»"
        mensaje={
          sinLimpiarAtac
            ? 'Se apaga SIN tocar el router: las reglas «Suricata:atacantes» y las IPs que puso el panel se quitan a mano.'
            : 'Se quitarán del MikroTik las dos reglas y las IPs que puso el panel. Si el router ya no existe o no tiene API, marca antes «Apagar sin limpiar el router».'
        }
        textoConfirmar="Apagar"
        peligro
        ocupado={mutAtacantes.isPending}
      />

      <Modal
        abierto={diasAbierto}
        onCerrar={() => setDiasAbierto(false)}
        titulo={`Días de retención · ${punto.nombre}`}
        descripcion={`Cuántos días de eventos guarda este punto (de 1 a ${RETENCION_MAX_DIAS}). Lo que pase de ahí se borra en la siguiente pasada de la poda; si el disco se llena, se borra antes.`}
        tamano="sm"
        pie={
          <>
            <Boton variante="contorno" onClick={() => setDiasAbierto(false)}>
              Cancelar
            </Boton>
            <Boton
              disabled={diasValidos === null || mutRetencion.isPending}
              onClick={() => {
                if (diasValidos !== null) mutRetencion.mutate(diasValidos)
              }}
            >
              {mutRetencion.isPending && <Loader2 className="size-4 animate-spin" aria-hidden="true" />}
              Guardar
            </Boton>
          </>
        }
      >
        <form
          onSubmit={(e) => {
            e.preventDefault()
            if (diasValidos !== null) mutRetencion.mutate(diasValidos)
          }}
          className="space-y-2"
        >
          <label htmlFor="dias-retencion" className="text-xs font-medium text-ink-2">
            Días
          </label>
          <input
            id="dias-retencion"
            type="number"
            inputMode="numeric"
            min={1}
            max={RETENCION_MAX_DIAS}
            step={1}
            value={diasTexto}
            onChange={(e) => setDiasTexto(e.target.value)}
            className="h-9 w-full rounded-[8px] border border-line bg-surface px-3 font-mono text-sm text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50"
          />
          {diasValidos === null && (
            <p className="text-xs text-bad">Pon un número entero de 1 a {RETENCION_MAX_DIAS}.</p>
          )}
        </form>
      </Modal>

      <ModalBajaPunto
        punto={bajaAbierta ? { id: punto.id, nombre: punto.nombre } : null}
        onCerrar={() => setBajaAbierta(false)}
        onEncolada={(opId, nota) => {
          setBajaAbierta(false)
          setOpActiva({ id: opId, titulo: `Dar de baja · ${punto.nombre}`, nota: nota || undefined })
        }}
      />

      <ModalOperacion
        opId={opActiva?.id ?? null}
        titulo={opActiva?.titulo}
        notaInicial={opActiva?.nota}
        onCerrar={() => {
          setOpActiva(null)
          // «Seguir en segundo plano» no pasa por onTerminada
          void queryClient.invalidateQueries({ queryKey: ['punto-ficha', pid] })
          void queryClient.invalidateQueries({ queryKey: ['puntos-lista'] })
        }}
        onTerminada={() => {
          void queryClient.invalidateQueries({ queryKey: ['punto-ficha', pid] })
          void queryClient.invalidateQueries({ queryKey: ['punto-comandos', pid] })
          void queryClient.invalidateQueries({ queryKey: ['puntos-lista'] })
        }}
      />

      <Aviso
        abierto={Boolean(aviso)}
        onCerrar={() => setAviso(null)}
        titulo={aviso?.titulo || ''}
        mensaje={aviso?.mensaje || ''}
        tono={aviso?.tono}
      />
    </div>
  )
}
