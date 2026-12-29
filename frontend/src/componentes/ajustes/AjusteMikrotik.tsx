import * as React from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import {
  CheckCircle2,
  Download,
  Eye,
  Loader2,
  Network,
  Play,
  RefreshCw,
  Trash2,
} from 'lucide-react'
import { Link } from 'react-router-dom'
import {
  ACCIONES_MIKROTIK,
  ACCIONES_POR_CATEGORIA,
  ACCION_DEFECTO_CATEGORIA,
  LISTA_DEFECTO_CATEGORIA,
  POLITICAS_CLASE,
  aplicarReglasMikrotik,
  guardarMikrotikAjustes,
  planReglasMikrotik,
  quitarReglasMikrotik,
  recargarListasMikrotik,
  useEstadoReglasMikrotik,
  useMikrotikAjustes,
  verReglasMikrotik,
  verificarReglasMikrotik,
  type EstadoReglaClase,
} from '../../api/ajustes'
import { ErrorApi } from '../../api/cliente'
import { useSesion } from '../../contexto/SesionContexto'
import { Aviso, type TonoAviso } from '../ui/Aviso'
import { Boton } from '../ui/Boton'
import { Chip } from '../ui/Chip'
import { Confirmar } from '../ui/Confirmar'
import { Copiar } from '../ui/Copiar'
import { Modal } from '../ui/Modal'
import { Punto, type TonoPunto } from '../ui/Punto'
import { Tarjeta, TarjetaCabecera, TarjetaCuerpo, TarjetaTitulo } from '../ui/Tarjeta'
import { TablaAtacantesPuntos } from './TablaAtacantesPuntos'
import { CabeceraAjuste, SinPermisoAjuste } from './CabeceraAjuste'

interface HallazgoVerificacion {
  nivel: 'error' | 'aviso' | 'info'
  texto: string
}

interface ReglaVistaRouter {
  estado: string
  descripcion: string
  comando: string
}

interface SalidaTextoParseada {
  ok: boolean
  cabecera: string
  hallazgos: HallazgoVerificacion[]
  reglasVista: ReglaVistaRouter[]
  lineasRsc: string[]
  bloqueRouterOs: string
}

/** Analiza la respuesta de texto (`OK …` / `ERR: …`) de las acciones de reglas RouterOS del backend. */
function parsearTextoMikrotik(okRespuesta: boolean, crudo: string): SalidaTextoParseada {
  const limpio = (crudo || '').replace(/^OK ?/, '').replace(/^ERR:\s*/, '').trim()
  if (!okRespuesta) {
    return {
      ok: false,
      cabecera: limpio || 'No se pudo completar la operación en el router.',
      hallazgos: [],
      reglasVista: [],
      lineasRsc: [],
      bloqueRouterOs: limpio,
    }
  }
  const lineas = limpio.split('\n')
  const cabecera = lineas.shift() ?? ''
  const hallazgos: HallazgoVerificacion[] = []
  const reglasVista: ReglaVistaRouter[] = []
  const lineasRsc: string[] = []

  for (const linea of lineas) {
    if (!linea.trim()) continue
    if (linea.startsWith('!')) {
      const codigo = linea[1]
      const nivel: HallazgoVerificacion['nivel'] =
        codigo === 'E' ? 'error' : codigo === 'W' ? 'aviso' : 'info'
      hallazgos.push({ nivel, texto: linea.slice(3).trim() })
    } else if (linea.startsWith('@')) {
      const [estado = '?', descripcion = '', comando = ''] = linea.slice(1).split('\t')
      reglasVista.push({ estado, descripcion, comando })
    } else {
      lineasRsc.push(linea)
    }
  }

  const bloqueRouterOs =
    reglasVista.length > 0
      ? reglasVista.map((r) => r.comando).filter(Boolean).join('\n')
      : lineasRsc.join('\n')

  return {
    ok: true,
    cabecera,
    hallazgos,
    reglasVista,
    lineasRsc,
    bloqueRouterOs,
  }
}

const ESTADO_REGLA_INFO: Record<string, { tono: TonoPunto; texto: string }> = {
  ok: { tono: 'ok', texto: 'ya está en el router' },
  falta: { tono: 'bad', texto: 'falta en el router' },
  distinta: { tono: 'bad', texto: 'está, pero distinta: se corrige al aplicar' },
  sobra: { tono: 'warn', texto: 'sobra: se quita al aplicar' },
  '?': { tono: 'muted', texto: 'sin comparar' },
}

interface ModalReglasEstado {
  tipo: 'ver' | 'verificar' | 'plan' | 'resultado'
  cat: string
  nombreCat: string
  /** Router con el que se calculó: «Aplicar» va a ese aunque luego se elija otro. */
  rid: string
  salida: SalidaTextoParseada
}

/** Sub-ruta `/ajustes/mikrotik`: listas, acciones, reglas RouterOS, políticas por clase y descargas `.rsc`. */
export function AjusteMikrotik() {
  const { sesion, nodoActivo, puede } = useSesion()
  const queryClient = useQueryClient()
  const permitido = puede('ajustes.mikrotik')

  const puntos = React.useMemo(() => sesion?.puntos ?? [], [sesion?.puntos])
  const ridInicial = React.useMemo(() => {
    if (nodoActivo && nodoActivo !== '_todos' && puntos.some((p) => p.id === nodoActivo)) {
      return nodoActivo
    }
    return puntos[0]?.id ?? ''
  }, [nodoActivo, puntos])

  const [rid, setRid] = React.useState(ridInicial)
  const [nodoBlocklist, setNodoBlocklist] = React.useState('')
  React.useEffect(() => {
    if (!rid && ridInicial) setRid(ridInicial)
  }, [rid, ridInicial])

  const consulta = useMikrotikAjustes(permitido)
  const consultaEstado = useEstadoReglasMikrotik(rid, permitido)

  const [wanList, setWanList] = React.useState('WAN')
  const [dnsIp, setDnsIp] = React.useState('')
  const [doble, setDoble] = React.useState(true)
  const [polAuto, setPolAuto] = React.useState(false)
  const [listas, setListas] = React.useState<Record<string, string>>({})
  const [acciones, setAcciones] = React.useState<Record<string, string>>({})
  const [limites, setLimites] = React.useState<Record<string, string>>({})
  const [reglasPropias, setReglasPropias] = React.useState<Record<string, string>>({})
  const [politicas, setPoliticas] = React.useState<Record<string, string>>({})
  const [accionesCambiadas, setAccionesCambiadas] = React.useState<Record<string, boolean>>({})
  const [inicializado, setInicializado] = React.useState(false)

  const [modalReglas, setModalReglas] = React.useState<ModalReglasEstado | null>(null)
  const [catQuitar, setCatQuitar] = React.useState<{ id: string; nombre: string } | null>(null)
  const [confirmarRecargar, setConfirmarRecargar] = React.useState(false)
  const [aviso, setAviso] = React.useState<{
    titulo: string
    mensaje: string
    tono: TonoAviso
  } | null>(null)

  React.useEffect(() => {
    if (!consulta.data || inicializado) return
    const cfg = consulta.data.configuracion ?? {}
    const wanCruda = cfg.ACCION_WAN_LIST ?? 'WAN'
    setWanList(wanCruda.toLowerCase() === 'ninguna' ? '' : wanCruda)
    setDnsIp(cfg.ACCION_DNS_IP ?? '')
    setDoble(Boolean(consulta.data.doble))
    setPolAuto(cfg.POL_AUTO === '1')

    const nListas: Record<string, string> = {}
    const nAcciones: Record<string, string> = {}
    const nLimites: Record<string, string> = {}
    const nReglas: Record<string, string> = {}
    const nPoliticas: Record<string, string> = {}

    for (const c of consulta.data.categorias) {
      nListas[c.id] = c.lista || LISTA_DEFECTO_CATEGORIA[c.id] || ''
      const claveAccion = `ACCION_${c.id.toUpperCase()}`
      const accGuardada = cfg[claveAccion]
      const validas = ACCIONES_POR_CATEGORIA[c.id] ?? []
      nAcciones[c.id] =
        accGuardada && validas.includes(accGuardada)
          ? accGuardada
          : (ACCION_DEFECTO_CATEGORIA[c.id] ?? 'nada')
      nLimites[c.id] = cfg[`ACCION_LIMITE_${c.id.toUpperCase()}`] ?? ''
      nReglas[c.id] = c.reglas ?? ''
      nPoliticas[c.id] = c.politica || 'nada'
    }
    nAcciones.atacantes =
      cfg.ACCION_ATACANTES && ACCIONES_POR_CATEGORIA.atacantes.includes(cfg.ACCION_ATACANTES)
        ? cfg.ACCION_ATACANTES
        : ACCION_DEFECTO_CATEGORIA.atacantes

    setListas(nListas)
    setAcciones(nAcciones)
    setLimites(nLimites)
    setReglasPropias(nReglas)
    setPoliticas(nPoliticas)
    setAccionesCambiadas({})
    setInicializado(true)
  }, [consulta.data, inicializado])

  React.useEffect(() => {
    if (consulta.error) {
      setAviso({
        titulo: 'No se pudo cargar MikroTik',
        mensaje:
          consulta.error instanceof ErrorApi
            ? consulta.error.mensaje
            : 'Error al consultar los ajustes de MikroTik.',
        tono: 'bad',
      })
    }
  }, [consulta.error])

  const refrescarEstadoRouter = () => {
    if (rid) {
      void queryClient.invalidateQueries({ queryKey: ['ajustes-mikrotik-estado', rid] })
    }
  }

  const mutGuardar = useMutation({
    mutationFn: () => {
      const cuerpo: Record<string, string | boolean> = {
        accion_wan_list: wanList.trim(),
        accion_dns_ip: dnsIp.trim(),
        accion_atacantes: acciones.atacantes ?? 'cortar-entrada',
        pol_auto: polAuto,
        doble,
      }
      for (const c of consulta.data?.categorias ?? []) {
        cuerpo[`lista_${c.id}`] = (listas[c.id] ?? '').trim()
        cuerpo[`accion_${c.id}`] = acciones[c.id] ?? ACCION_DEFECTO_CATEGORIA[c.id] ?? 'nada'
        if (c.id === 'minado' || c.id === 'p2p') {
          cuerpo[`limite_${c.id}`] = (limites[c.id] ?? '').trim()
        }
        if (acciones[c.id] === 'propias' || (reglasPropias[c.id] ?? '').trim()) {
          cuerpo[`reglas_${c.id}`] = reglasPropias[c.id] ?? ''
        }
        cuerpo[`pol_${c.id}`] = politicas[c.id] ?? 'nada'
      }
      return guardarMikrotikAjustes(cuerpo)
    },
    onSuccess: (res) => {
      setAccionesCambiadas({})
      void queryClient.invalidateQueries({ queryKey: ['ajustes-mikrotik'] })
      refrescarEstadoRouter()
      setAviso({
        titulo: 'Ajustes de MikroTik guardados',
        mensaje: res.mensaje || 'Ajustes de MikroTik guardados.',
        tono: 'ok',
      })
    },
    onError: (err) => {
      setAviso({
        titulo: 'No se pudo guardar MikroTik',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al guardar la configuración.',
        tono: 'bad',
      })
    },
  })

  const mutVer = useMutation({
    mutationFn: ({ cat, rid }: { cat: string; nombre: string; rid: string }) => verReglasMikrotik(rid, cat),
    onSuccess: (res, vars) => {
      setModalReglas({
        tipo: 'ver',
        cat: vars.cat,
        nombreCat: vars.nombre,
        rid: vars.rid,
        salida: parsearTextoMikrotik(res.ok, res.texto),
      })
    },
    onError: (err) => {
      setAviso({
        titulo: 'No se pudieron leer las reglas',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al consultar las reglas.',
        tono: 'bad',
      })
    },
  })

  const mutVerificar = useMutation({
    mutationFn: ({ cat, texto, rid }: { cat: string; nombre: string; texto: string; rid: string }) =>
      verificarReglasMikrotik(rid, cat, texto),
    onSuccess: (res, vars) => {
      setModalReglas({
        tipo: 'verificar',
        cat: vars.cat,
        nombreCat: vars.nombre,
        rid: vars.rid,
        salida: parsearTextoMikrotik(res.ok, res.texto),
      })
    },
    onError: (err) => {
      setAviso({
        titulo: 'Error al verificar las reglas',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'No se pudo verificar el bloque RouterOS.',
        tono: 'bad',
      })
    },
  })

  const mutPlan = useMutation({
    mutationFn: ({ cat, rid }: { cat: string; nombre: string; rid: string }) => planReglasMikrotik(rid, cat),
    onSuccess: (res, vars) => {
      setModalReglas({
        tipo: 'plan',
        cat: vars.cat,
        nombreCat: vars.nombre,
        rid: vars.rid,
        salida: parsearTextoMikrotik(res.ok, res.texto),
      })
    },
    onError: (err) => {
      setAviso({
        titulo: 'No se pudo calcular el plan',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al leer el plan de reglas.',
        tono: 'bad',
      })
    },
  })

  const mutAplicar = useMutation({
    mutationFn: ({ cat, rid }: { cat: string; nombre: string; rid: string }) => aplicarReglasMikrotik(rid, cat),
    onSuccess: (res, vars) => {
      refrescarEstadoRouter()
      setModalReglas({
        tipo: 'resultado',
        cat: vars.cat,
        nombreCat: vars.nombre,
        rid: vars.rid,
        salida: parsearTextoMikrotik(res.ok, res.texto),
      })
    },
    onError: (err) => {
      setModalReglas(null)
      setAviso({
        titulo: 'No se pudieron aplicar las reglas',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al aplicar las reglas en el router.',
        tono: 'bad',
      })
    },
  })

  const mutQuitar = useMutation({
    mutationFn: ({ id }: { id: string; nombre: string }) => quitarReglasMikrotik(rid, id),
    onSuccess: (res, vars) => {
      setCatQuitar(null)
      refrescarEstadoRouter()
      setModalReglas({
        tipo: 'resultado',
        cat: vars.id,
        nombreCat: vars.nombre,
        rid,
        salida: parsearTextoMikrotik(res.ok, res.texto),
      })
    },
    onError: (err) => {
      setCatQuitar(null)
      setAviso({
        titulo: 'No se pudieron quitar las reglas',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al quitar las reglas del router.',
        tono: 'bad',
      })
    },
  })

  const mutRecargar = useMutation({
    mutationFn: () => recargarListasMikrotik(rid),
    onSuccess: (res) => {
      setConfirmarRecargar(false)
      setModalReglas({
        tipo: 'resultado',
        cat: 'listas',
        nombreCat: 'Listas en el router',
        rid,
        salida: parsearTextoMikrotik(res.ok, res.texto),
      })
    },
    onError: (err) => {
      setConfirmarRecargar(false)
      setAviso({
        titulo: 'No se pudieron recargar las listas',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al recargar las listas en el router.',
        tono: 'bad',
      })
    },
  })

  if (!permitido) {
    return <SinPermisoAjuste permiso="ajustes.mikrotik" />
  }

  const categorias = consulta.data?.categorias ?? []
  const estadoMapa = consultaEstado.data?.estado ?? {}
  const errorGlobalEstado =
    typeof estadoMapa._error === 'string' ? estadoMapa._error : ''

  const renderChipEstadoReglas = (catId: string) => {
    if (accionesCambiadas[catId]) {
      return <Chip variante="muted">Sin guardar: guarda y vuelve a mirar</Chip>
    }
    if (!rid) {
      return <Chip variante="muted">Sin router seleccionado</Chip>
    }
    if (consultaEstado.isLoading) {
      return <Chip variante="muted">Comprobando…</Chip>
    }
    const raw = estadoMapa[catId]
    const obj: EstadoReglaClase | undefined =
      raw && typeof raw === 'object' ? (raw as EstadoReglaClase) : undefined
    if (errorGlobalEstado || !obj || obj.estado === 'error') {
      const motivo = errorGlobalEstado || obj?.msg || 'el router no contesta'
      return <Chip variante="muted">Sin comprobar: {motivo}</Chip>
    }
    if (obj.estado === 'aplicadas') {
      return (
        <Chip variante="ok">
          <Punto tono="ok" />
          Aplicadas
        </Chip>
      )
    }
    if (obj.estado === 'pendientes') {
      return (
        <Chip variante="bad">
          <Punto tono="bad" />
          No aplicadas · faltan {obj.cambios ?? 0} cambio(s)
        </Chip>
      )
    }
    if (obj.estado === 'apagado') {
      return <Chip variante="muted">Apagado en este punto: sin reglas</Chip>
    }
    return <Chip variante="muted">Sin reglas: esta acción no pone ninguna</Chip>
  }

  // blocklist.rsc es del punto elegido aquí, a la vista (antes tomaba el del selector de la cabecera,
  // que en Ajustes está oculto)
  const nodoBlocklistEfectivo =
    nodoBlocklist || (nodoActivo && (nodoActivo !== '_todos' || sesion?.puede_todos) ? nodoActivo : puntos[0]?.id || '')
  const qsBlocklist = nodoBlocklistEfectivo ? `?nodo=${encodeURIComponent(nodoBlocklistEfectivo)}` : ''
  const ocupadoAccion =
    mutVer.isPending || mutVerificar.isPending || mutPlan.isPending || mutAplicar.isPending

  const tieneErroresVerificador =
    modalReglas?.salida.hallazgos.some((h) => h.nivel === 'error') ?? false
  const hayCambiosEnPlan = (modalReglas?.salida.lineasRsc.length ?? 0) > 0
  const hayPendientesEnVer =
    modalReglas?.salida.reglasVista.some(
      (r) => r.estado === 'falta' || r.estado === 'distinta' || r.estado === 'sobra',
    ) ?? false

  return (
    <div className="space-y-5">
      <CabeceraAjuste
        titulo="MikroTik — cuarentena, reglas y listas"
        icono={Network}
        descripcion={
          <>
            Listas, acciones de firewall y políticas automáticas comunes a todos los puntos. La
            conexión API de cada router se configura en{' '}
            <Link to="/puntos" className="font-semibold text-brand hover:underline">
              Puntos
            </Link>
            , y la lista de exclusión de corte en{' '}
            <Link to="/exclusiones" className="font-semibold text-brand hover:underline">
              Exclusiones → Nunca bloquear
            </Link>
            .
          </>
        }
      />

      {consulta.isLoading ? (
        <Tarjeta>
          <TarjetaCuerpo className="flex items-center justify-center gap-2 py-12 text-sm text-ink-2">
            <Loader2 className="size-4 animate-spin" aria-hidden="true" />
            Cargando configuración de MikroTik…
          </TarjetaCuerpo>
        </Tarjeta>
      ) : (
        <>
          <Tarjeta>
            <TarjetaCabecera>
              <TarjetaTitulo>Router de referencia y descargas RouterOS (.rsc)</TarjetaTitulo>
            </TarjetaCabecera>
            <TarjetaCuerpo className="grid gap-4 lg:grid-cols-2">
              <div className="space-y-2">
                <label htmlFor="mk-router-select" className="block text-xs font-semibold text-ink-2">
                  Router (punto) sobre el que consultar o aplicar reglas
                </label>
                {puntos.length === 0 ? (
                  <p className="text-xs text-ink-3">
                    Todavía no hay puntos dados de alta. Crea el primero en{' '}
                    <Link to="/puntos" className="font-semibold text-brand hover:underline">
                      Puntos
                    </Link>
                    .
                  </p>
                ) : (
                  <div className="flex flex-wrap items-center gap-2">
                    <select
                      id="mk-router-select"
                      value={rid}
                      onChange={(e) => setRid(e.target.value)}
                      className="h-9 min-w-[14rem] cursor-pointer rounded-[8px] border border-line bg-surface px-2.5 text-sm text-ink focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/25"
                    >
                      {puntos.map((p) => (
                        <option key={p.id} value={p.id}>
                          {p.nombre} ({p.id})
                        </option>
                      ))}
                    </select>
                    <Boton
                      type="button"
                      variante="contorno"
                      tamano="sm"
                      disabled={!rid || consultaEstado.isFetching}
                      onClick={refrescarEstadoRouter}
                    >
                      <RefreshCw
                        className={`size-3.5 ${consultaEstado.isFetching ? 'animate-spin' : ''}`}
                        aria-hidden="true"
                      />
                      Comprobar estado
                    </Boton>
                    <Boton
                      type="button"
                      variante="contorno"
                      tamano="sm"
                      disabled={!rid || mutRecargar.isPending}
                      onClick={() => setConfirmarRecargar(true)}
                    >
                      Recargar listas en el router
                    </Boton>
                  </div>
                )}
                {rid && (
                  <p className="text-xs text-ink-3">
                    ¿Falta usuario o clave de la API? Configúrala en{' '}
                    <Link to={`/puntos/${rid}`} className="font-semibold text-brand hover:underline">
                      la ficha de {rid} →
                    </Link>
                  </p>
                )}
              </div>

              <div className="space-y-2 rounded-[10px] border border-line bg-surface-2 p-3.5">
                <span className="block text-xs font-bold text-ink">
                  Scripts RouterOS para importar con <code className="font-mono">/import</code>
                </span>
                <p className="text-xs text-ink-2">
                  Descarga las listas listas para RouterOS: destinos de mala reputación (bloqueo
                  preventivo C2/DROP, la misma para todos) y atacantes entrantes detectados por Suricata
                  en el punto que elijas.
                </p>
                {puntos.length > 0 && (
                  <div className="flex flex-wrap items-center gap-2">
                    <label htmlFor="mk-blocklist-punto" className="text-xs font-semibold text-ink-2">
                      Punto de blocklist.rsc
                    </label>
                    <select
                      id="mk-blocklist-punto"
                      value={nodoBlocklistEfectivo}
                      onChange={(e) => setNodoBlocklist(e.target.value)}
                      className="h-8 min-w-[12rem] cursor-pointer rounded-[8px] border border-line bg-surface px-2 text-xs text-ink focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/25"
                    >
                      {sesion?.puede_todos && <option value="_todos">Todos mis puntos</option>}
                      {puntos.map((p) => (
                        <option key={p.id} value={p.id}>
                          {p.nombre} ({p.id})
                        </option>
                      ))}
                    </select>
                  </div>
                )}
                <div className="flex flex-wrap gap-2 pt-1">
                  <a
                    href="/api/v1/mikrotik/destinos.rsc"
                    download="destinos.rsc"
                    className="inline-flex h-8 items-center gap-1.5 rounded-[8px] border border-line bg-surface px-3 text-xs font-semibold text-ink transition-colors hover:bg-surface-2"
                  >
                    <Download className="size-3.5 text-brand" aria-hidden="true" />
                    Descargar destinos.rsc
                  </a>
                  <a
                    href={`/api/v1/mikrotik/blocklist.rsc${qsBlocklist}`}
                    download="blocklist.rsc"
                    className="inline-flex h-8 items-center gap-1.5 rounded-[8px] border border-line bg-surface px-3 text-xs font-semibold text-ink transition-colors hover:bg-surface-2"
                  >
                    <Download className="size-3.5 text-brand" aria-hidden="true" />
                    Descargar blocklist.rsc
                  </a>
                </div>
              </div>
            </TarjetaCuerpo>
          </Tarjeta>

          <form
            onSubmit={(e) => {
              e.preventDefault()
              if (!inicializado) return
              mutGuardar.mutate()
            }}
            className="space-y-5"
          >
            <Tarjeta>
              <TarjetaCabecera>
                <TarjetaTitulo>Address-lists y reglas por categoría</TarjetaTitulo>
              </TarjetaCabecera>
              <TarjetaCuerpo className="space-y-4">
                <div className="max-w-md">
                  <label htmlFor="mk-wan-list" className="mb-1 block text-xs font-semibold text-ink-2">
                    Interface-list de tus WAN
                  </label>
                  <input
                    id="mk-wan-list"
                    type="text"
                    maxLength={64}
                    value={wanList}
                    onChange={(e) => setWanList(e.target.value)}
                    placeholder="vacío = sin esa condición"
                    className="h-9 w-full rounded-[8px] border border-line bg-surface px-3 font-mono text-sm text-ink placeholder:font-sans placeholder:text-ink-3 focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/25"
                  />
                  <p className="mt-1 text-xs text-ink-3">
                    Las plantillas de DNS y escaneo usan{' '}
                    <code className="font-mono">in-interface-list=!WAN</code>. Debe existir en el
                    router.
                  </p>
                </div>

                <div className="grid gap-4 lg:grid-cols-2">
                  {categorias.map((cat) => {
                    const acc = acciones[cat.id] ?? ACCION_DEFECTO_CATEGORIA[cat.id] ?? 'nada'
                    const opciones = ACCIONES_POR_CATEGORIA[cat.id] ?? ['nada']

                    return (
                      <div
                        key={cat.id}
                        className="space-y-2.5 rounded-[12px] border border-line bg-surface-2/60 p-3.5"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="text-sm font-bold text-ink">{cat.nombre}</span>
                          {renderChipEstadoReglas(cat.id)}
                        </div>

                        <div className="grid gap-2 sm:grid-cols-2">
                          <div>
                            <label
                              htmlFor={`mk-lista-${cat.id}`}
                              className="mb-1 block text-[11px] font-semibold text-ink-2"
                            >
                              Address-list
                            </label>
                            <input
                              id={`mk-lista-${cat.id}`}
                              type="text"
                              value={listas[cat.id] ?? ''}
                              onChange={(e) =>
                                setListas((prev) => ({ ...prev, [cat.id]: e.target.value }))
                              }
                              placeholder={LISTA_DEFECTO_CATEGORIA[cat.id]}
                              className="h-8 w-full rounded-[7px] border border-line bg-surface px-2.5 font-mono text-xs text-ink focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/25"
                            />
                          </div>

                          <div>
                            <label
                              htmlFor={`mk-accion-${cat.id}`}
                              className="mb-1 block text-[11px] font-semibold text-ink-2"
                            >
                              Acción en el router
                            </label>
                            <select
                              id={`mk-accion-${cat.id}`}
                              value={acc}
                              onChange={(e) => {
                                const val = e.target.value
                                setAcciones((prev) => ({ ...prev, [cat.id]: val }))
                                setAccionesCambiadas((prev) => ({ ...prev, [cat.id]: true }))
                              }}
                              className="h-8 w-full cursor-pointer rounded-[7px] border border-line bg-surface px-2 text-xs text-ink focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/25"
                            >
                              {opciones.map((op) => (
                                <option key={op} value={op}>
                                  {ACCIONES_MIKROTIK[op] ?? op}
                                </option>
                              ))}
                            </select>
                          </div>
                        </div>

                        {(cat.id === 'minado' || cat.id === 'p2p') && acc === 'limitar' && (
                          <div>
                            <label
                              htmlFor={`mk-limite-${cat.id}`}
                              className="mb-1 block text-[11px] font-semibold text-ink-2"
                            >
                              Límite de ancho de banda (queue tree max-limit)
                            </label>
                            <input
                              id={`mk-limite-${cat.id}`}
                              type="text"
                              value={limites[cat.id] ?? ''}
                              onChange={(e) =>
                                setLimites((prev) => ({ ...prev, [cat.id]: e.target.value }))
                              }
                              placeholder="p. ej. 2M"
                              className="h-8 w-48 rounded-[7px] border border-line bg-surface px-2.5 font-mono text-xs text-ink focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/25"
                            />
                          </div>
                        )}

                        {cat.id === 'dns' &&
                          (acc === 'dns-protegido' || acc === 'redirigir-dns') && (
                            <div>
                              <label
                                htmlFor="mk-dns-ip"
                                className="mb-1 block text-[11px] font-semibold text-ink-2"
                              >
                                IP del resolutor destino (vacío: Quad9 9.9.9.9 / propio router)
                              </label>
                              <input
                                id="mk-dns-ip"
                                type="text"
                                value={dnsIp}
                                onChange={(e) => setDnsIp(e.target.value)}
                                placeholder="9.9.9.9"
                                className="h-8 w-56 rounded-[7px] border border-line bg-surface px-2.5 font-mono text-xs text-ink focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/25"
                              />
                            </div>
                          )}

                        {acc === 'propias' && (
                          <div className="space-y-2">
                            <label
                              htmlFor={`mk-reglas-${cat.id}`}
                              className="block text-[11px] font-semibold text-ink-2"
                            >
                              Bloque RouterOS propio (usa {'{LISTA}'} para la address-list)
                            </label>
                            <textarea
                              id={`mk-reglas-${cat.id}`}
                              rows={5}
                              value={reglasPropias[cat.id] ?? ''}
                              onChange={(e) =>
                                setReglasPropias((prev) => ({
                                  ...prev,
                                  [cat.id]: e.target.value,
                                }))
                              }
                              placeholder={
                                '/ip firewall raw\nadd chain=prerouting action=drop src-address-list={LISTA} place-before=0'
                              }
                              className="w-full rounded-[8px] border border-line bg-surface p-2.5 font-mono text-xs leading-relaxed text-ink focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/25"
                            />
                            <Boton
                              type="button"
                              variante="contorno"
                              tamano="sm"
                              disabled={ocupadoAccion}
                              onClick={() =>
                                mutVerificar.mutate({
                                  cat: cat.id,
                                  nombre: cat.nombre,
                                  rid,
                                  texto: reglasPropias[cat.id] ?? '',
                                })
                              }
                            >
                              <CheckCircle2 className="size-3.5" aria-hidden="true" />
                              Verificar mis reglas
                            </Boton>
                          </div>
                        )}

                        <div className="flex flex-wrap gap-1.5 pt-1">
                          <Boton
                            type="button"
                            variante="contorno"
                            tamano="sm"
                            disabled={ocupadoAccion}
                            onClick={() => mutVer.mutate({ cat: cat.id, nombre: cat.nombre, rid })}
                          >
                            <Eye className="size-3.5" aria-hidden="true" />
                            Ver reglas
                          </Boton>
                          <Boton
                            type="button"
                            variante="contorno"
                            tamano="sm"
                            disabled={!rid || ocupadoAccion}
                            onClick={() => mutPlan.mutate({ cat: cat.id, nombre: cat.nombre, rid })}
                          >
                            <Play className="size-3.5" aria-hidden="true" />
                            Plan / Aplicar
                          </Boton>
                          <Boton
                            type="button"
                            variante="contorno"
                            tamano="sm"
                            disabled={!rid || ocupadoAccion}
                            onClick={() => setCatQuitar({ id: cat.id, nombre: cat.nombre })}
                          >
                            <Trash2 className="size-3.5 text-bad" aria-hidden="true" />
                            Quitar reglas
                          </Boton>
                        </div>
                      </div>
                    )
                  })}

                  {/* Lista especial Atacantes de internet */}
                  <div className="space-y-2.5 rounded-[12px] border border-line bg-surface-2/60 p-3.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-sm font-bold text-ink">Atacantes de internet</span>
                      {renderChipEstadoReglas('atacantes')}
                    </div>
                    <div className="grid gap-2 sm:grid-cols-2">
                      <div>
                        <span className="mb-1 block text-[11px] font-semibold text-ink-2">
                          Address-list fija
                        </span>
                        <input
                          type="text"
                          value="suricata-atacantes"
                          readOnly
                          aria-label="Address-list de atacantes de internet"
                          className="h-8 w-full rounded-[7px] border border-line bg-surface-2 px-2.5 font-mono text-xs text-ink-2"
                        />
                      </div>
                      <div>
                        <label
                          htmlFor="mk-accion-atacantes"
                          className="mb-1 block text-[11px] font-semibold text-ink-2"
                        >
                          Acción en el router
                        </label>
                        <select
                          id="mk-accion-atacantes"
                          value={acciones.atacantes ?? 'cortar-entrada'}
                          onChange={(e) => {
                            const val = e.target.value
                            setAcciones((prev) => ({ ...prev, atacantes: val }))
                            setAccionesCambiadas((prev) => ({ ...prev, atacantes: true }))
                          }}
                          className="h-8 w-full cursor-pointer rounded-[7px] border border-line bg-surface px-2 text-xs text-ink focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/25"
                        >
                          {ACCIONES_POR_CATEGORIA.atacantes.map((op) => (
                            <option key={op} value={op}>
                              {ACCIONES_MIKROTIK[op] ?? op}
                            </option>
                          ))}
                        </select>
                      </div>
                    </div>
                    <p className="text-xs text-ink-3">
                      Corta solo conexiones nuevas (<code className="font-mono">connection-state=new</code>) en{' '}
                      <code className="font-mono">/ip firewall filter</code>. Qué puntos envían la
                      lista se activa en la ficha de cada punto.
                    </p>
                    <div className="flex flex-wrap gap-1.5 pt-1">
                      <Boton
                        type="button"
                        variante="contorno"
                        tamano="sm"
                        disabled={ocupadoAccion}
                        onClick={() =>
                          mutVer.mutate({ cat: 'atacantes', nombre: 'Atacantes de internet', rid })
                        }
                      >
                        <Eye className="size-3.5" aria-hidden="true" />
                        Ver reglas
                      </Boton>
                      <Boton
                        type="button"
                        variante="contorno"
                        tamano="sm"
                        disabled={!rid || ocupadoAccion}
                        onClick={() =>
                          mutPlan.mutate({ cat: 'atacantes', nombre: 'Atacantes de internet', rid })
                        }
                      >
                        <Play className="size-3.5" aria-hidden="true" />
                        Plan / Aplicar
                      </Boton>
                      <Boton
                        type="button"
                        variante="contorno"
                        tamano="sm"
                        disabled={!rid || ocupadoAccion}
                        onClick={() =>
                          setCatQuitar({ id: 'atacantes', nombre: 'Atacantes de internet' })
                        }
                      >
                        <Trash2 className="size-3.5 text-bad" aria-hidden="true" />
                        Quitar reglas
                      </Boton>
                    </div>
                  </div>
                </div>
              </TarjetaCuerpo>
            </Tarjeta>

            <Tarjeta>
              <TarjetaCabecera>
                <TarjetaTitulo>Políticas automáticas por clase de abuso</TarjetaTitulo>
              </TarjetaCabecera>
              <TarjetaCuerpo className="space-y-4">
                <p className="text-xs text-ink-2">
                  Define desde qué nivel de riesgo actúa solo el panel para cada clase de CPE. La
                  cuarentena de abonados no caduca por tiempo: el CPE sale solo cuando deja de
                  emitir tráfico malicioso (o al quitarlo manualmente en Cuarentena).
                </p>

                <div className="grid gap-3 sm:grid-cols-2">
                  {categorias.map((cat) => (
                    <div key={cat.id}>
                      <label
                        htmlFor={`mk-pol-${cat.id}`}
                        className="mb-1 block text-xs font-semibold text-ink-2"
                      >
                        {cat.nombre}{' '}
                        <span className="font-mono font-normal text-ink-3">
                          · {listas[cat.id] || cat.lista}
                        </span>
                      </label>
                      <select
                        id={`mk-pol-${cat.id}`}
                        value={politicas[cat.id] ?? 'nada'}
                        onChange={(e) =>
                          setPoliticas((prev) => ({ ...prev, [cat.id]: e.target.value }))
                        }
                        className="h-9 w-full cursor-pointer rounded-[8px] border border-line bg-surface px-2.5 text-sm text-ink focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/25"
                      >
                        {POLITICAS_CLASE.map((p) => (
                          <option key={p.valor} value={p.valor}>
                            {p.etiqueta}
                          </option>
                        ))}
                      </select>
                    </div>
                  ))}
                </div>

                <div className="space-y-2.5 border-t border-line-2 pt-3">
                  <label className="flex cursor-pointer items-start gap-2.5 text-xs text-ink">
                    <input
                      type="checkbox"
                      checked={polAuto}
                      onChange={(e) => setPolAuto(e.target.checked)}
                      className="mt-0.5 size-4 shrink-0 accent-brand"
                    />
                    <span>
                      <strong>Aplicar políticas automáticamente</strong> — el panel envía y libera
                      del MikroTik según la clase y banda de riesgo de cada CPE (incluye el barrido
                      rápido de infecciones confirmadas para Botnet / CnC).
                    </span>
                  </label>

                  <label className="flex cursor-pointer items-start gap-2.5 text-xs text-ink">
                    <input
                      type="checkbox"
                      checked={doble}
                      onChange={(e) => setDoble(e.target.checked)}
                      className="mt-0.5 size-4 shrink-0 accent-brand"
                    />
                    <span>
                      <strong>Doble señal para confirmar infección</strong> — exige al menos 2
                      indicios independientes (repetición, varias firmas, fan-out, volumen o C2
                      activo) para reducir falsos positivos.
                    </span>
                  </label>
                </div>

                {consulta.isError && !inicializado && (
                  <p role="alert" className="text-xs font-medium text-bad">
                    No se pudo cargar la configuración guardada; no se puede guardar. Recarga la página
                    para reintentar.
                  </p>
                )}

                <div className="flex justify-end pt-1">
                  <Boton type="submit" disabled={!inicializado || mutGuardar.isPending}>
                    {mutGuardar.isPending ? 'Guardando…' : 'Guardar configuración de MikroTik'}
                  </Boton>
                </div>
              </TarjetaCuerpo>
            </Tarjeta>
          </form>

          {puede('puntos.atacantes') && (consulta.data?.atacantes_puntos?.length ?? 0) > 0 && (
            <TablaAtacantesPuntos
              filas={consulta.data?.atacantes_puntos ?? []}
              lista={consulta.data?.atacantes_lista || 'suricata-atacantes'}
            />
          )}
        </>
      )}

      <Modal
        abierto={modalReglas !== null}
        onCerrar={() => setModalReglas(null)}
        titulo={
          modalReglas
            ? `${
                modalReglas.tipo === 'ver'
                  ? 'Reglas RouterOS'
                  : modalReglas.tipo === 'verificar'
                    ? 'Verificación de reglas'
                    : modalReglas.tipo === 'plan'
                      ? 'Plan de cambios en el router'
                      : 'Resultado en el router'
              } · ${modalReglas.nombreCat}`
            : 'Reglas RouterOS'
        }
        tamano="lg"
        pie={
          <>
            <Boton
              variante="contorno"
              onClick={() => setModalReglas(null)}
              disabled={mutAplicar.isPending || mutPlan.isPending}
            >
              Cerrar
            </Boton>
            {modalReglas?.tipo === 'ver' && hayPendientesEnVer && rid && (
              <Boton
                disabled={mutPlan.isPending}
                onClick={() =>
                  mutPlan.mutate({ cat: modalReglas.cat, nombre: modalReglas.nombreCat, rid: modalReglas.rid })
                }
              >
                Ver plan para aplicar
              </Boton>
            )}
            {modalReglas?.tipo === 'plan' &&
              modalReglas.salida.ok &&
              hayCambiosEnPlan &&
              !tieneErroresVerificador && (
                <Boton
                  disabled={mutAplicar.isPending}
                  onClick={() =>
                    mutAplicar.mutate({ cat: modalReglas.cat, nombre: modalReglas.nombreCat, rid: modalReglas.rid })
                  }
                >
                  {mutAplicar.isPending ? 'Aplicando…' : 'Aplicar en el router'}
                </Boton>
              )}
          </>
        }
      >
        {modalReglas && (
          <div className="space-y-3 text-xs">
            <div
              className={
                modalReglas.salida.ok
                  ? 'rounded-[8px] border border-line bg-surface-2 px-3 py-2 text-ink-2'
                  : 'rounded-[8px] border border-bad/30 bg-bad-soft px-3 py-2 font-medium text-bad'
              }
            >
              {modalReglas.salida.cabecera}
            </div>

            {modalReglas.salida.hallazgos.length > 0 && (
              <ul className="space-y-1.5 rounded-[8px] border border-line p-3">
                {modalReglas.salida.hallazgos.map((h, i) => (
                  <li
                    key={i}
                    className={
                      h.nivel === 'error'
                        ? 'text-bad'
                        : h.nivel === 'aviso'
                          ? 'text-warn'
                          : 'text-ink-2'
                    }
                  >
                    {h.nivel === 'error' && <strong className="mr-1">Error:</strong>}
                    {h.nivel === 'aviso' && <strong className="mr-1">Aviso:</strong>}
                    {h.texto}
                  </li>
                ))}
              </ul>
            )}

            {modalReglas.salida.reglasVista.length > 0 && (
              <ul className="space-y-2">
                {modalReglas.salida.reglasVista.map((r, i) => {
                  const est = ESTADO_REGLA_INFO[r.estado] ?? ESTADO_REGLA_INFO['?']
                  return (
                    <li key={i} className="rounded-[8px] border border-line-2 p-2.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <Punto tono={est.tono} className="text-xs font-semibold text-ink">
                          {r.descripcion || `Regla ${i + 1}`}
                        </Punto>
                        <span className="text-ink-2">· {est.texto}</span>
                      </div>
                      <code className="mt-1 block break-all font-mono text-[11.5px] text-ink-2">
                        {r.comando}
                      </code>
                    </li>
                  )
                })}
              </ul>
            )}

            {modalReglas.salida.bloqueRouterOs ? (
              <div className="space-y-1.5">
                <span className="block text-[11px] font-semibold uppercase tracking-wider text-ink-3">
                  Texto RouterOS
                </span>
                <Copiar texto={modalReglas.salida.bloqueRouterOs} bloque />
              </div>
            ) : (
              modalReglas.salida.ok &&
              modalReglas.tipo === 'plan' && (
                <p className="text-ink-2">El router ya tiene exactamente estas reglas.</p>
              )
            )}
          </div>
        )}
      </Modal>

      <Confirmar
        abierto={catQuitar !== null}
        onCerrar={() => setCatQuitar(null)}
        onConfirmar={() => {
          if (catQuitar) mutQuitar.mutate(catQuitar)
        }}
        titulo={catQuitar ? `Quitar del router las reglas de ${catQuitar.nombre}` : 'Quitar reglas'}
        mensaje={
          catQuitar
            ? `Se quitarán del router ${rid} únicamente las reglas creadas por el panel para esta clase (comment Suricata:${catQuitar.id}:*). La address-list y sus IPs se conservan.`
            : ''
        }
        textoConfirmar="Quitar reglas"
        peligro
        ocupado={mutQuitar.isPending}
      />

      <Confirmar
        abierto={confirmarRecargar}
        onCerrar={() => setConfirmarRecargar(false)}
        onConfirmar={() => mutRecargar.mutate()}
        titulo="Recargar las listas en el router"
        mensaje={`Se volverán a cargar en el router ${rid} las IPs que el panel tiene en cuarentena y que falten en su address-list. Las que ya están no se tocan ni se quita nada.`}
        textoConfirmar="Recargar"
        ocupado={mutRecargar.isPending}
      />

      <Aviso
        abierto={aviso !== null}
        onCerrar={() => setAviso(null)}
        titulo={aviso?.titulo ?? ''}
        mensaje={aviso?.mensaje ?? ''}
        tono={aviso?.tono ?? 'info'}
      />
    </div>
  )
}
