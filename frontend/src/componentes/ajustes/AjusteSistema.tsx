import * as React from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Download,
  Loader2,
  RefreshCw,
  RotateCcw,
  Search,
  Shield,
  XCircle,
} from 'lucide-react'
import { useNavigate } from 'react-router-dom'
import {
  actualizarReglasSuricata,
  buscarActualizacionAhora,
  pedirActualizacionPanel,
  useActualizacion,
} from '../../api/ajustes'
import { ErrorApi } from '../../api/cliente'
import { cambiarVentanaResumen, obtenerEstadoResumen } from '../../api/resumen'
import { useSesion } from '../../contexto/SesionContexto'
import { Aviso, type TonoAviso } from '../ui/Aviso'
import { Boton } from '../ui/Boton'
import { Chip } from '../ui/Chip'
import { Confirmar } from '../ui/Confirmar'
import { Copiar } from '../ui/Copiar'
import { EstadoVacio, Tabla, Td, Th } from '../ui/Tabla'
import { Tarjeta, TarjetaCabecera, TarjetaCuerpo, TarjetaTitulo } from '../ui/Tarjeta'
import { CabeceraAjuste, SinPermisoAjuste, formatearFechaAjuste } from './CabeceraAjuste'
import { formatearFechaHora } from '../../lib/fechas'

/** Sub-ruta `/ajustes/reglas`: actualización inmediata de reglas de Suricata. */
export function AjusteReglas() {
  const { puede } = useSesion()
  const permitido = puede('ajustes.reglas')

  const [confirmar, setConfirmar] = React.useState(false)
  const [aviso, setAviso] = React.useState<{
    titulo: string
    mensaje: string
    tono: TonoAviso
  } | null>(null)

  const mutActualizar = useMutation({
    mutationFn: () => actualizarReglasSuricata(),
    onSuccess: () => {
      setConfirmar(false)
      setAviso({
        titulo: 'Actualización de reglas iniciada',
        mensaje:
          'El orquestador está descargando ET Open, validando la base de conocimiento con Suricata y reiniciando los puntos de uno en uno. El resultado quedará en el Registro.',
        tono: 'ok',
      })
    },
    onError: (err) => {
      setConfirmar(false)
      setAviso({
        titulo: 'No se pudo iniciar la actualización',
        mensaje:
          err instanceof ErrorApi
            ? err.mensaje
            : 'Error al solicitar la actualización de reglas.',
        tono: 'bad',
      })
    },
  })

  if (!permitido) {
    return <SinPermisoAjuste permiso="ajustes.reglas" />
  }

  return (
    <div className="space-y-5">
      <CabeceraAjuste
        titulo="Reglas de Suricata"
        icono={Shield}
        descripcion="El orquestador actualiza automáticamente las firmas de Suricata una vez al día para todos los puntos. Desde aquí puedes forzar una descarga y validación inmediata sin esperar al ciclo diario."
      />

      <Tarjeta className="max-w-3xl">
        <TarjetaCabecera>
          <TarjetaTitulo>Base de conocimiento (ET Open + reglas propias)</TarjetaTitulo>
        </TarjetaCabecera>
        <TarjetaCuerpo className="space-y-4 text-xs leading-relaxed text-ink-2">
          <p>
            El proceso descarga el catálogo público <strong className="text-ink">ET Open</strong>{' '}
            (~40.000 firmas de botnets, C2, troyanos, exploits y escaneos), incorpora las reglas
            propias de abuso saliente y los dominios activos de los feeds, y valida el conjunto con{' '}
            <code className="rounded bg-surface-2 px-1 font-mono">suricata -T</code> antes de
            publicarlo.
          </p>
          <p>
            Si la descarga o la validación fallan, <strong className="text-ink">se conservan las reglas anteriores</strong>{' '}
            para que ningún punto quede desprotegido. Tras publicar una versión válida, el
            orquestador reinicia el Suricata de cada punto de uno en uno.
          </p>
          <div className="pt-1">
            <Boton
              type="button"
              disabled={mutActualizar.isPending}
              onClick={() => setConfirmar(true)}
            >
              <RefreshCw
                className={`size-4 ${mutActualizar.isPending ? 'animate-spin' : ''}`}
                aria-hidden="true"
              />
              {mutActualizar.isPending
                ? 'Solicitando actualización…'
                : 'Actualizar base de conocimiento'}
            </Boton>
          </div>
        </TarjetaCuerpo>
      </Tarjeta>

      <Confirmar
        abierto={confirmar}
        onCerrar={() => setConfirmar(false)}
        onConfirmar={() => mutActualizar.mutate()}
        titulo="Actualizar reglas de Suricata"
        mensaje="Se forzará ahora la descarga, validación y recarga en serie de los sensores Suricata de todos los puntos."
        textoConfirmar="Actualizar reglas"
        ocupado={mutActualizar.isPending}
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

function formatearEpoch(epochS: number | undefined): string {
  return formatearFechaHora(epochS, { vacio: '' })
}

/** Sub-ruta `/ajustes/actualizar`: versión instalada, búsqueda en GitHub, solicitud y avance con sondeo. */
export function AjusteActualizar() {
  const { sesion, puede } = useSesion()
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const permitido = puede('ajustes.actualizar')

  const [opId, setOpId] = React.useState('')
  const [confirmarCommit, setConfirmarCommit] = React.useState<string | null>(null)
  const [aviso, setAviso] = React.useState<{
    titulo: string
    mensaje: string
    tono: TonoAviso
  } | null>(null)

  const consulta = useActualizacion(opId, permitido)

  React.useEffect(() => {
    if (consulta.error) {
      setAviso({
        titulo: 'No se pudo consultar el estado de actualización',
        mensaje:
          consulta.error instanceof ErrorApi
            ? consulta.error.mensaje
            : 'Error al consultar las actualizaciones.',
        tono: 'bad',
      })
    }
  }, [consulta.error])

  const mutBuscar = useMutation({
    mutationFn: () => buscarActualizacionAhora(),
    onSuccess: (res) => {
      void queryClient.invalidateQueries({ queryKey: ['ajustes-actualizacion'] })
      if (res.busqueda.error && !res.busqueda.disponible) {
        setAviso({
          titulo: 'No se pudo consultar GitHub',
          mensaje: res.busqueda.error,
          tono: 'bad',
        })
      } else {
        setAviso({
          titulo: res.busqueda.disponible ? 'Actualización disponible' : 'Panel al día',
          mensaje: res.busqueda.disponible
            ? 'Hay una versión nueva disponible en la rama principal.'
            : 'Ya estás en la última versión disponible.',
          tono: 'ok',
        })
      }
    },
    onError: (err) => {
      setAviso({
        titulo: 'No se pudo buscar actualizaciones',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al consultar nuevas versiones.',
        tono: 'bad',
      })
    },
  })

  const mutPedir = useMutation({
    mutationFn: (commit: string) => pedirActualizacionPanel(commit),
    onSuccess: (res) => {
      setConfirmarCommit(null)
      setOpId(res.op_id)
      void queryClient.invalidateQueries({ queryKey: ['ajustes-actualizacion'] })
    },
    onError: (err) => {
      setConfirmarCommit(null)
      setAviso({
        titulo: 'No se pudo pedir la actualización',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al solicitar la actualización.',
        tono: 'bad',
      })
    },
  })

  if (!permitido) {
    return <SinPermisoAjuste permiso="ajustes.actualizar" />
  }

  const busqueda = consulta.data?.busqueda ?? {}
  const avance = consulta.data?.avance ?? {}
  const op = consulta.data?.op
  const tieneBusqueda = Object.keys(busqueda).length > 0
  const disponible = Boolean(busqueda.disponible && busqueda.objetivo)
  const instalada = busqueda.instalada || sesion?.version || '—'
  const historial = busqueda.historial ?? []
  const mejoras = busqueda.mejoras ?? []

  const enCurso =
    avance.estado === 'en_curso' ||
    Boolean(opId && (!avance.estado || avance.id !== opId) && op?.estado !== 'terminada')

  const renderIconoPaso = (estadoPaso: string) => {
    if (estadoPaso === 'ok') return <CheckCircle2 className="size-4 text-ok" aria-hidden="true" />
    if (estadoPaso === 'fallo') return <XCircle className="size-4 text-bad" aria-hidden="true" />
    if (estadoPaso === 'en_curso')
      return <Loader2 className="size-4 animate-spin text-brand" aria-hidden="true" />
    if (estadoPaso === 'revertido')
      return <RotateCcw className="size-4 text-warn" aria-hidden="true" />
    return <span className="inline-block size-3.5 rounded-full border border-line" aria-hidden="true" />
  }

  return (
    <div className="space-y-5">
      <CabeceraAjuste
        titulo="Actualizar el panel"
        icono={Download}
        descripcion="Consulta cambios nuevos en la rama principal de GitHub y solicita al orquestador actualizar el panel y el orquestador con respaldo previo y vuelta atrás automática si algo falla. Los contenedores de los puntos (VPN y Suricata) no se interrumpen."
      />

      {consulta.isLoading ? (
        <Tarjeta>
          <TarjetaCuerpo className="flex items-center justify-center gap-2 py-12 text-sm text-ink-2">
            <Loader2 className="size-4 animate-spin" aria-hidden="true" />
            Cargando información de versión…
          </TarjetaCuerpo>
        </Tarjeta>
      ) : (
        <>
          <Tarjeta>
            <TarjetaCabecera>
              <div>
                <span className="text-[11px] font-bold uppercase tracking-wider text-ink-3">
                  Versión instalada
                </span>
                <div className="mt-0.5 flex items-center gap-2">
                  <span className="font-mono text-xl font-extrabold text-ink">{instalada}</span>
                  {sesion?.version && sesion.version !== instalada && (
                    <span className="font-mono text-xs text-ink-3">(panel {sesion.version})</span>
                  )}
                </div>
              </div>

              {!tieneBusqueda ? (
                <Chip variante="warn">sin buscar</Chip>
              ) : disponible ? (
                <Chip variante="ok">hay una versión nueva</Chip>
              ) : busqueda.error ? (
                <Chip variante="warn">sin verificar</Chip>
              ) : (
                <Chip variante="muted">estás al día</Chip>
              )}
            </TarjetaCabecera>

            <TarjetaCuerpo className="space-y-4">
              <div className="rounded-[10px] border border-line bg-surface-2 p-3.5 text-xs">
                <div className="font-semibold text-ink">
                  {!tieneBusqueda
                    ? 'Aún no se ha buscado: pulsa «Buscar actualizaciones».'
                    : disponible
                      ? `Hay actualizaciones disponibles${busqueda.n ? ` (${busqueda.n} cambio(s) en main)` : ''}.`
                      : busqueda.error
                        ? `No se pudo consultar GitHub: ${busqueda.error}`
                        : 'Estás en la última versión.'}
                </div>
                {busqueda.ultimo && (
                  <p className="mt-1 text-ink-2">
                    Último cambio en GitHub: <strong className="text-ink">{busqueda.ultimo}</strong>
                    {busqueda.fecha ? ` (${formatearFechaAjuste(busqueda.fecha)})` : ''}
                  </p>
                )}
                {busqueda.checked ? (
                  <p className="mt-1 text-ink-3">
                    Última búsqueda: {formatearEpoch(busqueda.checked)}
                  </p>
                ) : null}
              </div>

              {disponible && mejoras.length > 0 && (
                <div className="space-y-1.5">
                  <span className="block text-xs font-bold text-ink">Mejoras incluidas:</span>
                  <ul className="space-y-1 rounded-[10px] border border-ok/30 bg-ok-soft/60 p-3 text-xs text-ink">
                    {mejoras.map((m, idx) => (
                      <li key={idx} className="flex items-start gap-2">
                        <CheckCircle2 className="mt-0.5 size-3.5 shrink-0 text-ok" aria-hidden="true" />
                        <span>{m}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              <div className="flex flex-wrap items-center gap-2.5">
                {/* sin nada nuevo el botón queda desactivado (el user, 2026-12-26) */}
                {!enCurso && (
                  <Boton
                    type="button"
                    variante="primario"
                    disabled={!disponible || mutPedir.isPending}
                    title={disponible ? undefined : 'Estás en la última versión'}
                    onClick={() => {
                      if (disponible && busqueda.objetivo) setConfirmarCommit(busqueda.objetivo)
                    }}
                  >
                    <Download className="size-4" aria-hidden="true" />
                    Actualizar ahora
                  </Boton>
                )}

                <Boton
                  type="button"
                  variante="contorno"
                  disabled={mutBuscar.isPending || enCurso}
                  onClick={() => mutBuscar.mutate()}
                >
                  <Search className="size-4" aria-hidden="true" />
                  {mutBuscar.isPending ? 'Buscando…' : 'Buscar actualizaciones'}
                </Boton>
              </div>

              {/* Última actualización finalizada */}
              {!enCurso && avance.estado && (
                <div
                  className={
                    avance.estado === 'ok'
                      ? 'rounded-[10px] border border-ok/30 bg-ok-soft p-3 text-xs text-ink'
                      : avance.estado === 'revertida'
                        ? 'rounded-[10px] border border-warn/30 bg-warn-soft p-3 text-xs text-ink'
                        : 'rounded-[10px] border border-bad/30 bg-bad-soft p-3 text-xs text-bad'
                  }
                >
                  {avance.estado === 'ok' ? (
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span>
                        ✓ Actualizado de{' '}
                        <strong className="font-mono">{(avance.desde || '?').slice(0, 7)}</strong> a{' '}
                        <strong className="font-mono">{(avance.a || '?').slice(0, 7)}</strong>
                        {avance.quien ? ` por ${avance.quien.split(':').pop()}` : ''}
                        {avance.fin || avance.ts
                          ? ` (${formatearEpoch(avance.fin || avance.ts)})`
                          : ''}
                        .
                      </span>
                      {opId && (
                        <Boton type="button" tamano="sm" onClick={() => navigate('/')}>
                          Ir a En vivo
                        </Boton>
                      )}
                    </div>
                  ) : avance.estado === 'revertida' ? (
                    <span>
                      ⚠ La actualización a{' '}
                      <strong className="font-mono">{(avance.a || '?').slice(0, 7)}</strong> falló y
                      se volvió automáticamente a la versión anterior. {avance.mensaje || ''}
                    </span>
                  ) : (
                    <span>
                      ⚠ La actualización no terminó correctamente:{' '}
                      {avance.mensaje || 'revisa journalctl -u ids-actualizar en el servidor.'}
                    </span>
                  )}
                </div>
              )}
            </TarjetaCuerpo>
          </Tarjeta>

          {/* Tarjeta de avance con sondeo cada 2 s */}
          {(enCurso || (avance.pasos && avance.pasos.length > 0)) && (
            <Tarjeta>
              <TarjetaCabecera>
                <div className="flex items-center gap-2">
                  {enCurso && <Loader2 className="size-4 animate-spin text-brand" aria-hidden="true" />}
                  <TarjetaTitulo>
                    {enCurso ? 'Actualizando el panel…' : 'Pasos de la última actualización'}
                  </TarjetaTitulo>
                </div>
                {enCurso && <Chip variante="default">Sondeando cada 2 s</Chip>}
              </TarjetaCabecera>
              <TarjetaCuerpo className="space-y-3">
                {enCurso && (
                  <p className="text-xs text-ink-2">
                    {op?.estado === 'pendiente'
                      ? `Esperando en la cola del orquestador${op.delante ? ` (${op.delante} orden(es) delante)` : ''}…`
                      : avance.mensaje ||
                        'Descargando, compilando y aplicando en el servidor. Cuando el panel se reinicie dejará de contestar unos segundos.'}
                  </p>
                )}
                {avance.pasos && avance.pasos.length > 0 && (
                  <ul className="space-y-1.5">
                    {avance.pasos.map((paso, idx) => (
                      <li
                        key={`${paso.nombre}-${idx}`}
                        className="flex items-center gap-2.5 rounded-[8px] border border-line-2 bg-surface-2 px-3 py-2 text-xs text-ink"
                      >
                        {renderIconoPaso(paso.estado)}
                        <span className="font-medium">{paso.nombre}</span>
                      </li>
                    ))}
                  </ul>
                )}
              </TarjetaCuerpo>
            </Tarjeta>
          )}

          <Tarjeta>
            <TarjetaCabecera>
              <TarjetaTitulo>Historial de cambios (rama main)</TarjetaTitulo>
            </TarjetaCabecera>
            {historial.length === 0 ? (
              <TarjetaCuerpo>
                <EstadoVacio
                  titulo="Sin historial cargado todavía"
                  descripcion="Pulsa «Buscar actualizaciones» para consultar los últimos cambios en GitHub."
                />
              </TarjetaCuerpo>
            ) : (
              <Tabla pareja id="ajustes-historial-cambios">
                <thead>
                  <tr>
                    <Th peso={0.9}>Estado</Th>
                    <Th>Commit</Th>
                    <Th peso={4.5}>Cambio</Th>
                    <Th peso={1.4}>Fecha</Th>
                  </tr>
                </thead>
                <tbody>
                  {historial.map((c) => (
                    <tr key={c.sha}>
                      <Td valor={c.nuevo ? 'Nuevo' : 'Instalado'}>
                        {c.nuevo ? (
                          <Chip variante="ok">Nuevo</Chip>
                        ) : (
                          <span className="text-xs text-ink-3">Instalado</span>
                        )}
                      </Td>
                      <Td valor={c.sha}>
                        <Copiar texto={c.sha} flotante className="text-xs" />
                      </Td>
                      <Td valor={c.asunto} className="text-xs text-ink" title={c.asunto}>
                        {c.asunto}
                      </Td>
                      <Td valor={c.fecha} className="font-mono text-xs text-ink-2">
                        {formatearFechaAjuste(c.fecha)}
                      </Td>
                    </tr>
                  ))}
                </tbody>
              </Tabla>
            )}
          </Tarjeta>
        </>
      )}

      <Confirmar
        abierto={confirmarCommit !== null}
        onCerrar={() => setConfirmarCommit(null)}
        onConfirmar={() => {
          if (confirmarCommit) mutPedir.mutate(confirmarCommit)
        }}
        titulo="Actualizar el panel y el orquestador"
        mensaje="Se descargará la versión seleccionada de GitHub, se construirá en el servidor solo lo que haya cambiado (panel, web o DNS), con respaldo previo en /root/backups, y se reiniciará solo eso. Los puntos (VPN y Suricata) siguen funcionando. Si algo falla, vuelve solo a la versión actual."
        textoConfirmar="Actualizar"
        ocupado={mutPedir.isPending}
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

const OPCIONES_VENTANA = [
  { min: 30, etiqueta: '30 minutos', nota: 'Solo actividad inmediata (reduce visibilidad de persistencia)' },
  { min: 60, etiqueta: '1 hora', nota: 'Seguimiento tras limpiar un abonado' },
  { min: 180, etiqueta: '3 horas', nota: 'Tramo corto de operación' },
  { min: 360, etiqueta: '6 horas', nota: 'Media jornada' },
  { min: 720, etiqueta: '12 horas', nota: 'Jornada completa' },
  { min: 1440, etiqueta: '24 horas', nota: 'Recomendada por defecto para detección completa' },
] as const

/** Sub-ruta `/ajustes/ventana`: ventana temporal del resumen en vivo. */
export function AjusteVentana() {
  const { nodoActivo, puede } = useSesion()
  const queryClient = useQueryClient()
  const permitido = puede('ajustes.ventana')

  const consultaEstado = useQuery({
    queryKey: ['resumen-estado', nodoActivo],
    queryFn: () => obtenerEstadoResumen(nodoActivo || undefined),
    enabled: permitido,
    refetchInterval: (q) => (q.state.data?.pendiente ? 2_000 : false),
    refetchIntervalInBackground: false,
  })

  const [elegida, setElegida] = React.useState<number>(1440)
  const [inicializado, setInicializado] = React.useState(false)
  const [aviso, setAviso] = React.useState<{
    titulo: string
    mensaje: string
    tono: TonoAviso
  } | null>(null)

  React.useEffect(() => {
    if (consultaEstado.data?.elegida && !inicializado) {
      setElegida(consultaEstado.data.elegida)
      setInicializado(true)
    }
  }, [consultaEstado.data?.elegida, inicializado])

  const mutGuardar = useMutation({
    mutationFn: (minutos: number) => cambiarVentanaResumen(minutos),
    onSuccess: (_res, minutos) => {
      void queryClient.invalidateQueries({ queryKey: ['resumen-estado'] })
      void queryClient.invalidateQueries({ queryKey: ['resumen'] })
      setAviso({
        titulo: 'Ventana actualizada',
        mensaje:
          minutos === 30
            ? 'Ventana cambiada a 30 minutos. Ten en cuenta que una ventana tan corta reduce la detección de persistencia; el resumen se está regenerando en segundo plano.'
            : 'La nueva ventana se guardó y el resumen se regenerará en segundo plano.',
        tono: 'ok',
      })
    },
    onError: (err) => {
      setAviso({
        titulo: 'No se pudo cambiar la ventana',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al guardar la ventana del resumen.',
        tono: 'bad',
      })
    },
  })

  if (!permitido) {
    return <SinPermisoAjuste permiso="ajustes.ventana" />
  }

  const estado = consultaEstado.data

  return (
    <div className="space-y-5">
      <CabeceraAjuste
        titulo="Ventana del resumen"
        icono={Clock}
        descripcion="Define cuánto tiempo hacia atrás abarcan En vivo, Top orígenes, Detalle y Cuarentena. Acortarla sirve para comprobar si una IP ya atendida dejó de generar alertas nuevas."
      />

      <Tarjeta className="max-w-2xl">
        <TarjetaCabecera>
          <TarjetaTitulo>Amplitud de análisis</TarjetaTitulo>
          {estado?.pendiente && (
            <Chip variante="warn">
              <Loader2 className="size-3 animate-spin" aria-hidden="true" />
              Generando… ({estado.listos ?? 0} de {estado.total ?? 0})
            </Chip>
          )}
        </TarjetaCabecera>
        <TarjetaCuerpo className="space-y-4">
          <div className="grid gap-2.5 sm:grid-cols-2">
            {OPCIONES_VENTANA.map((op) => {
              const activa = elegida === op.min
              return (
                <label
                  key={op.min}
                  className={`flex cursor-pointer items-start gap-2.5 rounded-[10px] border p-3 transition-colors ${
                    activa
                      ? 'border-brand bg-brand-soft/60'
                      : 'border-line bg-surface hover:bg-surface-2'
                  }`}
                >
                  <input
                    type="radio"
                    name="ventana-min"
                    value={op.min}
                    checked={activa}
                    onChange={() => setElegida(op.min)}
                    className="mt-0.5 accent-brand"
                  />
                  <div className="min-w-0">
                    <div className="text-sm font-bold text-ink">{op.etiqueta}</div>
                    <div className="mt-0.5 text-xs text-ink-2">{op.nota}</div>
                  </div>
                </label>
              )
            })}
          </div>

          {elegida === 30 && (
            <div className="flex items-start gap-2 rounded-[10px] border border-warn/30 bg-warn-soft p-3 text-xs text-ink">
              <AlertTriangle className="mt-0.5 size-4 shrink-0 text-warn" aria-hidden="true" />
              <span>
                Una ventana de <strong>30 minutos</strong> deja casi ciego al detector frente a
                botnets con balizas espaciadas. Vuelve a 24 horas para la vigilancia habitual.
              </span>
            </div>
          )}

          <div className="flex justify-end pt-1">
            <Boton
              type="button"
              disabled={mutGuardar.isPending}
              onClick={() => mutGuardar.mutate(elegida)}
            >
              {mutGuardar.isPending ? 'Guardando…' : 'Guardar ventana'}
            </Boton>
          </div>
        </TarjetaCuerpo>
      </Tarjeta>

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
