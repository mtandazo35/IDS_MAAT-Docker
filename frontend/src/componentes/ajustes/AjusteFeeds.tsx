import * as React from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { CheckCircle2, ExternalLink, Loader2, RefreshCw, Rss } from 'lucide-react'
import {
  FEEDS_ENLACES,
  actualizarFeedsAhora,
  guardarClaveAbuseCh,
  guardarClaveAidb,
  guardarClaveGroq,
  guardarReportarAidb,
  probarClaveFeed,
  useFeeds,
  type EstadoClaveFeed,
} from '../../api/ajustes'
import { ErrorApi } from '../../api/cliente'
import { useSesion } from '../../contexto/SesionContexto'
import { Aviso, type TonoAviso } from '../ui/Aviso'
import { Boton } from '../ui/Boton'
import { Chip, type VarianteChip } from '../ui/Chip'
import { Copiar } from '../ui/Copiar'
import { EstadoVacio, Tabla, Td, Th } from '../ui/Tabla'
import { Tarjeta, TarjetaCabecera, TarjetaCuerpo, TarjetaTitulo } from '../ui/Tarjeta'
import { CabeceraAjuste, SinPermisoAjuste, formatearFechaAjuste } from './CabeceraAjuste'

interface FilaFeedTabla {
  fuente: string
  estado: string
  /** «reintenta 24/12 19:00»: cuota agotada o intento fallido reciente (vacío si no hay espera). */
  reintento: string
  configurarId: string | null
  vigente: string
  indicadoresTexto: string
  indicadoresNumero: number
  ultima: string
  caduca: string
}

/** Extrae las filas estructuradas del HTML `<tr>…</tr>` devuelto por `feeds_tabla()` en el backend. */
function parsearTablaFeeds(htmlFilas: string): FilaFeedTabla[] {
  if (!htmlFilas || !htmlFilas.trim()) return []
  try {
    const doc = new DOMParser().parseFromString(`<table><tbody>${htmlFilas}</tbody></table>`, 'text/html')
    const trs = Array.from(doc.querySelectorAll('tr'))
    const salida: FilaFeedTabla[] = []
    for (const tr of trs) {
      const tds = Array.from(tr.querySelectorAll('td'))
      if (tds.length < 6) continue
      const fuente = (tds[0].textContent || '').trim()
      if (!fuente) continue
      const spanEstado = tds[1].querySelector('span')
      const estado = (spanEstado?.textContent || tds[1].textContent || '?')
        .replace(/Configurar/gi, '')
        .trim()
      const reintento = (tds[1].querySelector('small')?.textContent || '').trim()
      const requiereCfg = tds[1].querySelector('a') !== null
      const configurarId = requiereCfg
        ? fuente.startsWith('urlhaus') || fuente.startsWith('threatfox')
          ? 'feed-abusech'
          : fuente.startsWith('abuseipdb')
            ? 'feed-aidb'
            : null
        : null
      const vigente = (tds[2].textContent || '').trim()
      const indicadoresTexto = (tds[3].textContent || '0').trim()
      const indicadoresNumero = Number(indicadoresTexto.replace(/[^0-9]/g, '')) || 0
      const ultima = (tds[4].textContent || '—').trim()
      const caduca = (tds[5].textContent || '—').trim()
      salida.push({
        fuente,
        estado,
        reintento,
        configurarId,
        vigente,
        indicadoresTexto,
        indicadoresNumero,
        ultima,
        caduca,
      })
    }
    return salida
  } catch {
    return []
  }
}

function EnlaceServicio({ href, children }: { href: string; children: React.ReactNode }) {
  return (
    <a
      href={href}
      target="_blank"
      rel="noopener noreferrer"
      className="inline-flex items-center gap-1 rounded-full border border-brand/25 bg-brand-soft px-2.5 py-0.5 text-xs font-semibold text-brand-ink hover:bg-brand/15"
    >
      {children}
      <ExternalLink className="size-3" aria-hidden="true" />
    </a>
  )
}

function ChipEstadoClave({ info }: { info?: EstadoClaveFeed }) {
  if (!info || !info.tiene_clave) {
    return <Chip variante="warn">sin configurar</Chip>
  }
  const fecha = info.comprobada ? formatearFechaAjuste(info.comprobada) : ''
  if (info.estado === 'valida') {
    return <Chip variante="ok">válida{fecha && fecha !== '—' ? ` · comprobada ${fecha}` : ''}</Chip>
  }
  if (info.estado === 'invalida') {
    return <Chip variante="bad">rechazada{fecha && fecha !== '—' ? ` · ${fecha}` : ''}</Chip>
  }
  return <Chip variante="muted">configurada · sin comprobar</Chip>
}

function varianteEstadoFuente(estado: string): VarianteChip {
  if (estado === 'valido') return 'ok'
  if (estado === 'vacio' || estado === 'sin-clave' || estado === 'cuota') return 'warn'
  if (estado === 'error' || estado === 'caducado') return 'bad'
  return 'muted'
}

/** Sub-ruta `/ajustes/feeds`: claves cifradas (nunca mostradas), comprobación y estado/sondeo de feeds. */
export function AjusteFeeds() {
  const { puede } = useSesion()
  const queryClient = useQueryClient()
  const permitido = puede('ajustes.feeds')

  const [sondeoReciente, setSondeoReciente] = React.useState(false)
  const consulta = useFeeds(permitido, sondeoReciente)

  const [claveAbuseCh, setClaveAbuseCh] = React.useState('')
  const [claveAidb, setClaveAidb] = React.useState('')
  const [reportarAidb, setReportarAidb] = React.useState(false)
  const [claveGroq, setClaveGroq] = React.useState('')
  const [modeloGroq, setModeloGroq] = React.useState('')
  const [inicializado, setInicializado] = React.useState(false)

  const [aviso, setAviso] = React.useState<{
    titulo: string
    mensaje: string
    tono: TonoAviso
  } | null>(null)

  React.useEffect(() => {
    if (consulta.data && !inicializado) {
      setReportarAidb(Boolean(consulta.data.aidb?.reportar))
      setModeloGroq(consulta.data.groq?.modelo ?? '')
      setInicializado(true)
    }
  }, [consulta.data, inicializado])

  React.useEffect(() => {
    if (sondeoReciente && consulta.data && !consulta.data.corriendo) {
      const t = window.setTimeout(() => setSondeoReciente(false), 4000)
      return () => window.clearTimeout(t)
    }
    return undefined
  }, [sondeoReciente, consulta.data])

  React.useEffect(() => {
    if (consulta.error) {
      setAviso({
        titulo: 'No se pudieron cargar los feeds',
        mensaje:
          consulta.error instanceof ErrorApi
            ? consulta.error.mensaje
            : 'Error al consultar el estado de los feeds.',
        tono: 'bad',
      })
    }
  }, [consulta.error])

  const recargar = () => {
    void queryClient.invalidateQueries({ queryKey: ['ajustes-feeds'] })
  }

  const mutAbuseCh = useMutation({
    mutationFn: () => guardarClaveAbuseCh(claveAbuseCh),
    onSuccess: (res) => {
      setClaveAbuseCh('')
      recargar()
      setAviso({
        titulo: 'abuse.ch actualizado',
        mensaje: res.mensaje || 'Auth-Key guardada.',
        tono: 'ok',
      })
    },
    onError: (err) => {
      setAviso({
        titulo: 'No se guardó la Auth-Key',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al guardar la Auth-Key.',
        tono: 'bad',
      })
    },
  })

  const mutAidb = useMutation({
    mutationFn: () => guardarClaveAidb(claveAidb),
    onSuccess: (res) => {
      setClaveAidb('')
      recargar()
      setAviso({
        titulo: 'AbuseIPDB actualizado',
        mensaje: res.mensaje || 'Clave de AbuseIPDB guardada.',
        tono: 'ok',
      })
    },
    onError: (err) => {
      setAviso({
        titulo: 'No se guardó la clave de AbuseIPDB',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al guardar la clave.',
        tono: 'bad',
      })
    },
  })

  const mutReportar = useMutation({
    mutationFn: (activo: boolean) => guardarReportarAidb(activo),
    onSuccess: (res) => {
      recargar()
      setAviso({
        titulo: 'Preferencia de denuncias guardada',
        mensaje: res.mensaje || 'Configuración de denuncias actualizada.',
        tono: 'ok',
      })
    },
    onError: (err) => {
      setAviso({
        titulo: 'No se pudo guardar la opción',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al actualizar denuncias.',
        tono: 'bad',
      })
    },
  })

  const mutGroq = useMutation({
    mutationFn: () => guardarClaveGroq(claveGroq, modeloGroq.trim()),
    onSuccess: (res) => {
      setClaveGroq('')
      recargar()
      setAviso({
        titulo: 'Groq actualizado',
        mensaje: res.mensaje || 'Configuración de Groq guardada.',
        tono: 'ok',
      })
    },
    onError: (err) => {
      setAviso({
        titulo: 'No se guardó Groq',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al guardar la clave de Groq.',
        tono: 'bad',
      })
    },
  })

  const mutProbar = useMutation({
    mutationFn: ({
      servicio,
      clave,
    }: {
      servicio: 'abusech' | 'aidb' | 'groq'
      clave: string
    }) => probarClaveFeed(servicio, clave),
    onSuccess: (res) => {
      recargar()
      const origen = res.guardada ? 'la clave guardada' : 'la clave pegada (aún sin guardar)'
      const tono: TonoAviso =
        res.estado === 'valida' ? 'ok' : res.estado === 'invalida' ? 'bad' : 'info'
      const prefijo =
        res.estado === 'valida'
          ? 'Válida'
          : res.estado === 'invalida'
            ? 'No es válida'
            : res.estado === 'sin_clave'
              ? 'Sin clave'
              : 'Sin comprobar'
      setAviso({
        titulo: `Comprobación: ${prefijo}`,
        mensaje: `Se comprobó ${origen}: ${res.msg || res.estado}`,
        tono,
      })
    },
    onError: (err) => {
      setAviso({
        titulo: 'No se pudo comprobar la clave',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al comprobar la clave.',
        tono: 'bad',
      })
    },
  })

  const mutActualizar = useMutation({
    mutationFn: () => actualizarFeedsAhora(),
    onSuccess: () => {
      setSondeoReciente(true)
      recargar()
    },
    onError: (err) => {
      setAviso({
        titulo: 'No se pudo actualizar los feeds',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al lanzar el actualizador.',
        tono: 'bad',
      })
    },
  })

  if (!permitido) {
    return <SinPermisoAjuste permiso="ajustes.feeds" />
  }

  const datos = consulta.data
  const corriendo = Boolean(datos?.corriendo || sondeoReciente)
  const filasFeeds = parsearTablaFeeds(datos?.tabla ?? '')

  return (
    <div className="space-y-5">
      <CabeceraAjuste
        titulo="Feeds y reputación"
        icono={Rss}
        descripcion="Cada clave se comprueba contra su servicio antes de guardarse, permanece cifrada en el servidor y nunca se vuelve a mostrar. «Comprobar» valida la clave escrita sin guardarla (o la guardada si dejas el campo vacío). Para borrar una clave, escribe BORRAR y guarda."
      />

      {consulta.isLoading ? (
        <Tarjeta>
          <TarjetaCuerpo className="flex items-center justify-center gap-2 py-12 text-sm text-ink-2">
            <Loader2 className="size-4 animate-spin" aria-hidden="true" />
            Cargando estado de feeds…
          </TarjetaCuerpo>
        </Tarjeta>
      ) : (
        <>
          <div className="grid gap-4 lg:grid-cols-3">
            <Tarjeta id="feed-abusech" className="flex flex-col">
              <TarjetaCabecera>
                <div>
                  <TarjetaTitulo>abuse.ch</TarjetaTitulo>
                  <p className="text-xs text-ink-2">URLhaus y ThreatFox</p>
                </div>
                <ChipEstadoClave info={datos?.abusech} />
              </TarjetaCabecera>
              <TarjetaCuerpo className="flex flex-1 flex-col justify-between gap-4">
                <div className="space-y-2.5 text-xs text-ink-2">
                  <p>
                    IPs y dominios de servidores de mando (C2) y distribución de malware que
                    respaldan el riesgo de cada abonado.
                  </p>
                  <ol className="list-decimal space-y-1.5 pl-4">
                    <li>
                      Entra en <EnlaceServicio href={FEEDS_ENLACES.abusech}>auth.abuse.ch</EnlaceServicio>.
                    </li>
                    <li>
                      Abre <EnlaceServicio href={FEEDS_ENLACES.abusech_perfil}>tu perfil</EnlaceServicio> y
                      guarda tus datos.
                    </li>
                    <li>Crea la <strong className="text-ink">Auth-Key</strong> en el apartado Optional y pégala abajo.</li>
                  </ol>
                </div>

                <form
                  onSubmit={(e) => {
                    e.preventDefault()
                    mutAbuseCh.mutate()
                  }}
                  className="space-y-2.5 border-t border-line-2 pt-3"
                >
                  <label htmlFor="clave-abusech" className="block text-xs font-semibold text-ink-2">
                    Auth-Key de abuse.ch
                  </label>
                  <input
                    id="clave-abusech"
                    type="password"
                    autoComplete="new-password"
                    value={claveAbuseCh}
                    onChange={(e) => setClaveAbuseCh(e.target.value)}
                    placeholder={
                      datos?.abusech.tiene_clave ? 'dejar vacío para conservar' : 'pega tu Auth-Key'
                    }
                    className="h-9 w-full rounded-[8px] border border-line bg-surface px-3 text-sm text-ink placeholder:text-ink-3 focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/25"
                  />
                  <div className="flex flex-wrap gap-2">
                    <Boton type="submit" tamano="sm" disabled={mutAbuseCh.isPending}>
                      {mutAbuseCh.isPending ? 'Guardando…' : 'Guardar Auth-Key'}
                    </Boton>
                    <Boton
                      type="button"
                      variante="contorno"
                      tamano="sm"
                      disabled={mutProbar.isPending}
                      onClick={() =>
                        mutProbar.mutate({ servicio: 'abusech', clave: claveAbuseCh })
                      }
                    >
                      <CheckCircle2 className="size-3.5" aria-hidden="true" />
                      Comprobar
                    </Boton>
                  </div>
                </form>
              </TarjetaCuerpo>
            </Tarjeta>

            <Tarjeta id="feed-aidb" className="flex flex-col">
              <TarjetaCabecera>
                <div>
                  <TarjetaTitulo>AbuseIPDB</TarjetaTitulo>
                  <p className="text-xs text-ink-2">Lista de atacantes y Consultar IP</p>
                </div>
                <ChipEstadoClave info={datos?.aidb} />
              </TarjetaCabecera>
              <TarjetaCuerpo className="flex flex-1 flex-col justify-between gap-4">
                <div className="space-y-2.5 text-xs text-ink-2">
                  <p>
                    Alimenta la fuente masiva <code className="rounded bg-surface-2 px-1">abuseipdb</code> y
                    la pantalla Consultar IP (1.000 consultas diarias gratuitas).
                  </p>
                  <ol className="list-decimal space-y-1.5 pl-4">
                    <li>
                      <EnlaceServicio href={FEEDS_ENLACES.aidb_registro}>Crea la cuenta</EnlaceServicio> y
                      confirma el correo.
                    </li>
                    <li>
                      Abre <EnlaceServicio href={FEEDS_ENLACES.aidb_cuenta}>tus claves de API</EnlaceServicio>{' '}
                      y pulsa <strong className="text-ink">Create Key</strong>.
                    </li>
                  </ol>
                </div>

                <div className="space-y-3 border-t border-line-2 pt-3">
                  <form
                    onSubmit={(e) => {
                      e.preventDefault()
                      mutAidb.mutate()
                    }}
                    className="space-y-2.5"
                  >
                    <label htmlFor="clave-aidb" className="block text-xs font-semibold text-ink-2">
                      Clave de AbuseIPDB
                    </label>
                    <input
                      id="clave-aidb"
                      type="password"
                      autoComplete="new-password"
                      value={claveAidb}
                      onChange={(e) => setClaveAidb(e.target.value)}
                      placeholder={
                        datos?.aidb.tiene_clave
                          ? 'dejar vacío para conservar'
                          : 'pega tu clave de AbuseIPDB'
                      }
                      className="h-9 w-full rounded-[8px] border border-line bg-surface px-3 text-sm text-ink placeholder:text-ink-3 focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/25"
                    />
                    <div className="flex flex-wrap gap-2">
                      <Boton type="submit" tamano="sm" disabled={mutAidb.isPending}>
                        {mutAidb.isPending ? 'Guardando…' : 'Guardar clave'}
                      </Boton>
                      <Boton
                        type="button"
                        variante="contorno"
                        tamano="sm"
                        disabled={mutProbar.isPending}
                        onClick={() => mutProbar.mutate({ servicio: 'aidb', clave: claveAidb })}
                      >
                        <CheckCircle2 className="size-3.5" aria-hidden="true" />
                        Comprobar
                      </Boton>
                    </div>
                  </form>

                  <div className="rounded-[8px] border border-line-2 bg-surface-2 p-2.5">
                    <label className="flex cursor-pointer items-start gap-2 text-xs text-ink">
                      <input
                        type="checkbox"
                        checked={reportarAidb}
                        onChange={(e) => setReportarAidb(e.target.checked)}
                        className="mt-0.5 size-4 shrink-0 accent-brand"
                      />
                      <span>
                        Permitir <strong>denunciar</strong> atacantes entrantes a AbuseIPDB (siempre
                        manual y sin incluir IPs propias).
                      </span>
                    </label>
                    <div className="mt-2 flex justify-end">
                      <Boton
                        type="button"
                        variante="secundario"
                        tamano="sm"
                        disabled={mutReportar.isPending}
                        onClick={() => mutReportar.mutate(reportarAidb)}
                      >
                        Guardar denuncias
                      </Boton>
                    </div>
                  </div>
                </div>
              </TarjetaCuerpo>
            </Tarjeta>

            <Tarjeta id="feed-groq" className="flex flex-col">
              <TarjetaCabecera>
                <div>
                  <TarjetaTitulo>Groq</TarjetaTitulo>
                  <p className="text-xs text-ink-2">Análisis con IA (opcional)</p>
                </div>
                <ChipEstadoClave info={datos?.groq} />
              </TarjetaCabecera>
              <TarjetaCuerpo className="flex flex-1 flex-col justify-between gap-4">
                <div className="space-y-2.5 text-xs text-ink-2">
                  <p>
                    Explica la evidencia en lenguaje llano y señala falsos positivos conocidos. La
                    IA solo recomienda: nunca bloquea por su cuenta.
                  </p>
                  <ol className="list-decimal space-y-1.5 pl-4">
                    <li>
                      Entra en <EnlaceServicio href={FEEDS_ENLACES.groq}>console.groq.com</EnlaceServicio>.
                    </li>
                    <li>
                      Abre <EnlaceServicio href={FEEDS_ENLACES.groq_claves}>API Keys</EnlaceServicio> y crea
                      una clave (<code className="font-mono">gsk_…</code>).
                    </li>
                  </ol>
                </div>

                <form
                  onSubmit={(e) => {
                    e.preventDefault()
                    mutGroq.mutate()
                  }}
                  className="space-y-2.5 border-t border-line-2 pt-3"
                >
                  <div>
                    <label htmlFor="clave-groq" className="mb-1 block text-xs font-semibold text-ink-2">
                      Clave de Groq
                    </label>
                    <input
                      id="clave-groq"
                      type="password"
                      autoComplete="new-password"
                      value={claveGroq}
                      onChange={(e) => setClaveGroq(e.target.value)}
                      placeholder={
                        datos?.groq.tiene_clave
                          ? 'dejar vacío para conservar'
                          : 'pega tu clave de Groq (gsk_…)'
                      }
                      className="h-9 w-full rounded-[8px] border border-line bg-surface px-3 text-sm text-ink placeholder:text-ink-3 focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/25"
                    />
                  </div>
                  <div>
                    <label htmlFor="modelo-groq" className="mb-1 block text-xs font-semibold text-ink-2">
                      Modelo
                    </label>
                    <input
                      id="modelo-groq"
                      type="text"
                      value={modeloGroq}
                      onChange={(e) => setModeloGroq(e.target.value)}
                      placeholder="ej. llama-3.3-70b-versatile"
                      className="h-9 w-full rounded-[8px] border border-line bg-surface px-3 font-mono text-xs text-ink placeholder:font-sans placeholder:text-ink-3 focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/25"
                    />
                  </div>
                  <div className="flex flex-wrap gap-2">
                    <Boton type="submit" tamano="sm" disabled={mutGroq.isPending}>
                      {mutGroq.isPending ? 'Guardando…' : 'Guardar Groq'}
                    </Boton>
                    <Boton
                      type="button"
                      variante="contorno"
                      tamano="sm"
                      disabled={mutProbar.isPending}
                      onClick={() => mutProbar.mutate({ servicio: 'groq', clave: claveGroq })}
                    >
                      <CheckCircle2 className="size-3.5" aria-hidden="true" />
                      Comprobar
                    </Boton>
                  </div>
                </form>
              </TarjetaCuerpo>
            </Tarjeta>
          </div>

          <Tarjeta>
            <TarjetaCabecera>
              <div className="flex flex-wrap items-center gap-2.5">
                <TarjetaTitulo>Fuentes de reputación</TarjetaTitulo>
                <span className="text-xs text-ink-2">
                  Última corrida del actualizador:{' '}
                  <strong className="font-semibold text-ink">
                    {datos?.generado_texto || 'nunca'}
                  </strong>
                </span>
                {corriendo && (
                  <Chip variante="warn">
                    <Loader2 className="size-3 animate-spin" aria-hidden="true" />
                    Actualizando en segundo plano…
                  </Chip>
                )}
              </div>

              <Boton
                type="button"
                variante="contorno"
                tamano="sm"
                disabled={mutActualizar.isPending || Boolean(datos?.corriendo)}
                onClick={() => mutActualizar.mutate()}
              >
                <RefreshCw
                  className={`size-3.5 ${corriendo ? 'animate-spin' : ''}`}
                  aria-hidden="true"
                />
                Actualizar feeds ahora
              </Boton>
            </TarjetaCabecera>

            {filasFeeds.length === 0 ? (
              <TarjetaCuerpo>
                <EstadoVacio
                  titulo="Sin datos de feeds todavía"
                  descripcion="Pulsa «Actualizar feeds ahora» para descargar las fuentes configuradas."
                />
              </TarjetaCuerpo>
            ) : (
              <Tabla pareja id="ajustes-feeds">
                <thead>
                  <tr>
                    <Th peso={1.4}>Fuente</Th>
                    <Th peso={1.5}>Estado</Th>
                    <Th peso={0.9}>Vigente</Th>
                    <Th peso={1.2}>Indicadores</Th>
                    <Th peso={1.5}>Última válida</Th>
                    <Th peso={1.5}>Caduca</Th>
                  </tr>
                </thead>
                <tbody>
                  {filasFeeds.map((f) => (
                    <tr key={f.fuente}>
                      <Td valor={f.fuente}>
                        <Copiar texto={f.fuente} flotante className="text-xs font-semibold" />
                      </Td>
                      <Td valor={f.estado}>
                        <div className="flex items-center gap-2">
                          <Chip variante={varianteEstadoFuente(f.estado)}>{f.estado}</Chip>
                          {f.configurarId && (
                            <button
                              type="button"
                              onClick={() => {
                                document
                                  .getElementById(f.configurarId!)
                                  ?.scrollIntoView({ behavior: 'smooth', block: 'center' })
                              }}
                              className="cursor-pointer text-xs font-semibold text-brand hover:underline"
                            >
                              Configurar
                            </button>
                          )}
                          {f.reintento && (
                            <span className="text-xs text-ink-2" title="No se vuelve a pedir antes de esa hora">
                              {f.reintento}
                            </span>
                          )}
                        </div>
                      </Td>
                      <Td valor={f.vigente} className="text-xs">
                        {f.vigente === 'si' || f.vigente === 'sí' ? (
                          <Chip variante="ok">Sí</Chip>
                        ) : (
                          <Chip variante="muted">No</Chip>
                        )}
                      </Td>
                      <Td valor={f.indicadoresNumero} className="font-mono text-xs font-semibold">
                        {f.indicadoresNumero.toLocaleString('es-EC')}
                      </Td>
                      <Td valor={f.ultima} className="font-mono text-xs text-ink-2">
                        {f.ultima}
                      </Td>
                      <Td valor={f.caduca} className="font-mono text-xs text-ink-2">
                        {f.caduca}
                      </Td>
                    </tr>
                  ))}
                </tbody>
              </Tabla>
            )}
          </Tarjeta>
        </>
      )}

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
