import * as React from 'react'
import {
  useFichaCuarentena,
  type CandidatoCuarentena,
  type PruebaCuarentena,
} from '../../api/proteccion'
import { Chip } from '../ui/Chip'
import { Copiar } from '../ui/Copiar'
import { Modal } from '../ui/Modal'
import { useSesion } from '../../contexto/SesionContexto'

function ipDe(clave: string): string {
  const idx = clave.indexOf('|')
  return idx >= 0 ? clave.slice(idx + 1) : clave
}

function ridDe(clave: string): string {
  const idx = clave.indexOf('|')
  return idx >= 0 ? clave.slice(0, idx) : ''
}

function formatearFechaHora(epochS?: number): string {
  if (!epochS) return '—'
  return new Date(epochS * 1000).toLocaleString('es-EC', {
    day: '2-digit',
    month: '2-digit',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
    timeZone: 'America/Guayaquil',
  })
}

function formatearHora(epochS?: number): string {
  if (!epochS) return '—'
  return new Date(epochS * 1000).toLocaleTimeString('es-EC', {
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
    timeZone: 'America/Guayaquil',
  })
}

function haceTexto(epochS?: number): string {
  if (!epochS) return ''
  const d = Math.floor(Date.now() / 1000) - Math.floor(epochS)
  if (d < 0) return ''
  if (d < 3600) return `hace ${Math.max(1, Math.floor(d / 60))} min`
  if (d < 86400) return `hace ${Math.floor(d / 3600)} h`
  return `hace ${Math.floor(d / 86400)} d`
}

interface GrupoFirma {
  sid: string
  rev: string
  sig: string
  n: number
  ini: number
  fin: number
  dst: string[]
}

function agruparPruebas(pruebas: PruebaCuarentena[]): GrupoFirma[] {
  const mapa = new Map<string, GrupoFirma>()
  for (const p of pruebas) {
    const sid = String(p.sid ?? '-')
    const rev = String(p.rev ?? '-')
    const sig = p.sig || ''
    const k = `${sid}|${rev}|${sig}`
    let g = mapa.get(k)
    if (!g) {
      g = { sid, rev, sig, n: 0, ini: 0, fin: 0, dst: [] }
      mapa.set(k, g)
    }
    g.n += 1
    const t = Number(p.ts || 0)
    if (t) {
      g.ini = g.ini ? Math.min(g.ini, t) : t
      g.fin = Math.max(g.fin, t)
    }
    let d = p.rrname || p.dst || ''
    if (d && p.dport && !p.rrname) d = `${d}:${p.dport}`
    if (d && !g.dst.includes(d)) g.dst.push(d)
  }
  return [...mapa.values()].sort((a, b) => b.n - a.n)
}

export interface PropsFichaCuarentenaModal {
  ip: string | null
  onCerrar: () => void
  onSeleccionarIp: (ip: string) => void
}

/** Modal xl con la ficha de evidencia de un CPE en cuarentena o candidato. */
export function FichaCuarentenaModal({
  ip,
  onCerrar,
  onSeleccionarIp,
}: PropsFichaCuarentenaModal) {
  const { nodoActivo, sesion } = useSesion()
  const { data, isLoading, error } = useFichaCuarentena(ip, nodoActivo)

  const nombreNodo = (pid: string) =>
    sesion?.puntos.find((p) => p.id === pid)?.nombre || pid

  const c: CandidatoCuarentena | null =
    data?.candidato || (data?.enviado?.motivo as CandidatoCuarentena | undefined) || null
  const enLista = Boolean(data?.enviado)
  const ipActual = data?.ip || ip || ''
  const pidActual = data?.pid || ridDe(ipActual)

  const pruebas = c?.pruebas ?? []
  const grupos = React.useMemo(() => agruparPruebas(pruebas), [pruebas])

  const actividad = React.useMemo(() => {
    const items: string[] = []
    for (const p of pruebas.slice(0, 8)) {
      if (p.tipo === 'dns') {
        const dom = p.rrname || p.dst || ''
        items.push(
          p.rrname && p.dst
            ? `Consulta DNS maliciosa: ${dom} (vía ${p.dst})`
            : `Consulta DNS maliciosa: ${dom}`,
        )
      } else {
        const dst = `${p.dst || ''}${p.dport ? `:${p.dport}` : ''}`
        items.push(`Comunicación a ${dst}`)
      }
    }
    return [...new Set(items)]
  }, [pruebas])

  const kpis: [string, string | number][] = []
  if (c) {
    const pares: [string, keyof CandidatoCuarentena][] = [
      ['Alertas', 'total_alertas'],
      ['Firmas CnC', 'firmas_cnc'],
      ['Destinos', 'destinos'],
      ['Puertos', 'puertos'],
    ]
    for (const [etq, clave] of pares) {
      const val = c[clave]
      if (val !== undefined && val !== null && typeof val !== 'object') {
        kpis.push([etq, val])
      }
    }
    const hace = haceTexto(c.ultima)
    if (hace) kpis.push(['Última alerta', hace])
  }

  const conf = c?.confianza || ''
  const banda = (c?.banda || '').toUpperCase()
  const varianteBanda = banda === 'ALTO' ? 'bad' : banda === 'MEDIO' ? 'warn' : 'ok'
  const evidencias = c?.evidencias ?? []
  const reputacion = c?.reputacion ?? []

  return (
    <Modal abierto={Boolean(ip)} onCerrar={onCerrar} titulo="Ficha de evidencia" tamano="xl">
      {isLoading && <p className="text-sm text-ink-2">Cargando evidencia…</p>}
      {error && (
        <p className="text-sm text-bad">
          {error instanceof Error ? error.message : 'No se pudo cargar la ficha.'}
        </p>
      )}
      {!isLoading && !error && data?.alternativas && data.alternativas.length > 0 && (
        <div className="space-y-3">
          <p className="text-sm text-ink-2">
            La IP <span className="font-mono font-semibold text-ink">{ipDe(ipActual)}</span> está en{' '}
            {data.alternativas.length} puntos y en cada uno corresponde a un abonado distinto.
            Elige cuál quieres ver:
          </p>
          <ul className="space-y-2">
            {data.alternativas.map((alt) => {
              const rid = ridDe(alt)
              return (
                <li key={alt}>
                  <button
                    type="button"
                    onClick={() => onSeleccionarIp(alt)}
                    className="flex w-full cursor-pointer items-center justify-between rounded-[10px] border border-line bg-surface-2 px-3 py-2 text-left text-sm hover:border-brand hover:bg-brand-soft"
                  >
                    <span className="font-mono font-semibold text-ink">{ipDe(alt)}</span>
                    <Chip variante="nodo">{nombreNodo(rid)}</Chip>
                  </button>
                </li>
              )
            })}
          </ul>
        </div>
      )}

      {!isLoading && !error && data && !data.alternativas && !c && !enLista && (
        <p className="text-sm text-ink-2">
          No hay evidencia para <span className="font-mono font-semibold text-ink">{ipDe(ipActual)}</span>{' '}
          en la ventana actual.
        </p>
      )}

      {!isLoading && !error && data && !data.alternativas && (c || enLista) && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center gap-2">
            <Copiar texto={ipDe(ipActual)} className="text-base font-bold text-ink" />
            {pidActual && <Chip variante="nodo">{nombreNodo(pidActual)}</Chip>}
            {conf === 'alta' && (
              <Chip variante="bad">
                Confirmado{c?.n_evidencias ? ` · ${c.n_evidencias} pruebas` : ''}
              </Chip>
            )}
            {conf === 'sospechoso' && (
              <Chip variante="warn">
                Sin confirmar{c?.n_evidencias === 1 ? ' · 1 pista' : ''}
              </Chip>
            )}
            {c?.riesgo !== undefined && (
              <Chip variante={varianteBanda}>
                Riesgo {c.riesgo}/100{banda ? ` · ${banda.toLowerCase()}` : ''}
              </Chip>
            )}
            {data.categoria && (
              <span className="ml-auto text-xs font-medium text-ink-2">{data.categoria}</span>
            )}
          </div>

          <div
            className={`rounded-[10px] border px-3.5 py-2.5 text-sm ${
              enLista
                ? 'border-[#cfe0f6] bg-[#eef4fd] text-[#1c4f8f] dark:border-brand/30 dark:bg-brand-soft dark:text-brand-ink'
                : conf === 'alta'
                  ? 'border-[#f3c4c4] bg-bad-soft text-bad'
                  : 'border-[#f2d3ad] bg-warn-soft text-warn'
            }`}
          >
            {enLista ? (
              <>
                <strong>En cuarentena</strong> desde{' '}
                {formatearFechaHora(data.enviado?.cuando)} (lista del MikroTik)
              </>
            ) : conf === 'alta' ? (
              <>
                <strong>Investigar / poner en cuarentena:</strong> varias pruebas independientes
                apuntan al mismo abonado.
              </>
            ) : (
              <>
                <strong>Vigilar:</strong> una sola pista. Falta que algo distinto lo corrobore
                antes de cortarle.
              </>
            )}
          </div>

          {kpis.length > 0 && (
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-5">
              {kpis.map(([etq, val]) => (
                <div
                  key={etq}
                  className="rounded-[10px] border border-line bg-surface-2 px-3 py-2"
                >
                  <div className="text-[11px] font-semibold uppercase tracking-wide text-ink-3">
                    {etq}
                  </div>
                  <div className="mt-0.5 text-lg font-extrabold tabular-nums text-ink">{val}</div>
                </div>
              ))}
            </div>
          )}

          <div className="divide-y divide-line-2 rounded-[12px] border border-line">
            <div className="grid gap-1 p-3 sm:grid-cols-[150px_1fr] sm:gap-3">
              <div className="text-xs font-bold uppercase tracking-wide text-ink-2">Actividad</div>
              <div className="space-y-1 text-sm text-ink">
                {actividad.length > 0 ? (
                  actividad.map((a) => <div key={a}>{a}</div>)
                ) : (
                  <span className="text-ink-3">—</span>
                )}
              </div>
            </div>

            <div className="grid gap-1 p-3 sm:grid-cols-[150px_1fr] sm:gap-3">
              <div className="text-xs font-bold uppercase tracking-wide text-ink-2">Alertas</div>
              <div className="overflow-x-auto">
                {grupos.length > 0 ? (
                  <>
                    <table className="w-full border-collapse text-xs">
                      <thead>
                        <tr className="border-b border-line bg-surface-2 text-left text-ink-2">
                          <th className="px-2 py-1.5 font-semibold">Firma</th>
                          <th className="px-2 py-1.5 text-center font-semibold">Veces</th>
                          <th className="px-2 py-1.5 font-semibold">Cuándo</th>
                          <th className="px-2 py-1.5 font-semibold">Destino</th>
                        </tr>
                      </thead>
                      <tbody>
                        {grupos.map((g, idx) => {
                          const cuando =
                            g.ini && g.fin && g.ini !== g.fin
                              ? `${formatearFechaHora(g.ini)} → ${formatearHora(g.fin)}`
                              : formatearFechaHora(g.ini || g.fin)
                          return (
                            <tr key={`${g.sid}-${idx}`} className="border-b border-line-2 last:border-0">
                              <td className="px-2 py-1.5 text-ink">
                                <div>{g.sig || '—'}</div>
                                <div className="text-[11px] text-ink-3">
                                  SID {g.sid}
                                  {g.rev && g.rev !== '-' ? ` · rev ${g.rev}` : ''}
                                </div>
                              </td>
                              <td className="px-2 py-1.5 text-center font-semibold tabular-nums">
                                {g.n}
                              </td>
                              <td className="whitespace-nowrap px-2 py-1.5 font-mono text-ink-2">
                                {cuando}
                              </td>
                              <td className="px-2 py-1.5 font-mono text-ink-2">
                                {g.dst.slice(0, 2).join(', ') || '—'}
                                {g.dst.length > 2 ? ` (+${g.dst.length - 2} más)` : ''}
                              </td>
                            </tr>
                          )
                        })}
                      </tbody>
                    </table>
                    {pruebas.length >= 8 && (
                      <p className="mt-1.5 text-[11px] text-ink-3">
                        Se guardan hasta 8 alertas por CPE: las veces son las guardadas, no el total.
                      </p>
                    )}
                  </>
                ) : (
                  <span className="text-sm text-ink-3">— (sin alertas guardadas)</span>
                )}
              </div>
            </div>

            <div className="grid gap-1 p-3 sm:grid-cols-[150px_1fr] sm:gap-3">
              <div className="text-xs font-bold uppercase tracking-wide text-ink-2">
                Reputación del destino
              </div>
              <div className="overflow-x-auto">
                {reputacion.length > 0 ? (
                  <table className="w-full border-collapse text-xs">
                    <thead>
                      <tr className="border-b border-line bg-surface-2 text-left text-ink-2">
                        <th className="px-2 py-1.5 font-semibold">Destino</th>
                        <th className="px-2 py-1.5 font-semibold">Qué dicen las listas</th>
                        <th className="px-2 py-1.5 font-semibold">Estado</th>
                      </tr>
                    </thead>
                    <tbody>
                      {reputacion.map((r, idx) => (
                        <tr key={`${r.ip || r.cidr || idx}`} className="border-b border-line-2 last:border-0">
                          <td className="px-2 py-1.5 font-mono text-ink">
                            <div>{r.ip || r.cidr || '—'}</div>
                            {r.cidr && r.cidr !== r.ip && (
                              <div className="text-[11px] text-ink-3">en {r.cidr}</div>
                            )}
                          </td>
                          <td className="px-2 py-1.5 text-ink">
                            <strong>{r.fuente || '—'}</strong>
                            {r.categoria ? ` · ${r.categoria}` : ''}
                            {r.puerto_c2 ? ' · por su puerto de C2' : ''}
                            {r.contexto && (
                              <span className="text-ink-3"> (contexto: no suma al riesgo)</span>
                            )}
                          </td>
                          <td className="px-2 py-1.5 text-ink-2">
                            <span className={r.vigente ? 'text-ok' : 'font-semibold text-bad'}>
                              {r.vigente ? 'vigente' : 'CADUCADA'}
                            </span>
                            <div className="text-[11px] text-ink-3">
                              última válida {formatearFechaHora(r.fetched_valid)} · caduca{' '}
                              {formatearFechaHora(r.expira)}
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                ) : (
                  <span className="text-sm text-ink-3">
                    Ningún destino aparece en las listas de reputación.
                  </span>
                )}
              </div>
            </div>

            <div className="grid gap-1 p-3 sm:grid-cols-[150px_1fr] sm:gap-3">
              <div className="text-xs font-bold uppercase tracking-wide text-ink-2">
                Corroboración
              </div>
              <div className="text-sm">
                {evidencias.length > 0 ? (
                  <>
                    <ul className="list-disc space-y-0.5 pl-4 text-ok">
                      {evidencias.map((ev) => (
                        <li key={ev}>{ev}</li>
                      ))}
                    </ul>
                    <div className="mt-1 text-xs text-ink-2">
                      Confianza: <strong>{conf || '—'}</strong> ({evidencias.length} evidencia(s)
                      independiente(s))
                    </div>
                  </>
                ) : (
                  <span className="text-ink-3">
                    Sin evidencia independiente (solo repetición) → vigilar
                  </span>
                )}
              </div>
            </div>
          </div>
        </div>
      )}
    </Modal>
  )
}
