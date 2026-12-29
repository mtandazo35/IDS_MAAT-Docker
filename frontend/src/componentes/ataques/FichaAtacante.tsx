import * as React from 'react'
import { useQuery } from '@tanstack/react-query'
import { AlertTriangle, Ban, Fingerprint, ListChecks, MapPin, Network, Search, Target, Users } from 'lucide-react'
import { Link } from 'react-router-dom'
import { obtenerFichaAtacante, type FichaAtacanteDatos } from '../../api/ataques'
import { ErrorApi } from '../../api/cliente'
import { useSesion } from '../../contexto/SesionContexto'
import { formatearFecha, formatearFechaHoraCorta } from '../../lib/fechas'
import { COLOR_NIVEL, nivelRelativo } from '../../lib/niveles'
import { lugar, nombrePais } from '../../lib/paises'
import { cn } from '../../lib/utils'
import { Cargando } from '../ui/Cargando'
import { Chip } from '../ui/Chip'
import { Copiar } from '../ui/Copiar'
import { Modal } from '../ui/Modal'
import { EstadoVacio } from '../ui/Tabla'
import { ChipNivel } from './ChipNivel'

const PERIODOS = [
  [24, '24 horas'],
  [72, '3 días'],
  [168, '7 días'],
] as const

const enlace = 'font-semibold text-brand hover:underline'
const n = (v: number) => v.toLocaleString('es-EC')

function Bloque({
  titulo,
  icono: Icono,
  children,
  className,
}: {
  titulo: string
  icono: React.ComponentType<{ className?: string }>
  children: React.ReactNode
  className?: string
}) {
  return (
    <section className={cn('min-w-0 rounded-[12px] border border-line p-3.5', className)}>
      <h3 className="mb-2 flex items-center gap-2 text-sm font-bold text-ink">
        <Icono className="size-4 text-ink-3" />
        {titulo}
      </h3>
      {children}
    </section>
  )
}

function Dato({ nombre, children }: { nombre: string; children: React.ReactNode }) {
  return (
    <div className="flex min-w-0 justify-between gap-3 border-t border-line-2 py-1.5 text-xs first:border-0">
      <dt className="shrink-0 text-ink-2">{nombre}</dt>
      <dd className="min-w-0 break-words text-right font-medium text-ink">{children}</dd>
    </div>
  )
}

/** Barras con las 24 horas del día: a qué hora ataca. */
function HorasDelDia({ horas }: { horas: number[] }) {
  // con cuatro alertas sueltas no hay hora punta: sin este mínimo saldrían todas en rojo
  const max = Math.max(5, ...horas)
  return (
    <div>
      <div className="flex h-14 items-end gap-px" role="img" aria-label="Alertas según la hora del día">
        {horas.map((v, h) => (
          <span
            key={h}
            title={`${String(h).padStart(2, '0')}:00 · ${n(v)} alertas`}
            className="flex-1 rounded-t-[2px]"
            style={{
              height: v ? `${Math.max(8, (v / max) * 100)}%` : 2,
              backgroundColor: v ? COLOR_NIVEL[nivelRelativo(v / max)] : 'var(--ids-line)',
            }}
          />
        ))}
      </div>
      <div className="mt-1 flex justify-between text-[10.5px] tabular-nums text-ink-3">
        <span>00:00</span>
        <span>12:00</span>
        <span>23:00</span>
      </div>
    </div>
  )
}

function EstadoCorte({ d }: { d: FichaAtacanteDatos['lista_negra'] }) {
  const { puede } = useSesion()
  if (d.nunca) return <p className="text-xs text-ink-2">Está en «Nunca bloquear»: el panel no la corta.</p>
  if (d.en_router?.estado === 'en_router') {
    return (
      <p className="text-xs text-ink-2">
        <Chip variante="ok">Cortada en el router</Chip>
        {d.en_router.hasta ? ` hasta ${formatearFechaHoraCorta(d.en_router.hasta)}` : ''}
      </p>
    )
  }
  if (d.en_router?.estado === 'pendiente') {
    return <p className="text-xs text-ink-2">Se cortará en el próximo envío al router.</p>
  }
  if (d.en_router?.estado === 'no_va') {
    return <p className="text-xs text-ink-2">Todavía no llega al mínimo de ataques para cortarla.</p>
  }
  return (
    <p className="text-xs text-ink-2">
      La lista negra automática está apagada.{' '}
      {puede('puntos.atacantes') && (
        <Link to="/ajustes/mikrotik" className={enlace}>
          Activarla
        </Link>
      )}
    </p>
  )
}

function Huella({ h }: { h: FichaAtacanteDatos['huella'] }) {
  const filas: [string, string[]][] = [
    ['Programa', h.herramientas],
    ['Saludo SSH', h.ssh],
    ['Huella SSH', h.hassh],
    ['Huella TLS', [...h.ja4, ...h.ja3]],
    ['Se presenta como', h.navegadores],
  ]
  const conDatos = filas.filter(([, v]) => v.length > 0)
  return (
    <>
      <dl>
        {h.id && (
          <Dato nombre="Código de huella">
            <Copiar texto={h.id} className="font-mono" />
          </Dato>
        )}
        {conDatos.map(([nombre, valores]) => (
          <Dato key={nombre} nombre={nombre}>
            {valores.map((v) => (
              <span key={v} className="block break-all">
                {v}
              </span>
            ))}
          </Dato>
        ))}
      </dl>
      {conDatos.length === 0 && (
        <p className="mt-1 text-xs text-ink-2">Sus conexiones no han dejado ver qué programa usa.</p>
      )}
      {h.peticiones.length > 0 && (
        <details className="mt-2 text-xs">
          <summary className="cursor-pointer font-semibold text-ink">Lo que ha pedido ({h.peticiones.length})</summary>
          <ul className="mt-1 space-y-0.5 font-mono text-ink-2">
            {h.peticiones.map((p) => (
              <li key={p} className="break-all">
                {p}
              </li>
            ))}
          </ul>
        </details>
      )}
      <p className="mt-2 text-[11px] leading-snug text-ink-3">
        El código resume cómo actúa: dos direcciones con el mismo hacen lo mismo. No identifica a una persona.
      </p>
    </>
  )
}

function Contenido({ d, onAbrir }: { d: FichaAtacanteDatos; onAbrir: (ip: string) => void }) {
  const { sesion, puede, nodoActivo } = useSesion()
  const nombrePunto = (pid: string) => sesion?.puntos.find((p) => p.id === pid)?.nombre || pid
  const u = d.ubicacion
  const conNodo = nodoActivo ? `&nodo=${encodeURIComponent(nodoActivo)}` : ''
  return (
    <div className="min-w-0 space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <Copiar texto={d.ip} className="text-base font-bold text-ink" />
        <ChipNivel nivel={d.riesgo.nivel} puntos={d.riesgo.puntos} />
        {d.dueno.conocido && <Chip variante="ok">Servicio conocido</Chip>}
        {d.firmas.some((f) => f.nueva) && <Chip variante="warn">Ataque nuevo en tu red</Chip>}
      </div>

      {d.salientes.length > 0 && (
        <div className="flex gap-2 rounded-[12px] border border-[#f3c4c4] bg-bad-soft p-3 text-sm text-bad dark:border-bad/30">
          <AlertTriangle className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
          <div>
            <strong>Equipos de tu red han contactado con esta dirección.</strong> Pueden estar infectados:
            <ul className="mt-1 list-disc pl-5 text-xs">
              {d.salientes.slice(0, 5).map((s) => (
                <li key={`${s.pid}-${s.ip}`}>
                  <span className="font-mono">{s.ip}</span> ({nombrePunto(s.pid)}) · {n(s.alertas)} veces · {s.firma}
                </li>
              ))}
            </ul>
          </div>
        </div>
      )}

      {d.alertas > 0 ? (
        <div className="rounded-[12px] bg-surface-2 p-3.5 text-sm">
          <strong className="text-ink">{d.explicacion.titulo}.</strong>{' '}
          <span className="text-ink-2">{d.explicacion.que}</span>
          <p className="mt-1.5 text-ink-2">
            <strong className="text-ink">{d.conducta.titulo}.</strong> {d.conducta.detalle} {d.conducta.ritmo}
          </p>
        </div>
      ) : (
        <div className="rounded-[12px] bg-surface-2 p-3.5 text-sm text-ink-2">
          No hay ataques de esta dirección en el periodo elegido. Prueba con más días.
        </div>
      )}

      {d.recomendaciones.length > 0 && (
        <Bloque titulo="Qué hacer" icono={ListChecks}>
          <ol className="list-decimal space-y-1 pl-5 text-xs text-ink-2">
            {d.recomendaciones.map((r) => (
              <li key={r}>{r}</li>
            ))}
          </ol>
        </Bloque>
      )}

      <div className="grid gap-3 md:grid-cols-2">
        <Bloque titulo="Dónde está" icono={MapPin}>
          <dl>
            <Dato nombre="Lugar aproximado">{lugar(u) || 'Desconocido'}</Dato>
            {u.red && <Dato nombre="Operador">{u.red}</Dato>}
            {u.asn && <Dato nombre="Red">AS{u.asn}</Dato>}
            {d.dueno.org && d.dueno.org !== '-' && <Dato nombre="Dueño del bloque">{d.dueno.org}</Dato>}
            {u.lat !== undefined && u.lon !== undefined && (
              <Dato nombre="Coordenadas">
                <a
                  className={enlace}
                  href={`https://www.openstreetmap.org/?mlat=${u.lat}&mlon=${u.lon}#map=9/${u.lat}/${u.lon}`}
                  target="_blank"
                  rel="noopener noreferrer"
                >
                  {u.lat}, {u.lon}
                </a>
              </Dato>
            )}
          </dl>
          <p className="mt-2 text-[11px] leading-snug text-ink-3">
            Es una estimación por la dirección IP. El atacante puede estar en otro sitio y usar este equipo de paso.
          </p>
        </Bloque>

        <Bloque titulo="Huella del atacante" icono={Fingerprint}>
          <Huella h={d.huella} />
        </Bloque>

        <Bloque titulo="Cuándo ataca" icono={Search}>
          <HorasDelDia horas={d.por_hora} />
          <dl className="mt-2">
            <Dato nombre="Primera y última alerta">
              {formatearFechaHoraCorta(d.primera_us, { unidad: 'us' })} →{' '}
              {formatearFechaHoraCorta(d.ultima_us, { unidad: 'us' })}
            </Dato>
            <Dato nombre="Historial">
              {d.historia.dias > 0
                ? `${d.historia.dias} ${d.historia.dias === 1 ? 'día' : 'días'} atacando, desde el ${formatearFecha(d.historia.primera)}`
                : 'Sin ataques guardados de días anteriores'}
            </Dato>
          </dl>
        </Bloque>

        <Bloque titulo="Listas negras" icono={Ban}>
          <EstadoCorte d={d.lista_negra} />
          {d.listas.length > 0 ? (
            <ul className="mt-2 space-y-1 text-xs text-ink-2">
              {d.listas.map((l) => (
                <li key={l.id}>
                  <strong className="text-ink">{l.nombre}</strong>: {l.que || 'lista pública de atacantes'}
                </li>
              ))}
            </ul>
          ) : (
            <p className="mt-2 text-xs text-ink-2">No está en ninguna de las listas públicas que usa el panel.</p>
          )}
        </Bloque>

        <Bloque titulo={`Qué busca (${n(d.total_puertos)} ${d.total_puertos === 1 ? 'puerto' : 'puertos'})`} icono={Network}>
          <dl>
            {d.puertos.slice(0, 6).map((p) => (
              <Dato key={p.puerto} nombre={`${p.puerto}${p.servicio ? ` · ${p.servicio}` : ''}`}>
                {n(p.alertas)}
              </Dato>
            ))}
          </dl>
        </Bloque>

        <Bloque
          titulo={`A quién ataca (${n(d.total_objetivos)} ${d.total_objetivos === 1 ? 'equipo' : 'equipos'})`}
          icono={Target}
        >
          <dl>
            {d.objetivos.slice(0, 6).map((o) => (
              <Dato key={`${o.pid}-${o.ip}`} nombre={`${o.ip} · ${nombrePunto(o.pid)}`}>
                {n(o.alertas)}
              </Dato>
            ))}
          </dl>
        </Bloque>
      </div>

      {d.firmas.length > 0 && (
        <Bloque titulo="Pruebas: reglas que han saltado" icono={AlertTriangle}>
          <ul className="space-y-1.5 text-xs">
            {d.firmas.slice(0, 8).map((f) => (
              <li key={f.firma} className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
                <span className="min-w-0 break-words font-mono text-ink">{f.firma}</span>
                <span className="text-ink-3">{n(f.alertas)} veces</span>
                {f.nueva && <Chip variante="warn">Nueva</Chip>}
                {f.cve.map((c) => (
                  <Chip key={c} variante="muted">
                    {c}
                  </Chip>
                ))}
                {f.tecnicas.map((t) => (
                  <Chip key={t} variante="muted" title="Técnica según MITRE ATT&CK">
                    {t.replaceAll('_', ' ')}
                  </Chip>
                ))}
              </li>
            ))}
          </ul>
        </Bloque>
      )}

      {d.parecidos.total > 0 && (
        <Bloque titulo={`Otros que actúan igual (${n(d.parecidos.total)})`} icono={Users}>
          <p className="mb-2 text-xs text-ink-2">
            Son de su misma red o hacen lo mismo contra los mismos puertos: puede ser la misma campaña.
          </p>
          <ul className="flex flex-wrap gap-1.5">
            {d.parecidos.filas.map((p) => (
              <li key={p.ip}>
                <button
                  type="button"
                  onClick={() => onAbrir(p.ip)}
                  title={`${nombrePais(p.pais) || 'País desconocido'} · ${n(p.alertas)} alertas`}
                  className="toque relative cursor-pointer rounded-full border border-line bg-surface-2 px-2.5 py-0.5 font-mono text-[11.5px] text-ink hover:border-brand focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50"
                >
                  {p.ip}
                </button>
              </li>
            ))}
          </ul>
        </Bloque>
      )}

      <details className="rounded-[12px] border border-line p-3.5 text-xs">
        <summary className="cursor-pointer font-semibold text-ink">
          Por qué tiene riesgo {d.riesgo.puntos} de 100
        </summary>
        <ul className="mt-2 space-y-1 text-ink-2">
          {d.riesgo.motivos.map((m) => (
            <li key={m.texto}>
              <strong className="tabular-nums text-ink">+{m.puntos}</strong> {m.texto}
            </li>
          ))}
        </ul>
      </details>

      <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs">
        {puede('resumen.eventos') && (
          <Link className={enlace} to={`/eventos?tipo=alert&ip=${encodeURIComponent(d.ip)}${conNodo}`}>
            Ver todos sus eventos
          </Link>
        )}
        {puede('reputacion.consultar') && (
          <Link className={enlace} to={`/reputacion?ips=${encodeURIComponent(d.ip)}${conNodo}`}>
            Ver quién más la ha denunciado
          </Link>
        )}
        {d.corte && <span className="text-ink-3">Hay más eventos de los que se analizan: {d.corte}.</span>}
      </div>
    </div>
  )
}

/** Ficha de un atacante: qué hace, con qué, desde dónde y qué conviene hacer. */
export function FichaAtacante({
  ip,
  onCerrar,
  onAbrir,
}: {
  ip: string | null
  onCerrar: () => void
  onAbrir: (ip: string) => void
}) {
  const { nodoActivo } = useSesion()
  const [horas, setHoras] = React.useState<number>(24)
  const { data, isLoading, error } = useQuery({
    queryKey: ['ataques', 'ficha', ip, horas, nodoActivo],
    queryFn: () => obtenerFichaAtacante(ip ?? '', horas, nodoActivo),
    enabled: ip !== null,
    staleTime: 60_000,
    retry: false,
  })
  return (
    <Modal abierto={ip !== null} onCerrar={onCerrar} titulo="Ficha del atacante" tamano="xl">
      <div className="mb-3 flex flex-wrap gap-1.5" role="group" aria-label="Periodo que se analiza">
        {PERIODOS.map(([h, texto]) => (
          <button
            key={h}
            type="button"
            aria-pressed={horas === h}
            onClick={() => setHoras(h)}
            className={cn(
              'toque relative cursor-pointer rounded-full border px-3 py-1 text-xs font-semibold focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50',
              horas === h ? 'border-brand bg-brand-soft text-brand-ink' : 'border-line text-ink-2 hover:bg-surface-2',
            )}
          >
            {texto}
          </button>
        ))}
      </div>
      {isLoading ? (
        <Cargando texto="Analizando sus ataques…" />
      ) : error ? (
        <EstadoVacio
          titulo="No se pudo analizar esta dirección"
          descripcion={error instanceof ErrorApi ? error.mensaje : 'Inténtalo de nuevo en unos segundos.'}
        />
      ) : data ? (
        <Contenido d={data} onAbrir={onAbrir} />
      ) : null}
    </Modal>
  )
}
