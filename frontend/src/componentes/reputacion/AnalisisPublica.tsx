import * as React from 'react'
import { Send } from 'lucide-react'
import { ErrorApi } from '../../api/cliente'
import {
  useEnviarCuarentena,
  type AnalisisPublica as DatosAnalisis,
  type CausantePublica,
  type DnsblInfo,
  type SalidaListas,
} from '../../api/proteccion'
import { useSesion } from '../../contexto/SesionContexto'
import { formatearFechaHoraCorta } from '../../lib/fechas'
import { cn } from '../../lib/utils'
import { Boton } from '../ui/Boton'
import { Confirmar } from '../ui/Confirmar'
import { Copiar } from '../ui/Copiar'

type AvisoFn = (titulo: string, mensaje: string, tono: 'ok' | 'bad' | 'info') => void

/** Cuánto estuvo listada, en algo que se lea de un vistazo. */
export function duracionListada(seg: number): string {
  const s = Math.floor(seg || 0)
  if (s < 3600) return `${Math.floor(s / 60)} min`
  if (s < 86400) return `${Math.floor(s / 3600)} h`
  const d = Math.floor(s / 86400)
  const h = Math.floor((s % 86400) / 3600)
  return h ? `${d} d ${h} h` : `${d} d`
}

const COLOR_SALIDA: Record<string, string> = {
  espera: 'border-[#f2d3ad] bg-warn-soft text-warn dark:border-warn/30',
  caduca: 'border-[#b7e0c2] bg-ok-soft text-ok dark:border-ok/30',
  pedir: 'border-brand/25 bg-brand-soft text-brand-ink',
}

function ListaCausantes({
  causantes,
  onCuarentena,
  puedeEnviar,
}: {
  causantes: CausantePublica[]
  onCuarentena: (c: CausantePublica) => void
  puedeEnviar: boolean
}) {
  return (
    <ul className="mt-1.5 space-y-1.5 pl-1 text-xs">
      {causantes.map((c) => (
        <li key={c.clave} className="flex flex-wrap items-center gap-2">
          <Copiar texto={c.ip} className="font-mono font-semibold text-ink" />
          <span className="text-ink-2">{c.motivos.join(', ')}</span>
          {c.en_cuarentena ? (
            <span className="font-semibold text-ok">✓ ya en cuarentena</span>
          ) : puedeEnviar ? (
            <Boton tamano="sm" variante="peligro" onClick={() => onCuarentena(c)}>
              <Send className="size-3" aria-hidden="true" />
              Cuarentena
            </Boton>
          ) : null}
        </li>
      ))}
    </ul>
  )
}

function BloqueSalida({ salida }: { salida: SalidaListas }) {
  const t = salida.tendencia
  const plan = salida.plan
  return (
    <div
      className={cn('space-y-2 rounded-[8px] border p-2.5 text-xs', COLOR_SALIDA[salida.estado] ?? 'border-line bg-surface-2 text-ink-2')}
      data-prueba="salida-listas"
    >
      <p className="font-bold">Qué toca hacer ahora: {salida.titulo}</p>
      <p className="text-ink-2">{salida.detalle}</p>
      {t.pico > 0 && t.pico !== t.hoy && (
        <p className="text-ink-2">
          Direcciones listadas: <b>{t.pico}</b> en el peor momento → <b>{t.hoy}</b> hoy
          {t.desde_pico ? `, bajando desde hace ${t.desde_pico} día(s)` : ''}.
        </p>
      )}
      <ul className="list-disc space-y-1 pl-5 text-ink">
        {salida.listas.map((l) => (
          <li key={l.nombre}>
            <b>{l.nombre}</b> — {l.politica}
            {l.url && (
              <>
                {' '}
                <a href={l.url} target="_blank" rel="noopener noreferrer" className="text-brand hover:underline">
                  abrir
                </a>
              </>
            )}
            {l.nota && <div className="text-ink-2">{l.nota}</div>}
          </li>
        ))}
      </ul>
      {salida.expediente && (
        <details>
          <summary className="cursor-pointer font-semibold">Texto para el formulario</summary>
          <p className="my-1.5 text-ink-2">
            En inglés, que es lo que piden. Lleva lo que esos formularios preguntan y lo que casi nadie puede
            aportar: que el abuso ya paró y desde cuándo.
          </p>
          <textarea
            readOnly
            rows={12}
            value={salida.expediente}
            onClick={(e) => e.currentTarget.select()}
            aria-label="Texto para el formulario"
            className="w-full rounded-[8px] border border-line bg-surface p-2 font-mono text-[11.5px] text-ink"
          />
        </details>
      )}
      {plan && (
        <div className="space-y-1.5 pt-1 text-ink">
          <p className="font-semibold">Qué bloquear para dejar de abusar</p>
          <p className="text-ink-2">
            Por aquí sale el abuso de los últimos {plan.dias} días, medido por el sensor.{' '}
            <b>Salir de una lista negra empieza por dejar de abusar</b>: pedir la salida con el abuso en marcha
            vuelve a listarte, y algunas listas castigan la reincidencia.
          </p>
          {plan.ia && (
            <div className="rounded-[8px] border border-brand/25 bg-surface p-2">
              <b>Lectura de la IA:</b> {plan.ia.resumen}
              <div className="mt-1 text-ink-2">
                Orden sugerido con {plan.ia.modelo}. <b>Es una opinión sobre lo medido</b>, no una medición: los
                puertos y los números de la tabla salen del sensor, no del modelo.
                {plan.ia.inventados > 0 &&
                  ` Se descartaron ${plan.ia.inventados} puerto(s) que el modelo nombró y no estaban en los datos.`}
              </div>
            </div>
          )}
          <div className="overflow-x-auto">
            <table className="w-full text-left">
              <thead>
                <tr className="text-ink-2">
                  <th className="pr-2">#</th>
                  <th className="pr-2">Puerto</th>
                  <th className="pr-2">Qué es</th>
                  <th className="pr-2 text-right">Alertas</th>
                  <th className="pr-2 text-right">Peso</th>
                  <th>Por qué cerrarlo</th>
                </tr>
              </thead>
              <tbody>
                {plan.filas.map((f) => (
                  <tr key={f.puerto}>
                    <td className="pr-2 tabular-nums">{f.n}</td>
                    <td className="pr-2 font-mono">{f.puerto}</td>
                    <td className="pr-2">{f.que_es || '—'}</td>
                    <td className="pr-2 text-right tabular-nums">{f.alertas.toLocaleString('es-EC')}</td>
                    <td className="pr-2 text-right tabular-nums">{f.peso} %</td>
                    <td>{f.motivo || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {plan.reglas && (
            <details>
              <summary className="cursor-pointer font-semibold">Reglas para el MikroTik (los 5 primeros)</summary>
              <p className="my-1.5 text-ink-2">
                Cortan la salida de esos puertos <b>solo a los abonados ya fichados</b>, no a toda la red. Para el
                corte general, quita el <code className="font-mono">src-address-list</code>.
              </p>
              <pre className="overflow-x-auto rounded-[8px] border border-transparent bg-[#0f1720] p-2.5 dark:border-line font-mono text-[11.5px] text-[#e6edf3]">
                {plan.reglas}
              </pre>
            </details>
          )}
          <p className="text-ink-2">
            <b>Y después:</b> con el abuso cortado, los días limpios empiezan a contar solos (llevas{' '}
            <b>{plan.limpio}</b>) y arriba aparece cuándo se puede pedir la salida de cada lista y con qué pruebas.
          </p>
        </div>
      )}
    </div>
  )
}

/** Lo que la tarjeta «Tus IPs públicas» cruza por cada entrada: direcciones listadas, quién lo está
 * causando (con su botón Cuarentena), a quién mirar por el listado, qué toca hacer ahora y el
 * historial de movimientos en listas negras. */
export function AnalisisPublica({
  analisis,
  dnsbl,
  onAviso,
}: {
  analisis?: DatosAnalisis
  dnsbl?: DnsblInfo
  onAviso: AvisoFn
}) {
  const { puede } = useSesion()
  const enviarMut = useEnviarCuarentena()
  const [pendiente, setPendiente] = React.useState<{ c: CausantePublica; vieja: boolean; mensaje?: string } | null>(
    null,
  )
  const puedeEnviar = puede('cuarentena.enviar')

  const enviar = async (c: CausantePublica, vieja: boolean) => {
    try {
      const res = await enviarMut.mutateAsync({ ip: c.clave, score: c.riesgo, lista: 'normal', confirmar_vieja: vieja })
      onAviso('Cuarentena actualizada', res.mensaje, 'ok')
    } catch (err) {
      if (err instanceof ErrorApi && err.estado === 409 && !vieja) {
        setPendiente({ c, vieja: true, mensaje: err.mensaje })
        return
      }
      onAviso('No se pudo enviar', err instanceof Error ? err.message : 'Error inesperado.', 'bad')
    }
  }

  const peores = Object.entries(dnsbl?.ips ?? {})
    .filter(([, v]) => !v.solo_pbl)
    .slice(0, 8)
  const movimientos = [...(dnsbl?.eventos ?? [])].slice(-12).reverse()

  return (
    <div className="space-y-2.5">
      {dnsbl?.ts && (dnsbl.n_listadas ?? 0) > 0 && peores.length > 0 && (
        <ul className="list-disc pl-5 text-xs text-bad" aria-label="Direcciones en listas de bloqueo">
          {peores.map(([ip, v]) => (
            <li key={ip}>
              <b className="font-mono">{ip}</b> — {(v.listas ?? []).join(', ')}
            </li>
          ))}
        </ul>
      )}
      {dnsbl?.ts && (dnsbl.n_pbl ?? 0) > 0 && (
        <p className="text-xs text-ink-2">
          {dnsbl.n_pbl} en la PBL de Spamhaus, que es <b>lo normal</b> en un rango residencial: dice que por ahí no
          debería salir correo directo. Solo importa si tu servidor de correo sale por esa IP.
        </p>
      )}
      {dnsbl?.ts && (dnsbl.rechazadas ?? []).length > 0 && (
        <p className="text-xs text-warn">
          {(dnsbl.rechazadas ?? []).join(', ')} no acepta consultas desde el resolutor de este servidor (pasa con
          los públicos tipo 8.8.8.8). Usa un resolutor propio para que el dato sea fiable.
        </p>
      )}
      {dnsbl?.ts && (dnsbl.omitidas ?? []).length > 0 && (
        <p className="text-xs text-warn">
          Sin consultar por licencia (edición comercial): {(dnsbl.omitidas ?? []).join(', ')}.
        </p>
      )}
      {dnsbl?.ts && dnsbl.truncado && (
        <p className="text-xs text-ink-2">
          Se revisaron las primeras {(dnsbl.n_ips ?? 0).toLocaleString('es-EC')} direcciones de la red.
        </p>
      )}

      {analisis?.listado &&
        (analisis.listado.solo_infra ? (
          <p className="text-xs text-ink-2">
            El listado es de <b>red secuestrada (DROP)</b>, no de un equipo infectado: va por asignación y BGP, no
            por ningún abonado. Buscar un CPE aquí es buscar donde no está.
          </p>
        ) : analisis.listado.culpables.length === 0 ? (
          <p className="text-xs text-ink-2">
            Te listan por <b>{analisis.listado.por_que}</b>, pero ningún CPE de este nodo aparece haciendo eso en la
            ventana actual. Puede haber pasado antes de la ventana, o salir por otro nodo.
          </p>
        ) : (
          <details open className="text-xs">
            <summary className="cursor-pointer font-semibold text-ink">
              A quién mirar por este listado ({analisis.listado.culpables.length})
            </summary>
            <p className="mt-1 text-ink-2">
              Te listan por <b>{analisis.listado.por_que}</b>. Estos son los CPEs de este nodo que más encajan con
              eso, ordenados. Son <b>candidatos</b>: con NAT nada une un listado con un abonado concreto, así que
              confirma en la ficha antes de cortar.
            </p>
            <ListaCausantes
              causantes={analisis.listado.culpables}
              puedeEnviar={puedeEnviar}
              onCuarentena={(c) => setPendiente({ c, vieja: false })}
            />
          </details>
        ))}

      {analisis?.salida && <BloqueSalida salida={analisis.salida} />}

      {movimientos.length > 0 && (
        <details className="text-xs">
          <summary className="cursor-pointer text-ink-2">
            Historial de listas negras ({dnsbl?.eventos?.length ?? 0} movimiento(s))
          </summary>
          <p className="my-1 text-ink-2">
            Cuándo entró cada dirección, en qué lista y cuánto tardó en salir. Si una IP entra, sale y vuelve a
            entrar, la causa no se limpió: se cortó al abonado equivocado o quedó otro emitiendo.
          </p>
          <table className="w-full text-left" aria-label="Historial de listas negras">
            <tbody>
              {movimientos.map((m, i) => {
                const salio = m.ev === 'sale'
                return (
                  <tr key={`${m.ts}-${m.ip}-${m.lista}-${i}`}>
                    <td className="whitespace-nowrap pr-2 font-mono">{formatearFechaHoraCorta(m.ts)}</td>
                    <td className="pr-2 font-mono">{m.ip}</td>
                    <td className={cn('whitespace-nowrap pr-2 font-bold', salio ? 'text-ok' : 'text-bad')}>
                      {salio ? 'SALIÓ' : 'ENTRÓ'}
                    </td>
                    <td>
                      {m.lista}
                      {salio && m.estuvo ? (
                        <span className="text-ink-2"> · estuvo {duracionListada(m.estuvo)}</span>
                      ) : null}
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </details>
      )}

      {analisis?.con_categorias &&
        (analisis.causantes.length > 0 ? (
          <details open className="text-xs">
            <summary className="cursor-pointer font-semibold text-ink">
              Quién lo está causando ({analisis.causantes.length})
            </summary>
            <ListaCausantes
              causantes={analisis.causantes}
              puedeEnviar={puedeEnviar}
              onCuarentena={(c) => setPendiente({ c, vieja: false })}
            />
          </details>
        ) : (
          <p className="text-xs text-ink-2">
            Ningún CPE de este nodo coincide ahora mismo con ese tipo de tráfico: puede haberse limpiado solo, o el
            abuso salir por otro nodo.
          </p>
        ))}

      <Confirmar
        abierto={Boolean(pendiente)}
        onCerrar={() => setPendiente(null)}
        onConfirmar={async () => {
          const actual = pendiente
          setPendiente(null)
          if (actual) await enviar(actual.c, actual.vieja)
        }}
        titulo={pendiente?.vieja ? 'Evidencia antigua' : 'Enviar a cuarentena'}
        mensaje={
          pendiente?.vieja
            ? `${pendiente.mensaje ?? ''} ¿Deseas enviarla de todas formas?`
            : `${pendiente?.c.ip ?? ''} entra en la lista del MikroTik de su punto. Es un candidato: confirma en su ficha antes de cortar.`
        }
        textoConfirmar={pendiente?.vieja ? 'Enviar de todas formas' : 'Enviar'}
        peligro
        ocupado={enviarMut.isPending}
      />
    </div>
  )
}
