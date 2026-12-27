import * as React from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Loader2, Sparkles, Trash2 } from 'lucide-react'
import {
  quitarBloqueadoIaDnsIds,
  revisarDominioIa,
  useDnsIds,
  type BloqueadoIa,
  type RevisarIaRespuesta,
} from '../../api/ajustes'
import { ErrorApi } from '../../api/cliente'
import { formatearFechaHoraCorta } from '../../lib/fechas'
import { AccionesFila } from '../ui/AccionesFila'
import { type TonoAviso } from '../ui/Aviso'
import { Boton } from '../ui/Boton'
import { Chip } from '../ui/Chip'
import { Confirmar } from '../ui/Confirmar'
import { Copiar } from '../ui/Copiar'
import { Modal } from '../ui/Modal'
import { EstadoVacio, Tabla, Td, Th } from '../ui/Tabla'
import {
  Tarjeta,
  TarjetaCabecera,
  TarjetaCuerpo,
  TarjetaTitulo,
  TarjetaTituloPlegable,
  usePlegable,
} from '../ui/Tarjeta'

type AvisoDns = { titulo: string; mensaje: string; tono: TonoAviso }

/**
 * Lo del DNS que hace la IA, en el apartado Ajustes → IA (el user, 2026-12-26: «todo lo que es IA en un
 * solo apartado»): los dominios que la IA bloqueó (con «Quitar») y revisar un dominio a mano. Antes
 * estaba en DNS del IDS; la API es la misma (GET /api/v1/ajustes/dns-ids, permiso ajustes.dnsids).
 */
export function IaDns({ onAviso }: { onAviso: (a: AvisoDns) => void }) {
  const queryClient = useQueryClient()
  const consulta = useDnsIds(true)
  const [iaAbierta, alternarIa] = usePlegable('ajustes-dnsids-ia')
  const [iaQuitar, setIaQuitar] = React.useState<BloqueadoIa | null>(null)
  const [dominioIa, setDominioIa] = React.useState('')
  const [resultadoIa, setResultadoIa] = React.useState<RevisarIaRespuesta | null>(null)

  React.useEffect(() => {
    if (consulta.error) {
      onAviso({
        titulo: 'No se pudieron cargar los bloqueados por la IA',
        mensaje: consulta.error instanceof ErrorApi ? consulta.error.mensaje : 'Error al consultar DNS del IDS.',
        tono: 'bad',
      })
    }
  }, [consulta.error, onAviso])

  const recargar = () => {
    void queryClient.invalidateQueries({ queryKey: ['ajustes-dns-ids'] })
  }

  const mutQuitarIa = useMutation({
    mutationFn: (dominio: string) => quitarBloqueadoIaDnsIds(dominio),
    onSuccess: () => {
      setIaQuitar(null)
      recargar()
      onAviso({
        titulo: 'Dominio quitado',
        mensaje:
          'Se sacó de los bloqueados por la IA y pasó a «Dominios que nunca se bloquean». La zona se está regenerando.',
        tono: 'ok',
      })
    },
    onError: (err) => {
      setIaQuitar(null)
      onAviso({
        titulo: 'No se pudo quitar el dominio',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al quitar el dominio bloqueado por la IA.',
        tono: 'bad',
      })
    },
  })

  const mutRevisarIa = useMutation({
    mutationFn: (dominio: string) => revisarDominioIa(dominio),
    onSuccess: (res) => {
      setResultadoIa(res)
    },
    onError: (err) => {
      const noDisponible = err instanceof ErrorApi && err.codigo === 'IA_NO_DISPONIBLE'
      onAviso({
        titulo: noDisponible ? 'IA no disponible' : 'No se pudo revisar el dominio',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al consultar la IA.',
        tono: noDisponible ? 'info' : 'bad',
      })
    },
  })

  const datos = consulta.data
  const puntos = datos?.puntos ?? []
  const fuentes = datos?.fuentes ?? []
  const bloqueadosIa = datos?.bloqueados_ia ?? []
  const nombrePunto = (pid: string) => puntos.find((p) => p.pid === pid)?.nombre || pid

  const alEnviarRevisarIa = (e: React.FormEvent) => {
    e.preventDefault()
    const dominio = dominioIa.trim().toLowerCase().replace(/\.+$/, '')
    if (!dominio || /\s|\*/.test(dominio) || !dominio.includes('.')) {
      onAviso({
        titulo: 'Dominio no válido',
        mensaje: 'Escribe un dominio válido sin comodines (ej. servicio.example.com).',
        tono: 'bad',
      })
      return
    }
    mutRevisarIa.mutate(dominio)
  }

  return (
    <>
      <Tarjeta className="overflow-hidden">
        <TarjetaCabecera className={iaAbierta ? undefined : 'border-b-0'}>
          <div>
            <TarjetaTituloPlegable
              abierta={iaAbierta}
              onAlternar={alternarIa}
              controla="contenido-dnsids-ia"
            >
              Bloqueados por la IA
            </TarjetaTituloPlegable>
            <p className="mt-0.5 text-xs text-ink-2">
              La IA revisa los dominios que marca Suricata y bloquea solo los que da por maliciosos.
              «Quitar» lo pasa a «Dominios que nunca se bloquean».
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Chip variante="default">{bloqueadosIa.length} bloqueados</Chip>
          </div>
        </TarjetaCabecera>

        {!iaAbierta ? null : bloqueadosIa.length === 0 ? (
          <TarjetaCuerpo id="contenido-dnsids-ia">
            <EstadoVacio titulo="La IA aún no ha bloqueado ningún dominio." />
          </TarjetaCuerpo>
        ) : (
          <div id="contenido-dnsids-ia">
          <Tabla id="ajustes-dnsids-ia" aria-label="Bloqueados por la IA">
            <thead>
              <tr>
                <Th peso={1.7}>Dominio</Th>
                <Th peso={1.8} encoge>
                  Motivo
                </Th>
                <Th peso={1.4} encoge>
                  Firma
                </Th>
                <Th peso={0.9}>Punto</Th>
                <Th peso={1.0}>Fecha</Th>
                <Th peso={0.7} sinOrden>
                  Acciones
                </Th>
              </tr>
            </thead>
            <tbody>
              {bloqueadosIa.map((b) => (
                <tr key={b.dominio}>
                  <Td valor={b.dominio}>
                    <Copiar texto={b.dominio} flotante className="font-mono font-semibold text-ink" />
                  </Td>
                  <Td
                    encoge
                    valor={b.motivo || ''}
                    title={[b.motivo, b.modelo].filter(Boolean).join(' · ') || undefined}
                    className="text-xs text-ink-2"
                  >
                    {b.motivo || '—'}
                  </Td>
                  <Td encoge valor={b.firma || ''} title={b.firma || undefined} className="text-xs text-ink-2">
                    {b.firma || '—'}
                  </Td>
                  <Td valor={nombrePunto(b.punto)} title={b.punto || undefined} className="text-xs text-ink-2">
                    {b.punto ? nombrePunto(b.punto) : '—'}
                  </Td>
                  <Td valor={b.agregado || 0} className="font-mono text-xs text-ink-2">
                    {b.agregado ? formatearFechaHoraCorta(b.agregado) : '—'}
                  </Td>
                  <Td>
                    <AccionesFila
                      sujeto={b.dominio}
                      acciones={[
                        {
                          texto: 'Quitar',
                          icono: Trash2,
                          peligro: true,
                          deshabilitada: mutQuitarIa.isPending,
                          onSelect: () => setIaQuitar(b),
                        },
                      ]}
                    />
                  </Td>
                </tr>
              ))}
            </tbody>
          </Tabla>
          </div>
        )}
      </Tarjeta>

      <Tarjeta>
        <TarjetaCabecera>
          <div>
            <TarjetaTitulo>Revisar un dominio con IA</TarjetaTitulo>
            <p className="mt-0.5 text-xs text-ink-2">
              Consulta el veredicto de la IA sobre un dominio y comprueba si está en las listas de
              bloqueo o en «nunca bloquear». La IA solo recomienda.
            </p>
          </div>
        </TarjetaCabecera>
        <TarjetaCuerpo>
          <form onSubmit={alEnviarRevisarIa} className="flex flex-wrap items-center gap-2">
            <input
              type="text"
              aria-label="Dominio a revisar con IA"
              value={dominioIa}
              onChange={(e) => setDominioIa(e.target.value)}
              placeholder="Ej. servicio.example.com"
              className="h-9 min-w-[220px] flex-1 rounded-[8px] border border-line bg-surface px-3 font-mono text-sm text-ink placeholder:font-sans placeholder:text-ink-3 focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/25 sm:max-w-sm"
            />
            <Boton
              type="submit"
              tamano="sm"
              disabled={mutRevisarIa.isPending || !dominioIa.trim()}
            >
              {mutRevisarIa.isPending ? (
                <Loader2 className="size-3.5 animate-spin" aria-hidden="true" />
              ) : (
                <Sparkles className="size-3.5" aria-hidden="true" />
              )}
              {mutRevisarIa.isPending ? 'Revisando…' : 'Revisar'}
            </Boton>
          </form>
        </TarjetaCuerpo>
      </Tarjeta>

      <Confirmar
        abierto={iaQuitar !== null}
        onCerrar={() => setIaQuitar(null)}
        onConfirmar={() => {
          if (iaQuitar) mutQuitarIa.mutate(iaQuitar.dominio)
        }}
        titulo="Quitar dominio bloqueado por la IA"
        mensaje={`«${iaQuitar?.dominio ?? ''}» dejará de bloquearse y pasará a «Dominios que nunca se bloquean» para que la IA no lo vuelva a bloquear.`}
        textoConfirmar="Quitar"
        peligro
        ocupado={mutQuitarIa.isPending}
      />

      <Modal
        abierto={resultadoIa !== null}
        onCerrar={() => setResultadoIa(null)}
        titulo={resultadoIa ? `Revisión de ${resultadoIa.dominio}` : ''}
        descripcion="La IA solo recomienda; tú decides si bloquear o excluir un dominio."
        tamano="md"
        pie={
          <Boton variante="contorno" onClick={() => setResultadoIa(null)}>
            Cerrar
          </Boton>
        }
      >
        {resultadoIa && (
          <div className="space-y-3 text-sm">
            <div className="space-y-1">
              <p className="text-xs font-semibold uppercase tracking-wider text-ink-3">Veredicto</p>
              <div className="flex flex-wrap items-center gap-2">
                {resultadoIa.veredicto ? (
                  <Chip
                    variante={
                      resultadoIa.veredicto.veredicto === 'malicioso'
                        ? 'bad'
                        : resultadoIa.veredicto.veredicto === 'legitimo'
                          ? 'warn'
                          : 'muted'
                    }
                  >
                    {resultadoIa.veredicto.veredicto === 'malicioso'
                      ? 'Malicioso'
                      : resultadoIa.veredicto.veredicto === 'legitimo'
                        ? 'Parece legítimo'
                        : 'Dudoso'}
                  </Chip>
                ) : (
                  <Chip variante="muted">Sin veredicto</Chip>
                )}
                {resultadoIa.veredicto?.modelo && (
                  <span className="font-mono text-xs text-ink-3">{resultadoIa.veredicto.modelo}</span>
                )}
              </div>
              <p className="text-xs text-ink-2">
                {resultadoIa.veredicto?.motivo || resultadoIa.msg || 'La IA no devolvió un motivo.'}
              </p>
            </div>

            <div className="space-y-1 border-t border-line-2 pt-3">
              <p className="text-xs font-semibold uppercase tracking-wider text-ink-3">
                En listas de bloqueo
              </p>
              {resultadoIa.en_listas.length > 0 ? (
                <div className="flex flex-wrap gap-1.5">
                  {resultadoIa.en_listas.map((id) => {
                    const etiqueta =
                      id === 'feeds'
                        ? 'Feeds de dominios'
                        : id === 'phishing'
                          ? 'Feeds de phishing'
                          : fuentes.find((f) => f.id === id)?.nombre ?? id
                    return (
                      <Chip key={id} variante="nodo">
                        {etiqueta}
                      </Chip>
                    )
                  })}
                </div>
              ) : (
                <p className="text-xs text-ink-2">No aparece en ninguna lista de bloqueo.</p>
              )}
            </div>

            <div className="space-y-1 border-t border-line-2 pt-3">
              <p className="text-xs font-semibold uppercase tracking-wider text-ink-3">
                En «nunca bloquear»
              </p>
              <Chip variante={resultadoIa.nunca ? 'ok' : 'muted'}>
                {resultadoIa.nunca ? 'Sí, está en nunca bloquear' : 'No está en nunca bloquear'}
              </Chip>
            </div>
          </div>
        )}
      </Modal>
    </>
  )
}
