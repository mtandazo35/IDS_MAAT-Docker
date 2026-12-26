import * as React from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Loader2, Plus, RefreshCw, ShieldAlert, Sparkles, Trash2 } from 'lucide-react'
import {
  actualizarListasDnsIds,
  agregarListaDnsIds,
  agregarNuncaDnsIds,
  cambiarDnsPunto,
  cambiarListaDnsIds,
  eliminarListaDnsIds,
  eliminarNuncaDnsIds,
  quitarBloqueadoIaDnsIds,
  revisarDominioIa,
  useDnsIds,
  type BloqueadoIa,
  type DominioNuncaDnsIds,
  type FuenteDnsIds,
  type PuntoDnsIds,
  type RevisarIaRespuesta,
} from '../../api/ajustes'
import { ErrorApi } from '../../api/cliente'
import { useSesion } from '../../contexto/SesionContexto'
import { formatearFechaHoraCorta } from '../../lib/fechas'
import { AccionesFila } from '../ui/AccionesFila'
import { Aviso, type TonoAviso } from '../ui/Aviso'
import { Boton } from '../ui/Boton'
import { Chip, type VarianteChip } from '../ui/Chip'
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
import { CabeceraAjuste, SinPermisoAjuste } from './CabeceraAjuste'
import { TablaDnsPuntos } from './TablaDnsPuntos'

/** El estado de la descarga de la lista (no si está activa: eso lo dice el interruptor). */
function estadoListaChip(estado: string): { variante: VarianteChip; texto: string } {
  switch (estado) {
    case 'ok':
      return { variante: 'ok', texto: 'Descargada' }
    case 'pendiente':
      return { variante: 'warn', texto: 'Pendiente' }
    case 'sin-clave':
      return { variante: 'warn', texto: 'Sin clave' }
    case 'vacia':
      return { variante: 'muted', texto: 'Vacía' }
    case 'error':
      return { variante: 'bad', texto: 'Error' }
    default:
      return { variante: 'muted', texto: estado || '—' }
  }
}

/** Sub-ruta `/ajustes/dns-ids`: Listas que bloquea el DNS y DNS del IDS por cliente. */
export function AjusteDnsIds() {
  const { puede } = useSesion()
  const queryClient = useQueryClient()
  const permitido = puede('ajustes.dnsids')

  const consulta = useDnsIds(permitido)

  const [puntoCambiar, setPuntoCambiar] = React.useState<PuntoDnsIds | null>(null)
  const [modalAlta, setModalAlta] = React.useState(false)
  const [nombreLista, setNombreLista] = React.useState('')
  const [urlLista, setUrlLista] = React.useState('')
  const [listaEliminar, setListaEliminar] = React.useState<FuenteDnsIds | null>(null)
  const [modalNunca, setModalNunca] = React.useState(false)
  const [listasAbierta, alternarListas] = usePlegable('ajustes-dnsids-listas')
  const [nuncaAbierta, alternarNunca] = usePlegable('ajustes-dnsids-nunca')
  const [iaAbierta, alternarIa] = usePlegable('ajustes-dnsids-ia')
  const [iaQuitar, setIaQuitar] = React.useState<BloqueadoIa | null>(null)
  const [dominioNunca, setDominioNunca] = React.useState('')
  const [notaNunca, setNotaNunca] = React.useState('')
  const [nuncaEliminar, setNuncaEliminar] = React.useState<DominioNuncaDnsIds | null>(null)
  const [dominioIa, setDominioIa] = React.useState('')
  const [resultadoIa, setResultadoIa] = React.useState<RevisarIaRespuesta | null>(null)

  const [aviso, setAviso] = React.useState<{
    titulo: string
    mensaje: string
    tono: TonoAviso
  } | null>(null)

  React.useEffect(() => {
    if (consulta.error) {
      setAviso({
        titulo: 'No se pudo cargar DNS del IDS',
        mensaje:
          consulta.error instanceof ErrorApi
            ? consulta.error.mensaje
            : 'Error al consultar la configuración de DNS del IDS.',
        tono: 'bad',
      })
    }
  }, [consulta.error])

  const recargar = () => {
    void queryClient.invalidateQueries({ queryKey: ['ajustes-dns-ids'] })
  }

  const mutPunto = useMutation({
    mutationFn: (p: PuntoDnsIds) => cambiarDnsPunto(p.pid, !p.dns),
    onSuccess: () => {
      setPuntoCambiar(null)
      recargar()
    },
    onError: (err) => {
      setPuntoCambiar(null)
      setAviso({
        titulo: 'No se pudo cambiar el DNS del IDS',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al pedir el cambio al orquestador.',
        tono: 'bad',
      })
    },
  })

  const mutAgregar = useMutation({
    mutationFn: ({ nombre, url }: { nombre: string; url: string }) => agregarListaDnsIds(nombre, url),
    onSuccess: () => {
      setModalAlta(false)
      setNombreLista('')
      setUrlLista('')
      recargar()
      setAviso({
        titulo: 'Lista agregada',
        mensaje: 'La lista se está descargando en segundo plano y se aplicará al terminar.',
        tono: 'ok',
      })
    },
    onError: (err) => {
      setAviso({
        titulo: 'No se pudo agregar la lista',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al agregar la lista RPZ.',
        tono: 'bad',
      })
    },
  })

  const mutAlternar = useMutation({
    mutationFn: ({ id, activa }: { id: string; activa: boolean }) => cambiarListaDnsIds(id, activa),
    onSuccess: () => {
      recargar()
    },
    onError: (err) => {
      setAviso({
        titulo: 'No se pudo cambiar el estado de la lista',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al actualizar la lista.',
        tono: 'bad',
      })
    },
  })

  const mutEliminar = useMutation({
    mutationFn: (id: string) => eliminarListaDnsIds(id),
    onSuccess: () => {
      setListaEliminar(null)
      recargar()
      setAviso({
        titulo: 'Lista quitada',
        mensaje: 'Se quitó la lista y se regeneró la zona de bloqueo.',
        tono: 'ok',
      })
    },
    onError: (err) => {
      setListaEliminar(null)
      setAviso({
        titulo: 'No se pudo quitar la lista',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al eliminar la lista.',
        tono: 'bad',
      })
    },
  })

  const mutActualizar = useMutation({
    mutationFn: () => actualizarListasDnsIds(),
    onSuccess: (res) => {
      recargar()
      setAviso({
        titulo: 'Actualización iniciada',
        mensaje: res.mensaje || 'Descargando las listas en segundo plano.',
        tono: 'ok',
      })
    },
    onError: (err) => {
      setAviso({
        titulo: 'No se pudieron actualizar las listas',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al lanzar la descarga.',
        tono: 'bad',
      })
    },
  })

  const mutAgregarNunca = useMutation({
    mutationFn: ({ dominio, nota }: { dominio: string; nota: string }) =>
      agregarNuncaDnsIds(dominio, nota),
    onSuccess: () => {
      setModalNunca(false)
      setDominioNunca('')
      setNotaNunca('')
      recargar()
      setAviso({
        titulo: 'Dominio agregado',
        mensaje: 'Se excluyó del DNS del IDS y de las víctimas de phishing. La zona se está regenerando.',
        tono: 'ok',
      })
    },
    onError: (err) => {
      setAviso({
        titulo: 'No se pudo agregar el dominio',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al excluir el dominio.',
        tono: 'bad',
      })
    },
  })

  const mutEliminarNunca = useMutation({
    mutationFn: (dominio: string) => eliminarNuncaDnsIds(dominio),
    onSuccess: () => {
      setNuncaEliminar(null)
      recargar()
      setAviso({
        titulo: 'Dominio quitado',
        mensaje: 'El dominio dejó de estar excluido y la zona se está regenerando.',
        tono: 'ok',
      })
    },
    onError: (err) => {
      setNuncaEliminar(null)
      setAviso({
        titulo: 'No se pudo quitar el dominio',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al quitar el dominio excluido.',
        tono: 'bad',
      })
    },
  })

  const mutQuitarIa = useMutation({
    mutationFn: (dominio: string) => quitarBloqueadoIaDnsIds(dominio),
    onSuccess: () => {
      setIaQuitar(null)
      recargar()
      setAviso({
        titulo: 'Dominio quitado',
        mensaje:
          'Se sacó de los bloqueados por la IA y pasó a «Dominios que nunca se bloquean». La zona se está regenerando.',
        tono: 'ok',
      })
    },
    onError: (err) => {
      setIaQuitar(null)
      setAviso({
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
      setAviso({
        titulo: noDisponible ? 'IA no disponible' : 'No se pudo revisar el dominio',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al consultar la IA.',
        tono: noDisponible ? 'info' : 'bad',
      })
    },
  })

  if (!permitido) {
    return <SinPermisoAjuste permiso="ajustes.dnsids" />
  }

  const datos = consulta.data
  const puntos = datos?.puntos ?? []
  const fuentes = datos?.fuentes ?? []
  const nunca = datos?.nunca ?? []
  const bloqueadosIa = datos?.bloqueados_ia ?? []
  const nombrePunto = (pid: string) => puntos.find((p) => p.pid === pid)?.nombre || pid
  const zona = datos?.zona
  const encendidos = puntos.filter((p) => p.dns).length

  const alEnviarAlta = (e: React.FormEvent) => {
    e.preventDefault()
    const nombre = nombreLista.trim()
    const url = urlLista.trim()
    if (!nombre) {
      setAviso({ titulo: 'Falta el nombre', mensaje: 'Escribe un nombre para identificar la lista.', tono: 'bad' })
      return
    }
    if (!/^https?:\/\/\S+/i.test(url)) {
      setAviso({
        titulo: 'URL no válida',
        mensaje: 'La dirección debe empezar por https:// o http://.',
        tono: 'bad',
      })
      return
    }
    mutAgregar.mutate({ nombre, url })
  }

  const alEnviarNunca = (e: React.FormEvent) => {
    e.preventDefault()
    const dominio = dominioNunca.trim().toLowerCase().replace(/\.+$/, '')
    const nota = notaNunca.trim()
    if (!dominio || /\s|\*/.test(dominio) || !dominio.includes('.')) {
      setAviso({
        titulo: 'Dominio no válido',
        mensaje: 'Escribe un dominio válido sin comodines (ej. servicio.example.com).',
        tono: 'bad',
      })
      return
    }
    if (nota.length > 200) {
      setAviso({
        titulo: 'Nota demasiado larga',
        mensaje: 'La nota no puede superar los 200 caracteres.',
        tono: 'bad',
      })
      return
    }
    mutAgregarNunca.mutate({ dominio, nota })
  }

  const alEnviarRevisarIa = (e: React.FormEvent) => {
    e.preventDefault()
    const dominio = dominioIa.trim().toLowerCase().replace(/\.+$/, '')
    if (!dominio || /\s|\*/.test(dominio) || !dominio.includes('.')) {
      setAviso({
        titulo: 'Dominio no válido',
        mensaje: 'Escribe un dominio válido sin comodines (ej. servicio.example.com).',
        tono: 'bad',
      })
      return
    }
    mutRevisarIa.mutate(dominio)
  }

  return (
    <div className="space-y-5">
      <CabeceraAjuste
        titulo="DNS del IDS"
        icono={ShieldAlert}
        descripcion="Resolutor Unbound por cliente que bloquea los dominios de los feeds de reputación y las listas RPZ o de dominios que agregues aquí."
      />

      {consulta.isLoading ? (
        <Tarjeta>
          <TarjetaCuerpo className="flex items-center justify-center gap-2 py-12 text-sm text-ink-2">
            <Loader2 className="size-4 animate-spin" aria-hidden="true" />
            Cargando configuración de DNS del IDS…
          </TarjetaCuerpo>
        </Tarjeta>
      ) : (
        <>
          <Tarjeta className="overflow-hidden">
            <TarjetaCabecera className={listasAbierta ? undefined : 'border-b-0'}>
              <div>
                <TarjetaTituloPlegable
                  abierta={listasAbierta}
                  onAlternar={alternarListas}
                  controla="contenido-dnsids-listas"
                >
                  Listas que bloquea el DNS
                </TarjetaTituloPlegable>
                <p className="mt-0.5 text-xs text-ink-2">
                  {zona
                    ? `${zona.dominios.toLocaleString('es-EC')} dominios bloqueados · zona generada ${zona.generada ? formatearFechaHoraCorta(zona.generada) : 'sin generar'}`
                    : 'Zona RPZ generada con los feeds vigentes y tus listas activas.'}
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <Chip variante="default">{fuentes.length} en lista</Chip>
                {zona?.recortada && <Chip variante="warn">Recortada al tope</Chip>}
                <Boton
                  type="button"
                  variante="contorno"
                  tamano="sm"
                  disabled={mutActualizar.isPending}
                  onClick={() => mutActualizar.mutate()}
                >
                  <RefreshCw
                    className={`size-3.5 ${mutActualizar.isPending ? 'animate-spin' : ''}`}
                    aria-hidden="true"
                  />
                  Actualizar listas ahora
                </Boton>
                <Boton type="button" tamano="sm" onClick={() => setModalAlta(true)}>
                  <Plus className="size-3.5" aria-hidden="true" />
                  Agregar lista RPZ
                </Boton>
              </div>
            </TarjetaCabecera>

            {!listasAbierta ? null : fuentes.length === 0 ? (
              <TarjetaCuerpo id="contenido-dnsids-listas">
                <EstadoVacio titulo="No hay listas configuradas" />
              </TarjetaCuerpo>
            ) : (
              <div id="contenido-dnsids-listas">
              <Tabla id="ajustes-dnsids-listas" aria-label="Listas que bloquea el DNS">
                <thead>
                  <tr>
                    <Th peso={2.1}>Lista</Th>
                    <Th peso={0.8}>Tipo</Th>
                    <Th peso={0.9}>Dominios</Th>
                    <Th peso={1.0}>Estado</Th>
                    <Th peso={1.1}>Actualizada</Th>
                    <Th peso={1.0}>Agregada por</Th>
                    <Th peso={0.8} sinOrden>
                      Activa
                    </Th>
                    <Th peso={0.7} sinOrden>
                      Acciones
                    </Th>
                  </tr>
                </thead>
                <tbody>
                  {fuentes.map((f) => {
                    // la IA no descarga nada: «Al día» en vez de «Descargada»
                    const est =
                      f.tipo === 'ia' && f.estado === 'ok'
                        ? { variante: 'ok' as VarianteChip, texto: 'Al día' }
                        : estadoListaChip(f.estado)
                    const puedeQuitar = !f.de_serie && f.tipo !== 'feeds' && f.tipo !== 'ia'
                    return (
                      <tr key={f.id}>
                        <Td valor={f.nombre} title={f.url || f.detalle || f.nombre}>
                          <div className="flex flex-col items-center gap-0.5">
                            <span className="font-semibold text-ink">{f.nombre}</span>
                            {f.detalle && (
                              <span className="text-[11px] text-ink-3">{f.detalle}</span>
                            )}
                          </div>
                        </Td>
                        <Td valor={f.tipo}>
                          <Chip variante={f.tipo === 'feeds' || f.tipo === 'ia' ? 'nodo' : 'default'}>
                            {f.tipo === 'feeds' ? 'Feeds' : f.tipo === 'ia' ? 'IA' : 'Lista'}
                          </Chip>
                        </Td>
                        <Td
                          valor={f.dominios}
                          className="font-mono text-xs"
                          title={
                            f.invalidos
                              ? `${f.invalidos.toLocaleString('es-EC')} dominios inválidos descartados`
                              : undefined
                          }
                        >
                          {f.dominios.toLocaleString('es-EC')}
                        </Td>
                        <Td
                          valor={est.texto}
                          title={
                            [f.error, f.aviso ?? '', f.activa ? '' : 'Lista desactivada: no bloquea nada hasta que la actives']
                              .filter(Boolean)
                              .join(' · ') || undefined
                          }
                        >
                          <Chip variante={f.activa ? est.variante : 'muted'} className={f.activa ? undefined : 'opacity-60'}>
                            {est.texto}
                            {f.aviso ? ' ⚠' : ''}
                          </Chip>
                        </Td>
                        <Td valor={f.actualizada ?? 0} className="font-mono text-xs text-ink-2">
                          {formatearFechaHoraCorta(f.actualizada)}
                        </Td>
                        <Td valor={f.de_serie ? 'De serie' : f.agregada_por || 'Sistema'} className="text-xs text-ink-2">
                          {f.de_serie ? 'De serie' : f.agregada_por || 'Sistema'}
                        </Td>
                        <Td>
                          <button
                            type="button"
                            role="switch"
                            aria-checked={f.activa}
                            aria-label={`${f.activa ? 'Desactivar' : 'Activar'} ${f.nombre}`}
                            disabled={mutAlternar.isPending}
                            onClick={() => mutAlternar.mutate({ id: f.id, activa: !f.activa })}
                            className={`relative inline-flex h-5 w-9 shrink-0 cursor-pointer items-center rounded-full border transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50 disabled:opacity-50 ${
                              f.activa ? 'border-brand bg-brand' : 'border-line bg-surface-2'
                            }`}
                          >
                            <span
                              aria-hidden="true"
                              className={`inline-block size-3.5 rounded-full bg-white shadow transition-transform ${
                                f.activa ? 'translate-x-4' : 'translate-x-0.5'
                              }`}
                            />
                          </button>
                        </Td>
                        <Td>
                          {puedeQuitar ? (
                            <AccionesFila
                              sujeto={f.nombre}
                              acciones={[
                                {
                                  texto: 'Quitar',
                                  icono: Trash2,
                                  peligro: true,
                                  deshabilitada: mutEliminar.isPending,
                                  onSelect: () => setListaEliminar(f),
                                },
                              ]}
                            />
                          ) : (
                            <span className="text-xs text-ink-3">—</span>
                          )}
                        </Td>
                      </tr>
                    )
                  })}
                </tbody>
              </Tabla>
              </div>
            )}
          </Tarjeta>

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

          <Tarjeta className="overflow-hidden">
            <TarjetaCabecera className={nuncaAbierta ? undefined : 'border-b-0'}>
              <div>
                <TarjetaTituloPlegable
                  abierta={nuncaAbierta}
                  onAlternar={alternarNunca}
                  controla="contenido-dnsids-nunca"
                >
                  Dominios que nunca se bloquean
                </TarjetaTituloPlegable>
                <p className="mt-0.5 text-xs text-ink-2">
                  Excluye el dominio y sus subdominios del DNS del IDS y de las víctimas de phishing.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <Chip variante="default">{nunca.length} en lista</Chip>
                <Boton type="button" tamano="sm" onClick={() => setModalNunca(true)}>
                  <Plus className="size-3.5" aria-hidden="true" />
                  Agregar dominio
                </Boton>
              </div>
            </TarjetaCabecera>

            {!nuncaAbierta ? null : nunca.length === 0 ? (
              <TarjetaCuerpo id="contenido-dnsids-nunca">
                <EstadoVacio titulo="No hay dominios excluidos" />
              </TarjetaCuerpo>
            ) : (
              <div id="contenido-dnsids-nunca">
              <Tabla id="ajustes-dnsids-nunca" aria-label="Dominios que nunca se bloquean">
                <thead>
                  <tr>
                    <Th peso={1.8}>Dominio</Th>
                    <Th peso={0.8}>Origen</Th>
                    <Th peso={1.1}>Agregado</Th>
                    <Th peso={0.8}>Por</Th>
                    <Th peso={1.6} encoge>
                      Nota
                    </Th>
                    <Th peso={0.7} sinOrden>
                      Acciones
                    </Th>
                  </tr>
                </thead>
                <tbody>
                  {nunca.map((n) => (
                    <tr key={n.dominio}>
                      <Td valor={n.dominio}>
                        <Copiar texto={n.dominio} flotante className="font-mono font-semibold text-ink" />
                      </Td>
                      <Td valor={n.de_serie ? 'De serie' : 'Agregado'}>
                        <Chip variante={n.de_serie ? 'muted' : 'nodo'}>
                          {n.de_serie ? 'De serie' : 'Agregado'}
                        </Chip>
                      </Td>
                      <Td valor={n.agregado ?? 0} className="font-mono text-xs text-ink-2">
                        {n.agregado ? formatearFechaHoraCorta(n.agregado) : '—'}
                      </Td>
                      <Td valor={n.por || ''} className="text-xs text-ink-2">
                        {n.por || '—'}
                      </Td>
                      <Td encoge valor={n.nota || ''} title={n.nota || undefined} className="text-xs text-ink-2">
                        {n.nota || '—'}
                      </Td>
                      <Td>
                        {!n.de_serie ? (
                          <AccionesFila
                            sujeto={n.dominio}
                            acciones={[
                              {
                                texto: 'Quitar',
                                icono: Trash2,
                                peligro: true,
                                deshabilitada: mutEliminarNunca.isPending,
                                onSelect: () => setNuncaEliminar(n),
                              },
                            ]}
                          />
                        ) : (
                          <span className="text-xs text-ink-3">—</span>
                        )}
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

          <Tarjeta>
            <TarjetaCabecera>
              <div>
                <TarjetaTitulo>DNS del IDS por cliente</TarjetaTitulo>
                <p className="mt-0.5 text-xs leading-relaxed text-ink-2">
                  Cada cliente se enciende por separado y no afecta a los demás. Bloquea los dominios de
                  las listas activas arriba.
                </p>
              </div>
              {puntos.length > 0 && (
                <Chip variante={encendidos ? 'ok' : 'muted'}>
                  {encendidos} de {puntos.length} encendidos
                </Chip>
              )}
            </TarjetaCabecera>
            {puntos.length ? (
              <TablaDnsPuntos puntos={puntos} ocupado={mutPunto.isPending} onCambiar={setPuntoCambiar} />
            ) : (
              <TarjetaCuerpo className="text-xs text-ink-3">
                No hay puntos de túnel con dirección disponible.
              </TarjetaCuerpo>
            )}
          </Tarjeta>
        </>
      )}

      <Modal
        abierto={modalAlta}
        onCerrar={() => setModalAlta(false)}
        titulo="Agregar lista RPZ"
        descripcion="Acepta formato zona RPZ, hosts (0.0.0.0), adblock simple (||dominio^) o lista plana de dominios."
        tamano="md"
        pie={
          <>
            <Boton variante="contorno" onClick={() => setModalAlta(false)} disabled={mutAgregar.isPending}>
              Cancelar
            </Boton>
            <Boton type="submit" form="form-agregar-lista-rpz" disabled={mutAgregar.isPending}>
              {mutAgregar.isPending ? 'Agregando…' : 'Agregar'}
            </Boton>
          </>
        }
      >
        <form id="form-agregar-lista-rpz" onSubmit={alEnviarAlta} className="space-y-3">
          <div className="space-y-1">
            <label htmlFor="lista-rpz-nombre" className="block text-xs font-semibold text-ink-2">
              Nombre
            </label>
            <input
              id="lista-rpz-nombre"
              type="text"
              required
              value={nombreLista}
              onChange={(e) => setNombreLista(e.target.value)}
              placeholder="Ej. Lista corporativa de phishing"
              className="h-9 w-full rounded-[8px] border border-line bg-surface px-3 text-sm text-ink placeholder:text-ink-3 focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/25"
            />
          </div>
          <div className="space-y-1">
            <label htmlFor="lista-rpz-url" className="block text-xs font-semibold text-ink-2">
              URL de la lista
            </label>
            <input
              id="lista-rpz-url"
              type="url"
              required
              value={urlLista}
              onChange={(e) => setUrlLista(e.target.value)}
              placeholder="https://lists.example.com/dominios-rpz.txt"
              className="h-9 w-full rounded-[8px] border border-line bg-surface px-3 font-mono text-sm text-ink placeholder:font-sans placeholder:text-ink-3 focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/25"
            />
          </div>
        </form>
      </Modal>

      <Confirmar
        abierto={listaEliminar !== null}
        onCerrar={() => setListaEliminar(null)}
        onConfirmar={() => {
          if (listaEliminar) mutEliminar.mutate(listaEliminar.id)
        }}
        titulo="Quitar lista RPZ"
        mensaje={`Se quitará «${listaEliminar?.nombre ?? ''}» y sus dominios dejarán de bloquearse en el DNS del IDS.`}
        textoConfirmar="Quitar"
        peligro
        ocupado={mutEliminar.isPending}
      />

      <Modal
        abierto={modalNunca}
        onCerrar={() => setModalNunca(false)}
        titulo="Agregar dominio que nunca se bloquea"
        descripcion="Excluye el dominio y sus subdominios del DNS del IDS y de las víctimas de phishing."
        tamano="md"
        pie={
          <>
            <Boton variante="contorno" onClick={() => setModalNunca(false)} disabled={mutAgregarNunca.isPending}>
              Cancelar
            </Boton>
            <Boton type="submit" form="form-agregar-nunca-dns" disabled={mutAgregarNunca.isPending}>
              {mutAgregarNunca.isPending ? 'Agregando…' : 'Agregar'}
            </Boton>
          </>
        }
      >
        <form id="form-agregar-nunca-dns" onSubmit={alEnviarNunca} className="space-y-3">
          <div className="space-y-1">
            <label htmlFor="nunca-dominio" className="block text-xs font-semibold text-ink-2">
              Dominio
            </label>
            <input
              id="nunca-dominio"
              type="text"
              required
              value={dominioNunca}
              onChange={(e) => setDominioNunca(e.target.value)}
              placeholder="Ej. servicio.example.com"
              className="h-9 w-full rounded-[8px] border border-line bg-surface px-3 font-mono text-sm text-ink placeholder:font-sans placeholder:text-ink-3 focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/25"
            />
          </div>
          <div className="space-y-1">
            <label htmlFor="nunca-nota" className="block text-xs font-semibold text-ink-2">
              Nota (opcional, máx. 200 caracteres)
            </label>
            <input
              id="nunca-nota"
              type="text"
              maxLength={200}
              value={notaNunca}
              onChange={(e) => setNotaNunca(e.target.value)}
              placeholder="Ej. Servicio de TV del cliente"
              className="h-9 w-full rounded-[8px] border border-line bg-surface px-3 text-sm text-ink placeholder:text-ink-3 focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/25"
            />
          </div>
        </form>
      </Modal>

      <Confirmar
        abierto={nuncaEliminar !== null}
        onCerrar={() => setNuncaEliminar(null)}
        onConfirmar={() => {
          if (nuncaEliminar) mutEliminarNunca.mutate(nuncaEliminar.dominio)
        }}
        titulo="Quitar dominio excluido"
        mensaje={`Se quitará «${nuncaEliminar?.dominio ?? ''}» de la lista de dominios que nunca se bloquean y se regenerará la zona.`}
        textoConfirmar="Quitar"
        peligro
        ocupado={mutEliminarNunca.isPending}
      />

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

      <Confirmar
        abierto={puntoCambiar !== null}
        onCerrar={() => setPuntoCambiar(null)}
        onConfirmar={() => {
          if (puntoCambiar) mutPunto.mutate(puntoCambiar)
        }}
        titulo={`${puntoCambiar?.dns ? 'Apagar' : 'Encender'} el DNS de ${puntoCambiar?.nombre ?? ''}`}
        mensaje={
          puntoCambiar?.dns
            ? `Si el MikroTik de ${puntoCambiar.nombre} usa ${puntoCambiar.sensor} como DNS, quítalo antes: dejará de responder. Los demás clientes no cambian.`
            : `Empezará a responder en ${puntoCambiar?.sensor ?? ''}. Los demás clientes no cambian.`
        }
        textoConfirmar={puntoCambiar?.dns ? 'Apagar' : 'Encender'}
        peligro={Boolean(puntoCambiar?.dns)}
        ocupado={mutPunto.isPending}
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
