import * as React from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { ArrowLeft, Eye, Search } from 'lucide-react'
import { useSearchParams } from 'react-router-dom'
import {
  useReputacionBusqueda,
  useReputacionInicio,
  type DatosIpReputacion,
  type DatosRedReputacion,
} from '../api/proteccion'
import {
  DenunciarIpModal,
  FichaIpContenido,
  FichaIpModal,
  formatearFechaEc,
  varianteScore,
} from '../componentes/reputacion/FichaIpModal'
import { TarjetaHallazgos } from '../componentes/reputacion/TarjetaHallazgos'
import { TarjetaPublicas } from '../componentes/reputacion/TarjetaPublicas'
import { Aviso, type TonoAviso } from '../componentes/ui/Aviso'
import { Boton } from '../componentes/ui/Boton'
import { Chip } from '../componentes/ui/Chip'
import { Copiar } from '../componentes/ui/Copiar'
import { Tabla, Td, Th } from '../componentes/ui/Tabla'
import { Tarjeta, TarjetaCabecera, TarjetaCuerpo, TarjetaTitulo } from '../componentes/ui/Tarjeta'
import { useSesion } from '../contexto/SesionContexto'

export function Reputacion() {
  const { nodoActivo, puede } = useSesion()
  const queryClient = useQueryClient()
  const [searchParams, setSearchParams] = useSearchParams()

  const ipsQuery = (searchParams.get('ips') || '').trim()
  const refrescarQuery = searchParams.get('refrescar') === '1'

  const [ipsInput, setIpsInput] = React.useState(ipsQuery)
  const [sinCache, setSinCache] = React.useState(refrescarQuery)
  const [fichaModalIp, setFichaModalIp] = React.useState<string | null>(null)
  const [denunciarIp, setDenunciarIp] = React.useState<string | null>(null)
  const [aviso, setAviso] = React.useState<{
    titulo: string
    mensaje: string
    tono: TonoAviso
  } | null>(null)

  React.useEffect(() => {
    setIpsInput(ipsQuery)
    setSinCache(refrescarQuery)
  }, [ipsQuery, refrescarQuery])

  const inicio = useReputacionInicio(nodoActivo)
  const busqueda = useReputacionBusqueda(ipsQuery, refrescarQuery, nodoActivo)

  // cada consulta gasta cupo: se vuelven a pedir las restantes
  React.useEffect(() => {
    if (busqueda.dataUpdatedAt) void queryClient.invalidateQueries({ queryKey: ['reputacion-inicio'] })
  }, [busqueda.dataUpdatedAt, queryClient])

  const manejarBuscar = (e: React.FormEvent) => {
    e.preventDefault()
    const val = ipsInput.trim()
    if (!val) return
    // lo mismo otra vez no cambia la URL: hay que volver a consultar a mano
    if (val === ipsQuery && sinCache === refrescarQuery) {
      void busqueda.refetch()
      return
    }
    const next = new URLSearchParams(searchParams)
    next.set('ips', val)
    if (sinCache) next.set('refrescar', '1')
    else next.delete('refrescar')
    setSearchParams(next)
  }

  const volverInicio = () => {
    const next = new URLSearchParams(searchParams)
    next.delete('ips')
    next.delete('refrescar')
    setSearchParams(next)
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-[22px] font-extrabold tracking-tight text-ink">Reputación de IPs</h2>
          <p className="mt-1 text-sm text-ink-2">
            Qué ataques se le denuncian a una IP pública, en qué listas de bloqueo está y qué
            abonado la está ensuciando.
            {inicio.data && (
              <>
                {' '}
                Hoy quedan <strong>{inicio.data.restantes.toLocaleString('es-EC')}</strong>{' '}
                consultas por IP y{' '}
                <strong>{inicio.data.restantes_red.toLocaleString('es-EC')}</strong> por red.
              </>
            )}
          </p>
        </div>

        {puede('reputacion.consultar') && (
          <form
            onSubmit={manejarBuscar}
            className="flex flex-wrap items-center gap-2 rounded-[12px] border border-line bg-surface p-1.5 shadow-[var(--ids-shadow-1)]"
          >
            <input
              type="text"
              value={ipsInput}
              onChange={(e) => setIpsInput(e.target.value)}
              placeholder="Buscar IP o red (CIDR)"
              aria-label="Buscar IP o red CIDR"
              className="h-8 min-w-[200px] bg-transparent px-2.5 font-mono text-sm text-ink focus:outline-none"
            />
            <label className="flex cursor-pointer items-center gap-1.5 px-2 text-xs text-ink-2">
              <input
                type="checkbox"
                checked={sinCache}
                onChange={(e) => setSinCache(e.target.checked)}
                className="size-3.5 accent-brand"
              />
              Sin caché
            </label>
            <Boton type="submit" tamano="sm" disabled={!ipsInput.trim()}>
              <Search className="size-3.5" />
              Buscar
            </Boton>
          </form>
        )}
      </div>

      {inicio.data && !inicio.data.configurada && (
        <Tarjeta className="border-[#f2d3ad] bg-warn-soft dark:border-warn/30">
          <TarjetaCuerpo className="text-sm text-warn">
            Falta la <strong>clave de AbuseIPDB</strong>. Configúrala en{' '}
            <strong>Ajustes → Feeds y reputación</strong> para consultar direcciones nuevas.
          </TarjetaCuerpo>
        </Tarjeta>
      )}

      {ipsQuery ? (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center gap-3">
            <Boton variante="contorno" tamano="sm" onClick={volverInicio}>
              <ArrowLeft className="size-3.5" />
              Volver a Consultar IP
            </Boton>
            <span className="font-mono text-xs text-ink-2">{ipsQuery}</span>
          </div>

          {busqueda.isLoading && <p className="text-sm text-ink-2">Consultando en AbuseIPDB…</p>}
          {busqueda.error && (
            <Tarjeta>
              <TarjetaCuerpo>
                <p className="text-sm text-bad">
                  {busqueda.error instanceof Error
                    ? busqueda.error.message
                    : 'No se pudo realizar la consulta.'}
                </p>
              </TarjetaCuerpo>
            </Tarjeta>
          )}

          {busqueda.data?.aviso && (
            <Tarjeta>
              <TarjetaCuerpo className="text-sm text-warn">{busqueda.data.aviso}</TarjetaCuerpo>
            </Tarjeta>
          )}

          {busqueda.data?.resultados.map((res) => {
            if (!res.datos) {
              return (
                <Tarjeta key={res.ip}>
                  <TarjetaCuerpo className="flex flex-wrap items-center gap-2 text-sm">
                    <Copiar texto={res.ip} className="font-bold text-ink" />
                    <span className="text-bad">— {res.error || 'sin datos'}</span>
                  </TarjetaCuerpo>
                </Tarjeta>
              )
            }

            if (res.datos.tipo === 'red') {
              const red = res.datos as DatosRedReputacion
              return (
                <Tarjeta key={res.ip}>
                  <TarjetaCabecera>
                    <div className="flex flex-wrap items-center gap-2">
                      <Copiar texto={red.red || res.ip} className="text-base font-bold text-ink" />
                      <TarjetaTitulo>{red.desc || 'Red pública'}</TarjetaTitulo>
                    </div>
                    <span className="text-xs text-ink-2">
                      {red.denunciadas.length.toLocaleString('es-EC')} de{' '}
                      {red.hosts.toLocaleString('es-EC')} denunciadas
                    </span>
                  </TarjetaCabecera>
                  <TarjetaCuerpo>
                    {red.denunciadas.length === 0 ? (
                      <p className="text-sm text-ok">
                        Ninguna dirección de esta red está denunciada.
                      </p>
                    ) : (
                      <Tabla pareja id={`reputacion-red-${res.ip}`}>
                        <thead>
                          <tr>
                            <Th peso={1.3}>Dirección</Th>
                            <Th peso={0.8}>Abuso</Th>
                            <Th>Denuncias</Th>
                            <Th peso={1.6}>Última</Th>
                            <Th peso={0.7}>País</Th>
                            <Th peso={1.4} sinOrden>Acción</Th>
                          </tr>
                        </thead>
                        <tbody>
                          {red.denunciadas.slice(0, 120).map((a) => (
                            <tr key={a[0]}>
                              <Td valor={a[0]}>
                                <Copiar texto={a[0]} flotante className="text-ink" />
                              </Td>
                              <Td valor={a[1]}>
                                <Chip variante={varianteScore(a[1])}>{a[1]}%</Chip>
                              </Td>
                              <Td valor={a[2]} className="tabular-nums">
                                {a[2].toLocaleString('es-EC')}
                              </Td>
                              <Td valor={a[3]} className="font-mono text-xs">
                                {formatearFechaEc(a[3])}
                              </Td>
                              <Td valor={a[4]}>{a[4] || '—'}</Td>
                              <Td>
                                <Boton
                                  variante="contorno"
                                  tamano="sm"
                                  onClick={() => setFichaModalIp(a[0])}
                                >
                                  <Eye className="size-3.5" />
                                  Ver qué hace
                                </Boton>
                              </Td>
                            </tr>
                          ))}
                        </tbody>
                      </Tabla>
                    )}
                  </TarjetaCuerpo>
                </Tarjeta>
              )
            }

            return (
              <Tarjeta key={res.ip}>
                <TarjetaCuerpo>
                  <FichaIpContenido
                    datos={res.datos as DatosIpReputacion}
                    ipFallback={res.ip}
                    onDenunciar={(ip) => setDenunciarIp(ip)}
                  />
                </TarjetaCuerpo>
              </Tarjeta>
            )
          })}
        </div>
      ) : (
        <>
          {inicio.isLoading && <p className="text-sm text-ink-2">Cargando IPs públicas…</p>}
          {inicio.error && (
            <Tarjeta>
              <TarjetaCuerpo>
                <p className="text-sm text-bad">
                  {inicio.error instanceof Error
                    ? inicio.error.message
                    : 'No se pudo cargar Reputación.'}
                </p>
              </TarjetaCuerpo>
            </Tarjeta>
          )}
          {inicio.data && (
            <TarjetaPublicas
              inicio={inicio.data}
              onVerIp={(ip) => setFichaModalIp(ip)}
              onAviso={(titulo, mensaje, tono) => setAviso({ titulo, mensaje, tono })}
            />
          )}
          {inicio.data && <TarjetaHallazgos nodo={nodoActivo} />}
        </>
      )}

      <FichaIpModal
        ip={fichaModalIp}
        onCerrar={() => setFichaModalIp(null)}
        onDenunciar={(ip) => {
          setFichaModalIp(null)
          setDenunciarIp(ip)
        }}
      />

      <DenunciarIpModal
        ip={denunciarIp}
        onCerrar={() => setDenunciarIp(null)}
        onResultado={(ok, mensaje) =>
          setAviso({
            titulo: ok ? 'Denuncia enviada' : 'No se pudo denunciar',
            mensaje,
            tono: ok ? 'ok' : 'bad',
          })
        }
      />

      <Aviso
        abierto={Boolean(aviso)}
        onCerrar={() => setAviso(null)}
        titulo={aviso?.titulo || ''}
        mensaje={aviso?.mensaje || ''}
        tono={aviso?.tono || 'info'}
      />
    </div>
  )
}
