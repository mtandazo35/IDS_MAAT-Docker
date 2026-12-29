import * as React from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Flag, Globe, Loader2, ShieldAlert } from 'lucide-react'
import { ErrorApi } from '../api/cliente'
import {
  denunciarAtacanteDesdeTop,
  enviarCuarentenaDesdeTop,
  obtenerDuenos,
  obtenerTopCompleto,
  type AtacanteEntrante,
  type DuenoIp,
  type TopDestino,
  type TopOrigen,
} from '../api/lectura'
import { Aviso, type TonoAviso } from '../componentes/ui/Aviso'
import { AvisoSinActualizar } from '../componentes/ui/AvisoSinActualizar'
import { Boton } from '../componentes/ui/Boton'
import { Chip } from '../componentes/ui/Chip'
import { Confirmar } from '../componentes/ui/Confirmar'
import { Copiar } from '../componentes/ui/Copiar'
import { EstadoVacio, Tabla, Td, Th } from '../componentes/ui/Tabla'
import { Tarjeta, TarjetaCabecera, TarjetaCuerpo, TarjetaTitulo } from '../componentes/ui/Tarjeta'
import { COLOR_NIVEL } from '../lib/niveles'
import { useSesion } from '../contexto/SesionContexto'

type DuenoCache = Record<string, { org: string; legit: boolean; via: string }>

/** El primero de una lista y «+N»; la lista entera sale al pasar el ratón. */
function PrimeroYMas({ valores }: { valores: string[] }) {
  if (valores.length === 0) return <>—</>
  return (
    <span title={valores.join('\n')}>
      {valores[0]}
      {valores.length > 1 && <span className="ml-1.5 text-xs text-ink-3">+{valores.length - 1}</span>}
    </span>
  )
}

function InsigniaDueno({
  ip,
  dueno,
  resueltos,
}: {
  ip: string
  dueno?: DuenoIp
  resueltos: DuenoCache
}) {
  if (dueno?.fuente) {
    return (
      <span className="inline-flex flex-wrap items-center gap-1">
        <Chip variante="bad" title={`Destino en lista de reputación (${dueno.fuente})`}>
          ⚠ {dueno.fuente}
        </Chip>
        {dueno.abuseipdb && (dueno.abuseipdb.score ?? 0) > 0 && (
          <Chip
            variante={(dueno.abuseipdb.score ?? 0) >= 75 ? 'bad' : 'warn'}
            title={`AbuseIPDB: ${dueno.abuseipdb.score}% de confianza`}
          >
            abuso {dueno.abuseipdb.score}%
          </Chip>
        )}
      </span>
    )
  }

  const extra = resueltos[ip]
  const org = extra ? extra.org : dueno?.org
  const legit = extra ? extra.legit : Boolean(dueno?.legit)
  const via = extra ? extra.via : dueno?.via ?? ''

  if (!extra && dueno?.pendiente) {
    return (
      <Chip variante="muted" className="border-dashed" title="Consultando el dueño…">
        Consultando…
      </Chip>
    )
  }
  if (via === 'error') {
    return (
      <Chip variante="muted" title="No se pudo consultar ahora; se reintentará luego">
        ?
      </Chip>
    )
  }
  if (!org || org === '-' || org === 'sin PTR') {
    return (
      <Chip variante="muted" title="Sin DNS inverso ni operador identificable">
        {org === '-' ? '-' : 'sin PTR'}
      </Chip>
    )
  }
  if (legit) {
    return (
      <Chip variante="ok" title="Servicio conocido (CDN/gran empresa): tráfico casi siempre legítimo">
        <span className="max-w-[13rem] truncate">{org}</span>
      </Chip>
    )
  }
  return (
    <Chip
      variante="warn"
      title={
        via === 'rdap'
          ? 'Operador de red del bloque IP (RDAP); no tiene DNS inverso'
          : 'Dominio del dueño según DNS inverso'
      }
    >
      {via === 'rdap' && <Globe className="size-3" aria-hidden="true" />}
      <span className="max-w-[13rem] truncate">{org}</span>
    </Chip>
  )
}

/** Los cinco de un vistazo: cuánto ataca cada uno y con qué riesgo; al pulsar baja a su detalle. */
function ComparaOrigenes({ filas }: { filas: TopOrigen[] }) {
  const max = Math.max(1, ...filas.map((f) => f.alertas))
  return (
    <Tarjeta>
      <TarjetaCabecera>
        <div>
          <TarjetaTitulo>Quién ataca más</TarjetaTitulo>
          <p className="mt-0.5 text-xs text-ink-2">El largo son las alertas y el color, el riesgo: verde bajo, naranja medio y rojo alto. Pulsa una para ver a
            quién ataca.</p>
        </div>
      </TarjetaCabecera>
      <TarjetaCuerpo>
        <ul className="space-y-1">
          {filas.map((f, i) => (
            <li key={f.identidad}>
              <a
                href={`#top-origen-${i + 1}`}
                className="flex flex-wrap items-center gap-x-3 gap-y-1 rounded-[8px] px-2 py-1.5 text-xs no-underline hover:bg-surface-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50"
              >
                <span className="w-28 shrink-0 truncate font-mono font-semibold text-ink" title={f.ip}>
                  {f.ip}
                </span>
                <span className="order-last flex min-w-0 basis-full items-center gap-2 sm:order-none sm:flex-1 sm:basis-0">
                  <span
                    aria-hidden="true"
                    className="barra-crece h-3 shrink-0 rounded-r-[4px]"
                    style={{
                      width: `${Math.max(1, (f.alertas / max) * 80)}%`,
                      backgroundColor: COLOR_NIVEL[NIVEL_RIESGO[varianteRiesgo(f.riesgo)]],
                    }}
                  />
                  <b className="tabular-nums text-ink">{f.alertas.toLocaleString('es-EC')}</b>
                </span>
                <Chip variante={varianteRiesgo(f.riesgo)} className="ml-auto">
                  Riesgo {f.riesgo} · {f.banda}
                </Chip>
              </a>
            </li>
          ))}
        </ul>
      </TarjetaCuerpo>
    </Tarjeta>
  )
}

const NIVEL_RIESGO = { ok: 'bajo', warn: 'medio', bad: 'alto' } as const

function varianteRiesgo(riesgo: number) {
  return riesgo >= 70 ? 'bad' : riesgo >= 40 ? 'warn' : 'ok'
}

function TarjetaOrigen({
  origen,
  puesto,
  resueltos,
  puedeCuarentena,
  enCuarentenaLocal,
  onCuarentena,
}: {
  origen: TopOrigen
  puesto: number
  resueltos: DuenoCache
  puedeCuarentena: boolean
  enCuarentenaLocal: boolean
  onCuarentena: (origen: TopOrigen) => void
}) {
  const estaEnCuarentena = origen.cuarentena || enCuarentenaLocal

  return (
    <Tarjeta id={`top-origen-${puesto}`} className="scroll-mt-20 overflow-hidden">
      <div className="flex flex-wrap items-center gap-2.5 border-b border-line bg-surface-2 px-4 py-3">
        <span className="text-sm font-extrabold text-brand">#{puesto}</span>
        <Copiar texto={origen.ip} className="text-sm font-bold text-ink" />
        {origen.punto && <Chip variante="nodo">{origen.punto}</Chip>}
        <Chip variante={varianteRiesgo(origen.riesgo)}>
          Riesgo {origen.riesgo} · {origen.banda}
        </Chip>
        <Chip variante="bad">{origen.alertas.toLocaleString('es-EC')} alertas</Chip>
        {estaEnCuarentena ? (
          <Chip variante="ok" title="Este CPE ya está en la lista de cuarentena del MikroTik">
            ✓ En cuarentena
          </Chip>
        ) : (
          puedeCuarentena && (
            <Boton
              tamano="sm"
              variante="peligro"
              onClick={() => onCuarentena(origen)}
              title="Enviar este CPE a la address-list de cuarentena del MikroTik"
            >
              <ShieldAlert className="size-3.5" aria-hidden="true" />
              Cuarentena
            </Boton>
          )
        )}
        <span className="ml-auto text-xs text-ink-2">
          → {origen.destinos.toLocaleString('es-EC')} IP destino ·{' '}
          {origen.puertos.toLocaleString('es-EC')} {origen.puertos === 1 ? 'puerto' : 'puertos'} destino
        </span>
      </div>
      <Tabla pareja id={`top-origen-${puesto}`}>
        <thead>
          <tr>
            <Th peso={1.2}>Puerto origen</Th>
            <Th peso={1.5}>IP destino (a dónde)</Th>
            <Th peso={2.4}>Dueño / organización</Th>
            <Th peso={1.25}>Puerto destino</Th>
            <Th>Protocolo</Th>
            <Th>Servicio</Th>
            <Th peso={1.1}>Peticiones</Th>
          </tr>
        </thead>
        <tbody>
          {origen.filas.map((f, idx) => (
            <tr key={`${f.destino}-${f.puerto_destino}-${idx}`}>
              <Td className="font-mono text-ink-2" valor={Number(f.puerto_origen) || 0}>
                {f.puerto_origen || '—'}
              </Td>
              <Td valor={f.destino}>
                <Copiar texto={f.destino} flotante className="text-brand-ink" />
              </Td>
              <Td valor={resueltos[f.destino]?.org ?? f.dueno.org ?? f.dueno.fuente ?? ''}>
                <InsigniaDueno ip={f.destino} dueno={f.dueno} resueltos={resueltos} />
              </Td>
              <Td className="font-mono" valor={Number(f.puerto_destino) || 0}>
                {f.puerto_destino || '—'}
              </Td>
              <Td className="font-mono uppercase">{f.protocolo || '—'}</Td>
              <Td valor={f.servicio ?? ''}>
                {f.servicio ? f.servicio : <span className="text-ink-3">—</span>}
              </Td>
              <Td className="font-mono font-semibold" valor={f.alertas}>
                {f.alertas.toLocaleString('es-EC')}
              </Td>
            </tr>
          ))}
        </tbody>
      </Tabla>
    </Tarjeta>
  )
}

function TarjetaDestino({
  destino,
  puesto,
  resueltos,
}: {
  destino: TopDestino
  puesto: number
  resueltos: DuenoCache
}) {
  return (
    <Tarjeta className="overflow-hidden">
      <div className="flex flex-wrap items-center gap-2.5 border-b border-line bg-surface-2 px-4 py-3">
        <span className="text-sm font-extrabold text-brand">#{puesto}</span>
        <Copiar texto={destino.ip} className="text-sm font-bold text-ink" />
        <InsigniaDueno ip={destino.ip} dueno={destino.dueno} resueltos={resueltos} />
        <Chip variante="bad">{destino.alertas.toLocaleString('es-EC')} alertas</Chip>
        <span className="ml-auto text-xs text-ink-2">
          ← {destino.origenes.toLocaleString('es-EC')} CPE origen lo atacan
        </span>
      </div>
      <Tabla pareja id={`top-destino-${puesto}`}>
        <thead>
          <tr>
            <Th peso={3.8}>CPE origen (quién ataca)</Th>
            <Th peso={2}>Cliente</Th>
            <Th peso={1.1}>Puerto origen</Th>
            <Th peso={1.1}>Puerto destino</Th>
            <Th>Protocolo</Th>
            <Th peso={1.1}>Peticiones</Th>
          </tr>
        </thead>
        <tbody>
          {destino.filas.map((f, idx) => (
            <tr key={`${f.origen}-${f.puerto_destino}-${idx}`}>
              <Td valor={f.origen}>
                <span className="inline-flex items-center gap-1.5">
                  <Copiar texto={f.origen} flotante className="text-brand-ink" />
                  {f.punto && <Chip variante="nodo">{f.punto}</Chip>}
                </span>
              </Td>
              <Td className="font-semibold text-ink" valor={f.cliente ?? ''}>
                {f.cliente ? f.cliente : <span className="text-ink-3">—</span>}
              </Td>
              <Td className="font-mono text-ink-2" valor={Number(f.puerto_origen) || 0}>
                {f.puerto_origen || '—'}
              </Td>
              <Td className="font-mono" valor={Number(f.puerto_destino) || 0}>
                {f.puerto_destino || '—'}
              </Td>
              <Td className="font-mono uppercase">{f.protocolo || '—'}</Td>
              <Td className="font-mono font-semibold" valor={f.alertas}>
                {f.alertas.toLocaleString('es-EC')}
              </Td>
            </tr>
          ))}
        </tbody>
      </Tabla>
    </Tarjeta>
  )
}

function TarjetaEntrante({
  entrante,
  puesto,
  resueltos,
  puedeDenunciar,
  denunciada,
  onDenunciar,
}: {
  entrante: AtacanteEntrante
  puesto: number
  resueltos: DuenoCache
  puedeDenunciar: boolean
  denunciada: boolean
  onDenunciar: (entrante: AtacanteEntrante) => void
}) {
  return (
    <Tarjeta className="overflow-hidden">
      <div className="flex flex-wrap items-center gap-2.5 border-b border-line bg-surface-2 px-4 py-3">
        <span className="text-sm font-extrabold text-brand">#{puesto}</span>
        <Copiar texto={entrante.ip} className="text-sm font-bold text-ink" />
        {entrante.pais && <Chip variante="warn">{entrante.pais}</Chip>}
        <InsigniaDueno ip={entrante.ip} dueno={entrante.dueno} resueltos={resueltos} />
        {entrante.punto && <Chip variante="nodo">{entrante.punto}</Chip>}
        <Chip variante="bad">{entrante.alertas.toLocaleString('es-EC')} alertas</Chip>
        {denunciada ? (
          <Chip variante="ok">✓ Denunciado</Chip>
        ) : (
          puedeDenunciar && (
            <Boton
              tamano="sm"
              variante="peligro"
              onClick={() => onDenunciar(entrante)}
              title="Denunciar esta IP a AbuseIPDB (acción pública y a tu nombre)"
            >
              <Flag className="size-3.5" aria-hidden="true" />
              Denunciar
            </Boton>
          )
        )}
        <span className="ml-auto text-xs text-ink-2">
          → atacó {entrante.destinos.toLocaleString('es-EC')} IP(s) de tu red
        </span>
      </div>
      <Tabla pareja id={`top-entrante-${puesto}`}>
        <thead>
          <tr>
            <Th peso={2}>Equipo tuyo atacado</Th>
            <Th peso={1.1}>Puerto destino</Th>
            <Th>Protocolo</Th>
            <Th peso={2.9}>Firma</Th>
            <Th peso={1.1}>Peticiones</Th>
          </tr>
        </thead>
        <tbody>
          {entrante.filas.map((f, idx) => (
            <tr key={`${f.destino}-${f.puerto_destino}-${idx}`}>
              <Td valor={f.destino}>
                <Copiar texto={f.destino} flotante className="text-brand-ink" />
              </Td>
              <Td className="font-mono" valor={Number(f.puerto_destino) || 0}>
                {f.puerto_destino || '—'}
              </Td>
              <Td className="font-mono uppercase">{f.protocolo || '—'}</Td>
              <Td encoge title={f.firma}>
                {f.firma || '—'}
              </Td>
              <Td className="font-mono font-semibold" valor={f.alertas}>
                {f.alertas.toLocaleString('es-EC')}
              </Td>
            </tr>
          ))}
        </tbody>
      </Tabla>
    </Tarjeta>
  )
}

/** Pantalla «Top orígenes»: atacantes, destinos comunes, dominios maliciosos y ataques entrantes. */
export function TopOrigenes() {
  const { nodoActivo, puede } = useSesion()
  const queryClient = useQueryClient()

  const [duenosResueltos, setDuenosResueltos] = React.useState<DuenoCache>({})
  const [cuarentenaLocal, setCuarentenaLocal] = React.useState<Record<string, boolean>>({})
  const [denunciadasLocal, setDenunciadasLocal] = React.useState<Record<string, boolean>>({})
  const [pendienteCuarentena, setPendienteCuarentena] = React.useState<TopOrigen | null>(null)
  const [pendienteDenuncia, setPendienteDenuncia] = React.useState<AtacanteEntrante | null>(null)
  const [aviso, setAviso] = React.useState<{ titulo: string; mensaje: string; tono: TonoAviso } | null>(
    null,
  )

  const consultaTop = useQuery({
    queryKey: ['top-completo', nodoActivo],
    queryFn: () => obtenerTopCompleto(nodoActivo || undefined),
    refetchInterval: 60_000,
    refetchIntervalInBackground: false,
  })

  const data = consultaTop.data

  const ipsPendientes = React.useMemo(() => {
    if (!data || data.pendiente) return []
    const set = new Set<string>()
    for (const o of data.filas) {
      for (const f of o.filas) {
        if (f.dueno?.pendiente && f.destino && !duenosResueltos[f.destino]) {
          set.add(f.destino)
        }
      }
    }
    for (const d of data.destinos) {
      if (d.dueno?.pendiente && d.ip && !duenosResueltos[d.ip]) {
        set.add(d.ip)
      }
    }
    for (const e of data.entrantes) {
      if (e.dueno?.pendiente && e.ip && !duenosResueltos[e.ip]) {
        set.add(e.ip)
      }
    }
    return Array.from(set)
  }, [data, duenosResueltos])

  React.useEffect(() => {
    if (ipsPendientes.length === 0) return
    let cancelado = false
    let intentos = 0
    let timer: number | undefined

    const pedir = async () => {
      if (cancelado || intentos >= 20) return
      const lote = ipsPendientes.filter((ip) => !duenosResueltos[ip]).slice(0, 40)
      if (lote.length === 0) return
      try {
        const res = await obtenerDuenos(lote)
        if (cancelado) return
        const nuevos = res.duenos || {}
        if (Object.keys(nuevos).length > 0) {
          setDuenosResueltos((prev) => ({ ...prev, ...nuevos }))
        }
        intentos += 1
        const quedan = lote.some((ip) => !nuevos[ip])
        if (quedan && intentos < 20) {
          timer = window.setTimeout(pedir, 200)
        }
      } catch {
        intentos += 5
        if (!cancelado && intentos < 20) {
          timer = window.setTimeout(pedir, 3000)
        }
      }
    }

    timer = window.setTimeout(pedir, 50)
    return () => {
      cancelado = true
      if (timer !== undefined) window.clearTimeout(timer)
    }
  }, [ipsPendientes, duenosResueltos])

  const mutCuarentena = useMutation({
    mutationFn: (origen: TopOrigen) =>
      enviarCuarentenaDesdeTop(origen.identidad, origen.riesgo, nodoActivo || undefined),
    onSuccess: (res, origen) => {
      setCuarentenaLocal((prev) => ({ ...prev, [origen.identidad]: true }))
      setPendienteCuarentena(null)
      setAviso({
        titulo: 'Enviado a cuarentena',
        mensaje: res.mensaje || `La IP ${origen.ip} fue enviada a cuarentena.`,
        tono: 'ok',
      })
      void queryClient.invalidateQueries({ queryKey: ['top-completo', nodoActivo] })
    },
    onError: (err) => {
      setPendienteCuarentena(null)
      setAviso({
        titulo: 'No se pudo enviar a cuarentena',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al enviar a cuarentena.',
        tono: 'bad',
      })
    },
  })

  const mutDenuncia = useMutation({
    mutationFn: (entrante: AtacanteEntrante) => {
      const topFila = entrante.filas[0]
      return denunciarAtacanteDesdeTop({
        ip: entrante.ip,
        firma: (topFila?.firma ?? '').slice(0, 90),
        dport: topFila?.puerto_destino ?? '',
        proto: topFila?.protocolo ?? '',
        n: entrante.alertas,
      })
    },
    onSuccess: (res, entrante) => {
      setDenunciadasLocal((prev) => ({ ...prev, [entrante.ip]: true }))
      setPendienteDenuncia(null)
      setAviso({
        titulo: 'Denuncia enviada',
        mensaje: res.mensaje || `La IP ${entrante.ip} fue denunciada a AbuseIPDB.`,
        tono: 'ok',
      })
    },
    onError: (err) => {
      setPendienteDenuncia(null)
      setAviso({
        titulo: 'No se pudo denunciar',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al enviar la denuncia.',
        tono: 'bad',
      })
    },
  })

  const puedeCuarentena = puede('cuarentena.enviar')
  const puedeDenunciar = puede('reputacion.denunciar')

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-[22px] font-extrabold tracking-tight text-ink">
          Top 5 IPs origen que más peticionan
        </h2>
        <p className="mt-1 text-xs leading-relaxed text-ink-2">
          Quién ataca más, hacia qué IP destino, desde qué puerto origen y hacia qué puerto destino. Se
          actualiza junto con el resumen cada 5 min (misma ventana que En vivo).
        </p>
      </div>

      {consultaTop.isLoading ? (
        <Tarjeta>
          <TarjetaCuerpo className="flex items-center justify-center gap-2 py-12 text-sm text-ink-2">
            <Loader2 className="size-4 animate-spin" aria-hidden="true" />
            Cargando top orígenes…
          </TarjetaCuerpo>
        </Tarjeta>
      ) : consultaTop.isError && !data ? (
        <Tarjeta>
          <TarjetaCuerpo>
            <EstadoVacio
              titulo="No se pudo cargar Top orígenes"
              descripcion={
                consultaTop.error instanceof ErrorApi
                  ? consultaTop.error.mensaje
                  : 'Error al consultar la API.'
              }
            />
          </TarjetaCuerpo>
        </Tarjeta>
      ) : !data || data.pendiente ? (
        <Tarjeta>
          <TarjetaCuerpo>
            <EstadoVacio
              titulo="Generando…"
              descripcion="El reporte de este punto todavía se está generando. Vuelve en unos momentos."
            />
          </TarjetaCuerpo>
        </Tarjeta>
      ) : (
        <>
          {consultaTop.isError && <AvisoSinActualizar error={consultaTop.error} />}
          <section aria-label="Top 5 IPs origen" className="space-y-3">
            {data.filas.length > 1 && <ComparaOrigenes filas={data.filas.slice(0, 5)} />}
            {data.filas.length === 0 ? (
              <Tarjeta>
                <TarjetaCuerpo>
                  <EstadoVacio titulo="Sin ataques en la ventana" />
                </TarjetaCuerpo>
              </Tarjeta>
            ) : (
              data.filas.slice(0, 5).map((origen, i) => (
                <TarjetaOrigen
                  key={origen.identidad}
                  origen={origen}
                  puesto={i + 1}
                  resueltos={duenosResueltos}
                  puedeCuarentena={puedeCuarentena}
                  enCuarentenaLocal={Boolean(cuarentenaLocal[origen.identidad])}
                  onCuarentena={setPendienteCuarentena}
                />
              ))
            )}
          </section>

          {(data.destinos.length > 0 || data.resolutores.length > 0) && (
            <section aria-label="Top IPs destino más atacadas" className="space-y-3">
              <div>
                <h3 className="text-base font-bold text-ink">
                  Top IPs destino más atacadas (y quién las ataca)
                </h3>
                <p className="text-xs text-ink-2">
                  Blancos que reciben más alertas y los CPEs de tu red que los atacan. Útil para detectar un
                  destino común.
                </p>
              </div>

              {data.resolutores.length > 0 && (
                <Tarjeta className="border-[#cfe0f6] bg-brand-soft/40 dark:border-brand/30">
                  <TarjetaCabecera>
                    <div>
                      <TarjetaTitulo className="text-sm">
                        Resolutores DNS usados para consultar dominios maliciosos
                      </TarjetaTitulo>
                      <p className="mt-0.5 text-xs text-ink-2">
                        No son blancos: son los DNS a los que tus CPEs preguntan por dominios fichados. Se
                        gestionan en Ajustes › DNS.
                      </p>
                    </div>
                  </TarjetaCabecera>
                  <Tabla pareja id="top-resolutores">
                    <thead>
                      <tr>
                        <Th peso={1.6}>Resolutor</Th>
                        <Th>Consultas maliciosas</Th>
                        <Th>CPEs distintos</Th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.resolutores.map((r) => (
                        <tr key={r.ip}>
                          <Td valor={r.ip}>
                            <Copiar texto={r.ip} flotante />
                          </Td>
                          <Td className="font-mono" valor={r.consultas}>
                            {r.consultas.toLocaleString('es-EC')}
                          </Td>
                          <Td className="font-mono" valor={r.cpes}>
                            {r.cpes.toLocaleString('es-EC')}
                          </Td>
                        </tr>
                      ))}
                    </tbody>
                  </Tabla>
                </Tarjeta>
              )}

              {data.destinos.map((d, i) => (
                <TarjetaDestino
                  key={d.ip}
                  destino={d}
                  puesto={i + 1}
                  resueltos={duenosResueltos}
                />
              ))}
            </section>
          )}

          {data.dominios.length > 0 && (
            <section aria-label="Dominios maliciosos consultados" className="space-y-3">
              <div>
                <h3 className="text-base font-bold text-ink">
                  Dominios maliciosos consultados (y desde qué IP de tu red)
                </h3>
                <p className="text-xs text-ink-2">
                  Lo que se pregunta al DNS y quién lo pregunta. El dominio es la prueba; el resolutor es solo el
                  canal.
                </p>
              </div>
              <Tarjeta className="overflow-hidden">
                <Tabla id="top-dominios">
                  <thead>
                    <tr>
                      <Th>Dominio</Th>
                      <Th>Por qué es malicioso</Th>
                      <Th>Consultas</Th>
                      <Th>CPEs</Th>
                      <Th>IPs de tu red (consultas)</Th>
                      <Th>Resolutor</Th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.dominios.map((dom) => (
                      <tr key={dom.dominio}>
                        <Td valor={dom.dominio}>
                          <Copiar texto={dom.dominio} flotante />
                        </Td>
                        <Td encoge title={dom.por}>
                          {dom.por || '—'}
                        </Td>
                        <Td className="font-mono" valor={dom.consultas}>
                          {dom.consultas.toLocaleString('es-EC')}
                        </Td>
                        <Td className="font-mono" valor={dom.cpes}>
                          {dom.cpes.toLocaleString('es-EC')}
                        </Td>
                        <Td className="font-mono text-brand-ink">
                          <PrimeroYMas valores={dom.origenes.map(([ip, c]) => `${ip} (${c})`)} />
                        </Td>
                        <Td className="font-mono text-ink-2">
                          <PrimeroYMas valores={dom.resolutores} />
                        </Td>
                      </tr>
                    ))}
                  </tbody>
                </Tabla>
              </Tarjeta>
            </section>
          )}

          {data.entrantes.length > 0 && (
            <section aria-label="Ataques entrantes desde internet" className="space-y-3">
              <div>
                <h3 className="text-base font-bold text-ink">Ataques entrantes desde internet</h3>
                <p className="text-xs text-ink-2">
                  Direcciones de internet que están atacando equipos de tu red. No son abonados tuyos; corresponde
                  cortarlos en el borde o cerrar la exposición del equipo atacado.
                </p>
              </div>
              {data.entrantes.map((ent, i) => (
                <TarjetaEntrante
                  key={`${ent.ip}-${ent.punto}-${i}`}
                  entrante={ent}
                  puesto={i + 1}
                  resueltos={duenosResueltos}
                  puedeDenunciar={puedeDenunciar}
                  denunciada={Boolean(denunciadasLocal[ent.ip])}
                  onDenunciar={setPendienteDenuncia}
                />
              ))}
            </section>
          )}
        </>
      )}

      <Confirmar
        abierto={pendienteCuarentena !== null}
        onCerrar={() => setPendienteCuarentena(null)}
        onConfirmar={() => {
          if (pendienteCuarentena) mutCuarentena.mutate(pendienteCuarentena)
        }}
        titulo="Enviar CPE a cuarentena"
        mensaje={
          pendienteCuarentena
            ? `¿Enviar ${pendienteCuarentena.ip} (riesgo ${pendienteCuarentena.riesgo}) a la lista de cuarentena del MikroTik?`
            : ''
        }
        textoConfirmar="Enviar a cuarentena"
        peligro
        ocupado={mutCuarentena.isPending}
      />

      <Confirmar
        abierto={pendienteDenuncia !== null}
        onCerrar={() => setPendienteDenuncia(null)}
        onConfirmar={() => {
          if (pendienteDenuncia) mutDenuncia.mutate(pendienteDenuncia)
        }}
        titulo="Denunciar a AbuseIPDB"
        mensaje={
          pendienteDenuncia
            ? `Se denuncia ${pendienteDenuncia.ip} públicamente y queda a tu nombre. No se envía ninguna IP tuya.`
            : ''
        }
        textoConfirmar="Denunciar"
        peligro
        ocupado={mutDenuncia.isPending}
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
