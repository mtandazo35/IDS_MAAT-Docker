import * as React from 'react'
import { useQuery } from '@tanstack/react-query'
import { Ban, Fingerprint, Search, Sparkles, TrendingUp } from 'lucide-react'
import { Link, useSearchParams } from 'react-router-dom'
import { obtenerAtaques, type AtaqueFila, type EnRouter, type ListaNegra, type Novedad, type Novedades } from '../api/ataques'
import { ChipNivel } from '../componentes/ataques/ChipNivel'
import { FichaAtacante } from '../componentes/ataques/FichaAtacante'
import { AvisoSinActualizar } from '../componentes/ui/AvisoSinActualizar'
import { Boton } from '../componentes/ui/Boton'
import { Cargando } from '../componentes/ui/Cargando'
import { Chip } from '../componentes/ui/Chip'
import { Kpi } from '../componentes/ui/Kpi'
import { EstadoVacio, Paginacion, Tabla, Td, Th } from '../componentes/ui/Tabla'
import { Tarjeta, TarjetaCabecera, TarjetaCuerpo, TarjetaTitulo } from '../componentes/ui/Tarjeta'
import { useSesion } from '../contexto/SesionContexto'
import { formatearFechaHoraCorta } from '../lib/fechas'
import { nombrePais } from '../lib/paises'

const REFRESCO_MS = 60_000
const n = (v: number) => v.toLocaleString('es-EC')

const TEXTO_CORTE = {
  en_router: ['ok', 'Cortada'],
  pendiente: ['warn', 'Por enviar'],
  no_va: ['muted', 'No llega al mínimo'],
} as const

function Corte({ estado }: { estado: EnRouter }) {
  if (!estado) return <span className="text-ink-3">Apagada</span>
  const [variante, texto] = TEXTO_CORTE[estado.estado]
  return <Chip variante={variante}>{texto}</Chip>
}

function FilaNovedad({ x, saliente, puntos }: { x: Novedad; saliente?: boolean; puntos: string }) {
  const puerto = x.clase === 'puerto'
  return (
    <li className="flex min-w-0 flex-wrap items-baseline gap-x-3 gap-y-0.5 border-t border-line-2 py-2.5 first:border-0">
      <span className="min-w-0 flex-1 basis-64 text-sm">
        <strong className="text-ink">
          {puerto ? `Puerto ${x.clave}${x.servicio ? ` (${x.servicio})` : ''}` : x.titulo}
        </strong>
        <span className="block break-words text-xs text-ink-2">
          {puerto ? (x.busca ? `Buscan ${x.busca}.` : 'Nadie lo había probado antes.') : x.clave}
        </span>
      </span>
      <span className="text-xs text-ink-2">
        {saliente ? `${n(x.n)} ${x.n === 1 ? 'abonado' : 'abonados'}` : `${n(x.n)} alertas`} · desde el{' '}
        {formatearFechaHoraCorta(x.primera)}
        {puntos && ` · ${puntos}`}
      </span>
    </li>
  )
}

function TarjetaNovedades({ d }: { d: Novedades }) {
  const { sesion } = useSesion()
  const nombres = (pids: string[]) =>
    (sesion?.puntos.length ?? 0) > 1 ? pids.map((p) => sesion?.puntos.find((x) => x.id === p)?.nombre || p).join(', ') : ''
  const total = d.entrantes.length + d.salientes.length + d.suben.length
  const faltan = Math.max(0, ...d.aprendiendo.map((a) => a.dias))
  return (
    <Tarjeta>
      <TarjetaCabecera>
        <div>
          <TarjetaTitulo>Ataques nuevos</TarjetaTitulo>
          <p className="mt-0.5 text-xs text-ink-2">
            Lo que no se había visto en tu red en el último mes y ha aparecido esta semana.
          </p>
        </div>
        <Chip variante={total > 0 ? 'warn' : 'muted'}>{total}</Chip>
      </TarjetaCabecera>
      <TarjetaCuerpo className="space-y-4">
        {faltan > 0 && (
          <p className="rounded-[10px] bg-surface-2 p-3 text-xs text-ink-2">
            El panel está aprendiendo qué es normal en {nombres(d.aprendiendo.map((a) => a.pid)) || 'tu red'}. Podrá
            avisar de ataques nuevos en {faltan} {faltan === 1 ? 'día' : 'días'}.
          </p>
        )}
        {total === 0 && faltan === 0 && (
          <EstadoVacio titulo="Nada nuevo" descripcion="Todo lo que llega ya se había visto antes." icono={Sparkles} />
        )}
        {d.entrantes.length > 0 && (
          <div>
            <h3 className="text-xs font-bold uppercase tracking-wide text-ink-2">Llegan de internet</h3>
            <ul>
              {d.entrantes.slice(0, 8).map((x) => (
                <FilaNovedad key={`${x.clase}-${x.clave}`} x={x} puntos={nombres(x.puntos)} />
              ))}
            </ul>
          </div>
        )}
        {d.suben.length > 0 && (
          <div>
            <h3 className="text-xs font-bold uppercase tracking-wide text-ink-2">Hoy, mucho más de lo normal</h3>
            <ul>
              {d.suben.map((x) => (
                <li key={x.clave} className="flex flex-wrap items-baseline gap-x-3 border-t border-line-2 py-2.5 first:border-0">
                  <span className="min-w-0 flex-1 basis-64 text-sm">
                    <strong className="text-ink">{x.titulo}</strong>
                    <span className="block break-words text-xs text-ink-2">{x.clave}</span>
                  </span>
                  <span className="inline-flex items-center gap-1 text-xs text-ink-2">
                    <TrendingUp className="size-3.5" aria-hidden="true" />
                    {n(x.hoy)} hoy, {n(x.normal)} un día normal ({x.veces.toLocaleString('es-EC')} veces más)
                  </span>
                </li>
              ))}
            </ul>
          </div>
        )}
        {d.salientes.length > 0 && (
          <div>
            <h3 className="text-xs font-bold uppercase tracking-wide text-ink-2">Salen de tus abonados</h3>
            <ul>
              {d.salientes.slice(0, 8).map((x) => (
                <FilaNovedad key={x.clave} x={x} saliente puntos={nombres(x.puntos)} />
              ))}
            </ul>
          </div>
        )}
      </TarjetaCuerpo>
    </Tarjeta>
  )
}

function TarjetaListaNegra({ d }: { d: ListaNegra }) {
  const { puede } = useSesion()
  const texto =
    d.activos === 0
      ? 'Apagada: el panel ve los ataques pero el router no los corta.'
      : d.auto > 0
        ? `Automática en ${d.auto} de ${d.puntos} ${d.puntos === 1 ? 'punto' : 'puntos'}: el router corta solo a quien más ataca.`
        : `Manual en ${d.activos} de ${d.puntos} ${d.puntos === 1 ? 'punto' : 'puntos'}: el router corta cuando tú lo envías.`
  return (
    <Tarjeta>
      <TarjetaCuerpo className="flex flex-wrap items-center gap-3">
        <span
          aria-hidden="true"
          className={`flex size-10 shrink-0 items-center justify-center rounded-full ${d.auto > 0 ? 'bg-ok-soft text-ok' : 'bg-surface-2 text-ink-3'}`}
        >
          <Ban className="size-5" />
        </span>
        <div className="min-w-0 flex-1 basis-60">
          <h2 className="text-base font-bold text-ink">Lista negra automática</h2>
          <p className="text-xs text-ink-2">
            {texto}
            {d.en_router > 0 && ` Ahora hay ${n(d.en_router)} direcciones cortadas.`}
          </p>
        </div>
        {puede('puntos.atacantes') && (
          <Link
            to="/ajustes/mikrotik"
            className="rounded-[9px] border border-line px-4 py-2 text-sm font-semibold text-ink hover:bg-surface-2"
          >
            {d.activos === 0 ? 'Activar' : 'Configurar'}
          </Link>
        )}
      </TarjetaCuerpo>
    </Tarjeta>
  )
}

function casa(f: AtaqueFila, q: string): boolean {
  return [f.ip, f.titulo, f.firma, f.ciudad, f.red, nombrePais(f.pais), ...f.puertos].join(' ').toLowerCase().includes(q)
}

/** Pantalla «Ataques»: quién ataca desde internet, qué hay de nuevo y la ficha de cada atacante. */
export function Ataques() {
  const { nodoActivo, puede } = useSesion()
  const [params, setParams] = useSearchParams()
  const [texto, setTexto] = React.useState('')
  const [pagina, setPagina] = React.useState(1)
  const [tamano, setTamano] = React.useState(10)
  const ip = params.get('ip')
  const conFicha = puede('resumen.eventos')

  const consulta = useQuery({
    queryKey: ['ataques', nodoActivo],
    queryFn: () => obtenerAtaques(nodoActivo),
    refetchInterval: REFRESCO_MS,
  })
  const d = consulta.data

  const abrir = (valor: string | null) =>
    setParams((previos) => {
      const p = new URLSearchParams(previos)
      if (valor) p.set('ip', valor)
      else p.delete('ip')
      return p
    })

  if (consulta.isPending) return <Cargando texto="Cargando ataques…" />
  if (!d) return <AvisoSinActualizar error={consulta.error} />

  const q = texto.trim().toLowerCase()
  const filas = q ? d.filas.filter((f) => casa(f, q)) : d.filas
  const paginas = tamano > 0 ? Math.max(1, Math.ceil(filas.length / tamano)) : 1
  const actual = Math.min(pagina, paginas)
  const desde = tamano > 0 ? (actual - 1) * tamano : 0

  return (
    <div className="space-y-4">
      {consulta.isError && <AvisoSinActualizar error={consulta.error} />}

      <section aria-label="Indicadores de los ataques" className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Kpi valor={n(d.total)} etiqueta="Atacantes" ayuda="Direcciones de internet que han atacado tu red en la ventana que se mira en «En vivo»." />
        <Kpi valor={n(d.niveles.alto)} etiqueta="Riesgo alto" tono="bad" />
        <Kpi valor={n(d.niveles.medio)} etiqueta="Riesgo medio" tono="warn" />
        <Kpi valor={n(d.niveles.bajo)} etiqueta="Riesgo bajo" tono="ok" />
      </section>

      <TarjetaListaNegra d={d.lista_negra} />
      <TarjetaNovedades d={d.novedades} />

      <Tarjeta>
        <TarjetaCabecera>
          <div>
            <TarjetaTitulo>Quién te ataca</TarjetaTitulo>
            <p className="mt-0.5 text-xs text-ink-2">
              Primero los de más riesgo.{conFicha && ' Pulsa una dirección para ver su ficha completa.'}
              {d.total > d.filas.length && ` Se muestran los ${n(d.filas.length)} primeros.`}
            </p>
          </div>
          <label className="relative w-full sm:w-64">
            <span className="sr-only">Buscar un atacante</span>
            <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-ink-3" aria-hidden="true" />
            <input
              type="search"
              value={texto}
              onChange={(e) => {
                setTexto(e.target.value)
                setPagina(1)
              }}
              placeholder="IP, país, ciudad, puerto…"
              className="h-9 w-full rounded-[9px] border border-line bg-surface pl-9 pr-3 text-sm text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50"
            />
          </label>
        </TarjetaCabecera>
        {filas.length === 0 ? (
          <EstadoVacio
            titulo={q ? 'Nada coincide con la búsqueda' : 'Sin ataques de internet'}
            descripcion={q ? undefined : 'No ha llegado ninguno en la ventana que se está mirando.'}
          />
        ) : (
          <>
            <Tabla id="ataques-atacantes" ordenLocal={false}>
              <thead>
                <tr>
                  <Th>Riesgo</Th>
                  <Th>Dirección</Th>
                  <Th>Qué hace</Th>
                  <Th>Lugar aproximado</Th>
                  <Th>Operador</Th>
                  <Th>Alertas</Th>
                  <Th title="Equipos tuyos atacados">Equipos</Th>
                  <Th>Última</Th>
                  <Th>Lista negra</Th>
                </tr>
              </thead>
              <tbody>
                {(tamano > 0 ? filas.slice(desde, desde + tamano) : filas).map((f) => (
                  <tr key={f.ip} className="hover:bg-surface-2">
                    <Td>
                      <ChipNivel nivel={f.nivel} puntos={f.puntos_riesgo} />
                    </Td>
                    <Td>
                      {conFicha ? (
                        <Boton variante="fantasma" tamano="sm" className="font-mono" title={`Ver la ficha de ${f.ip}`} onClick={() => abrir(f.ip)}>
                          <Fingerprint className="text-brand" aria-hidden="true" />
                          {f.ip}
                        </Boton>
                      ) : (
                        <span className="font-mono text-xs">{f.ip}</span>
                      )}
                    </Td>
                    <Td title={f.firma}>{f.titulo}</Td>
                    <Td>{[f.ciudad, nombrePais(f.pais)].filter(Boolean).join(', ') || '—'}</Td>
                    <Td title={f.red}>
                      <span className="inline-block max-w-[9.5rem] truncate align-middle">{f.red || '—'}</span>
                    </Td>
                    <Td className="tabular-nums">{n(f.alertas)}</Td>
                    <Td className="tabular-nums">{n(f.objetivos)}</Td>
                    <Td className="text-xs tabular-nums text-ink-2">{formatearFechaHoraCorta(f.ultima || null)}</Td>
                    <Td>
                      <Corte estado={f.en_router} />
                    </Td>
                  </tr>
                ))}
              </tbody>
            </Tabla>
            <Paginacion
              pagina={actual}
              paginas={paginas}
              total={filas.length}
              tamano={tamano}
              onPagina={setPagina}
              onTamano={(t) => {
                setTamano(t)
                setPagina(1)
              }}
              unidad="atacantes"
            />
          </>
        )}
      </Tarjeta>

      {conFicha && <FichaAtacante ip={ip} onCerrar={() => abrir(null)} onAbrir={abrir} />}
    </div>
  )
}
