import * as React from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { CheckCircle2, ExternalLink, Loader2, Pencil, Plus, RefreshCw, Rss, Trash2 } from 'lucide-react'
import {
  FEEDS_ENLACES,
  actualizarFeedsAhora,
  comprobarModeloGroq,
  comprobarModeloIa,
  guardarClaveAbuseCh,
  guardarClaveAidb,
  guardarClaveGroq,
  guardarIa,
  guardarReportarAidb,
  listarModelosGroq,
  listarModelosIa,
  probarClaveFeed,
  useFeeds,
  type EstadoClaveFeed,
  type GuardarIaDatos,
  type IaAjustes,
  type IaProveedor,
  type IaRanuraEstado,
  type ModeloEstadoGroq,
  type ModelosGroqRespuesta,
  type RanuraIa,
} from '../../api/ajustes'
import { ErrorApi } from '../../api/cliente'
import { useSesion } from '../../contexto/SesionContexto'
import { Aviso, type TonoAviso } from '../ui/Aviso'
import { Boton } from '../ui/Boton'
import { Chip, type VarianteChip } from '../ui/Chip'
import { Confirmar } from '../ui/Confirmar'
import { Copiar } from '../ui/Copiar'
import { Modal } from '../ui/Modal'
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

function ChipEstadoModelo({ estado }: { estado?: ModeloEstadoGroq | null }) {
  if (!estado || estado.ok === null || estado.ok === undefined) {
    return <Chip variante="muted">Sin comprobar</Chip>
  }
  const fecha = estado.comprobado ? ` · ${estado.comprobado}` : ''
  if (estado.ok) {
    const m = estado.msg.match(/(\d+)\s*ms/i)
    const texto = m ? `Modelo operativo · ${m[1]} ms` : 'Modelo operativo'
    return (
      <Chip variante="ok" title={`${estado.msg}${fecha}`}>
        {texto}
      </Chip>
    )
  }
  return (
    <Chip variante="bad" className="max-w-full" title={`${estado.msg}${fecha}`}>
      <span className="truncate">No responde: {estado.msg}</span>
    </Chip>
  )
}

function varianteEstadoFuente(estado: string): VarianteChip {
  if (estado === 'valido') return 'ok'
  if (estado === 'vacio' || estado === 'sin-clave' || estado === 'cuota') return 'warn'
  if (estado === 'error' || estado === 'caducado') return 'bad'
  return 'muted'
}

const claseCampo =
  'h-9 w-full rounded-[8px] border border-line bg-surface px-3 text-sm text-ink placeholder:text-ink-3 focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/25'

interface PropsGestionClave {
  id: string
  /** «Auth-Key de abuse.ch» */
  etiqueta: string
  /** «Auth-Key» o «clave»: va en los botones y en los títulos */
  nombre: string
  /** «abuse.ch», «AbuseIPDB», «Groq»: para los títulos de las ventanas */
  servicio: string
  marcador: string
  info?: EstadoClaveFeed
  guardando: boolean
  probando: boolean
  /** Qué deja de funcionar al eliminarla (texto de la confirmación). */
  aviso: string
  onGuardar: (clave: string, listo: () => void) => void
  onEliminar: (listo: () => void) => void
  onProbar: (clave: string) => void
  /** Campos de más dentro de la ventana de agregar/cambiar (Groq: el modelo). */
  extraModal?: React.ReactNode
  children?: React.ReactNode
}

/**
 * La clave de un servicio: sin campo en la tarjeta. Agregar / Cambiar abren una ventana con el campo
 * (la clave nunca se vuelve a mostrar), Comprobar prueba la guardada y Eliminar pide confirmación
 * (2026-12-24: el user no quería los campos con «dejar vacío para conservar» ni escribir BORRAR).
 */
function GestionClave(p: PropsGestionClave) {
  const [ventana, setVentana] = React.useState<'clave' | 'eliminar' | null>(null)
  const [clave, setClave] = React.useState('')
  const tiene = Boolean(p.info?.tiene_clave)
  const cerrar = () => {
    setVentana(null)
    setClave('')
  }
  const guardar = () => {
    const v = clave.trim()
    if (v) p.onGuardar(v, cerrar)
  }
  const titulo = `${tiene ? 'Cambiar' : 'Agregar'} la ${p.nombre} de ${p.servicio}`
  return (
    <div className="space-y-2.5 border-t border-line-2 pt-3">
      <div>
        <p className="text-xs font-semibold text-ink-2">{p.etiqueta}</p>
        <p className="text-xs text-ink-3">
          {tiene ? 'Guardada y cifrada en el servidor.' : 'Sin configurar.'}
        </p>
      </div>
      <div className="flex flex-wrap gap-2">
        {tiene ? (
          <>
            <Boton tamano="sm" variante="contorno" onClick={() => setVentana('clave')}>
              <Pencil className="size-3.5" aria-hidden="true" />
              Cambiar
            </Boton>
            <Boton
              tamano="sm"
              variante="contorno"
              disabled={p.probando}
              onClick={() => p.onProbar('')}
            >
              <CheckCircle2 className="size-3.5" aria-hidden="true" />
              Comprobar
            </Boton>
            <Boton tamano="sm" variante="contorno" onClick={() => setVentana('eliminar')}>
              <Trash2 className="size-3.5 text-bad" aria-hidden="true" />
              Eliminar
            </Boton>
          </>
        ) : (
          <Boton tamano="sm" onClick={() => setVentana('clave')}>
            <Plus className="size-3.5" aria-hidden="true" />
            Agregar {p.nombre}
          </Boton>
        )}
      </div>
      {p.children}

      <Modal
        abierto={ventana === 'clave'}
        onCerrar={cerrar}
        titulo={titulo}
        descripcion="Se comprueba contra el servicio antes de guardarse y queda cifrada en el servidor; no se vuelve a mostrar."
        pie={
          <>
            <Boton variante="contorno" onClick={cerrar} disabled={p.guardando}>
              Cancelar
            </Boton>
            <Boton
              variante="contorno"
              disabled={!clave.trim() || p.probando}
              onClick={() => p.onProbar(clave.trim())}
            >
              <CheckCircle2 className="size-4" aria-hidden="true" />
              Comprobar
            </Boton>
            <Boton disabled={!clave.trim() || p.guardando} onClick={guardar}>
              {p.guardando ? 'Guardando…' : 'Guardar'}
            </Boton>
          </>
        }
      >
        <form
          onSubmit={(e) => {
            e.preventDefault()
            guardar()
          }}
          className="space-y-3"
        >
          <div>
            <label htmlFor={p.id} className="mb-1 block text-xs font-semibold text-ink-2">
              {p.etiqueta}
            </label>
            <input
              id={p.id}
              type="password"
              autoComplete="new-password"
              autoFocus
              value={clave}
              onChange={(e) => setClave(e.target.value)}
              placeholder={p.marcador}
              className={claseCampo}
            />
          </div>
          {p.extraModal}
        </form>
      </Modal>

      <Confirmar
        abierto={ventana === 'eliminar'}
        onCerrar={cerrar}
        onConfirmar={() => p.onEliminar(cerrar)}
        titulo={`Eliminar la ${p.nombre} de ${p.servicio}`}
        mensaje={`Se borra la ${p.nombre} guardada. ${p.aviso}`}
        textoConfirmar="Eliminar"
        peligro
        ocupado={p.guardando}
      />
    </div>
  )
}

const formatoTokens = new Intl.NumberFormat('es-EC')

/**
 * El modelo se elige de los que la cuenta de Groq tiene de verdad (GET /openai/v1/models): los
 * nombres cambian y Groq retira los viejos, así que escribirlo a mano era pedir un error que solo
 * aparecía en la primera consulta. Si Groq no contesta, queda un campo de texto de reserva.
 */
function SelectorModeloGroq({
  abierto,
  valor,
  onCambiar,
  servicio = 'Groq',
  idCampo = 'modelo-groq',
  claveConsulta = ['groq-modelos'],
  listar = () => listarModelosGroq(),
}: {
  abierto: boolean
  valor: string
  onCambiar: (v: string) => void
  /** Proveedor de la IA (Groq, OpenCode…): sale en los textos. */
  servicio?: string
  idCampo?: string
  claveConsulta?: readonly unknown[]
  listar?: () => Promise<ModelosGroqRespuesta>
}) {
  const consulta = useQuery({
    queryKey: claveConsulta,
    queryFn: listar,
    enabled: abierto,
    staleTime: 5 * 60_000,
    retry: false,
  })
  const datos = consulta.data
  const modelos = datos?.ok ? datos.modelos : []
  const actual = datos?.actual ?? ''

  if (consulta.isPending) {
    return (
      <p className="flex items-center gap-2 text-sm text-ink-2">
        <Loader2 className="size-4 animate-spin" aria-hidden="true" />
        Consultando los modelos de tu cuenta en {servicio}…
      </p>
    )
  }

  if (!modelos.length) {
    const motivo =
      consulta.error instanceof ErrorApi
        ? consulta.error.mensaje
        : datos?.msg || 'No se pudo consultar la lista de modelos.'
    return (
      <div className="space-y-2">
        <p className="text-xs text-warn">{motivo} Puedes escribir el nombre a mano o reintentar.</p>
        <label htmlFor={idCampo} className="mb-1 block text-xs font-semibold text-ink-2">
          Modelo
        </label>
        <div className="flex gap-2">
          <input
            id={idCampo}
            type="text"
            value={valor}
            onChange={(e) => onCambiar(e.target.value)}
            placeholder="nombre del modelo"
            className={`${claseCampo} font-mono text-xs placeholder:font-sans`}
          />
          <Boton type="button" variante="contorno" onClick={() => void consulta.refetch()}>
            <RefreshCw className="size-4" aria-hidden="true" />
            Reintentar
          </Boton>
        </div>
      </div>
    )
  }

  const retirado = actual && !modelos.some((m) => m.id === actual)
  return (
    <div className="space-y-2">
      <label htmlFor={idCampo} className="block text-xs font-semibold text-ink-2">
        Modelo ({modelos.length} disponibles en tu cuenta)
      </label>
      <div className="flex gap-2">
        <select
          id={idCampo}
          value={valor}
          onChange={(e) => onCambiar(e.target.value)}
          className={`${claseCampo} font-mono text-xs`}
        >
          {!valor && <option value="">(elige uno)</option>}
          {retirado && valor === actual && <option value={actual}>{actual} (ya no está)</option>}
          {modelos.map((m) => (
            <option key={m.id} value={m.id}>
              {m.id}
              {m.dueno ? ` — ${m.dueno}` : ''}
              {m.contexto ? ` · ${formatoTokens.format(m.contexto)} tokens` : ''}
            </option>
          ))}
        </select>
        <Boton
          type="button"
          variante="contorno"
          aria-label={`Volver a pedir la lista a ${servicio}`}
          title={`Volver a pedir la lista a ${servicio}`}
          disabled={consulta.isFetching}
          onClick={() => void consulta.refetch()}
        >
          <RefreshCw className={`size-4 ${consulta.isFetching ? 'animate-spin' : ''}`} aria-hidden="true" />
        </Boton>
      </div>
      {retirado ? (
        <p className="text-xs text-warn">
          El modelo guardado («{actual}») ya no está en tu cuenta: elige otro.
        </p>
      ) : (
        <p className="text-xs text-ink-3">
          Sale de tu cuenta de {servicio} ahora mismo; solo aparecen los modelos de chat.
        </p>
      )}
    </div>
  )
}

/** El modelo de Groq se ve, se comprueba y se cambia aparte, sin tocar la clave. */
function ModeloGroq({
  actual,
  estado,
  guardando,
  probando,
  onGuardar,
  onProbar,
  servicio = 'Groq',
  selector,
}: {
  actual: string
  estado?: ModeloEstadoGroq | null
  guardando: boolean
  probando: boolean
  onGuardar: (modelo: string, listo: () => void) => void
  onProbar: () => void
  servicio?: string
  /** Props del selector para otro proveedor (por defecto, la lista de Groq). */
  selector?: { idCampo: string; claveConsulta: readonly unknown[]; listar: () => Promise<ModelosGroqRespuesta> }
}) {
  const [abierto, setAbierto] = React.useState(false)
  const [valor, setValor] = React.useState(actual)
  const guardar = () => {
    const v = valor.trim()
    if (v) onGuardar(v, () => setAbierto(false))
  }
  return (
    <div className="space-y-2 text-xs text-ink-2">
      <div className="flex flex-wrap items-center gap-2">
        <span>
          Modelo:{' '}
          <code className="font-mono text-ink">{actual || 'sin elegir'}</code>
        </span>
        <ChipEstadoModelo estado={estado} />
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <Boton
          tamano="sm"
          variante={actual ? 'fantasma' : 'primario'}
          onClick={() => {
            setValor(actual)
            setAbierto(true)
          }}
        >
          <Pencil className="size-3.5" aria-hidden="true" />
          {actual ? 'Cambiar modelo' : 'Elegir modelo'}
        </Boton>
        {actual && (
          <Boton tamano="sm" variante="contorno" disabled={probando} onClick={onProbar}>
            {probando ? (
              <Loader2 className="size-3.5 animate-spin" aria-hidden="true" />
            ) : (
              <CheckCircle2 className="size-3.5" aria-hidden="true" />
            )}
            Comprobar modelo
          </Boton>
        )}
      </div>
      <Modal
        abierto={abierto}
        onCerrar={() => setAbierto(false)}
        titulo={`Modelo de ${servicio}`}
        descripcion="El que usa el análisis con IA. Se elige entre los modelos de chat de tu cuenta."
        tamano="lg"
        pie={
          <>
            <Boton variante="contorno" onClick={() => setAbierto(false)} disabled={guardando}>
              Cancelar
            </Boton>
            <Boton disabled={!valor.trim() || valor.trim() === actual || guardando} onClick={guardar}>
              {guardando ? 'Guardando…' : 'Guardar'}
            </Boton>
          </>
        }
      >
        <form
          onSubmit={(e) => {
            e.preventDefault()
            guardar()
          }}
        >
          <SelectorModeloGroq abierto={abierto} valor={valor} onCambiar={setValor} servicio={servicio} {...selector} />
        </form>
      </Modal>
    </div>
  )
}

type AvisoIa = { titulo: string; mensaje: string; tono: TonoAviso }

const TITULO_RANURA: Record<RanuraIa, string> = {
  principal: 'IA principal',
  respaldo: 'IA de respaldo',
}

function horaCorta(iso: string | null): string {
  if (!iso) return ''
  const d = new Date(iso)
  return Number.isNaN(d.getTime())
    ? ''
    : d.toLocaleTimeString('es-EC', { hour: '2-digit', minute: '2-digit', hour12: false })
}

/** Ventana para elegir (o cambiar) el proveedor de una ranura; con «Otro», su URL base. */
function VentanaProveedorIa({
  abierto,
  ranura,
  info,
  proveedores,
  guardando,
  onCerrar,
  onGuardar,
}: {
  abierto: boolean
  ranura: RanuraIa
  info: IaRanuraEstado
  proveedores: IaProveedor[]
  guardando: boolean
  onCerrar: () => void
  onGuardar: (proveedor: string, url: string) => void
}) {
  const [prov, setProv] = React.useState(info.proveedor || proveedores[0]?.id || '')
  const [url, setUrl] = React.useState(info.url)
  React.useEffect(() => {
    if (abierto) {
      setProv(info.proveedor || proveedores[0]?.id || '')
      setUrl(info.url)
    }
  }, [abierto, info.proveedor, info.url, proveedores])
  const elegido = proveedores.find((p) => p.id === prov)
  const cambia = Boolean(info.proveedor) && (prov !== info.proveedor || (elegido?.url_libre && url.trim() !== info.url))
  const valido = Boolean(elegido) && (!elegido?.url_libre || /^https:\/\/\S+$/.test(url.trim()))
  const idSel = `proveedor-ia-${ranura}`
  const idUrl = `url-ia-${ranura}`
  return (
    <Modal
      abierto={abierto}
      onCerrar={onCerrar}
      titulo={`Proveedor de la ${TITULO_RANURA[ranura].toLowerCase()}`}
      descripcion="Cualquier servicio con la API de OpenAI. La clave y el modelo se eligen después."
      pie={
        <>
          <Boton variante="contorno" onClick={onCerrar} disabled={guardando}>
            Cancelar
          </Boton>
          <Boton disabled={!valido || guardando} onClick={() => onGuardar(prov, url.trim())}>
            {guardando ? 'Guardando…' : 'Guardar'}
          </Boton>
        </>
      }
    >
      <form
        className="space-y-3"
        onSubmit={(e) => {
          e.preventDefault()
          if (valido) onGuardar(prov, url.trim())
        }}
      >
        <div>
          <label htmlFor={idSel} className="mb-1 block text-xs font-semibold text-ink-2">
            Proveedor
          </label>
          <select id={idSel} value={prov} onChange={(e) => setProv(e.target.value)} className={claseCampo}>
            {proveedores.map((p) => (
              <option key={p.id} value={p.id}>
                {p.nombre}
              </option>
            ))}
          </select>
        </div>
        {elegido?.url_libre && (
          <div>
            <label htmlFor={idUrl} className="mb-1 block text-xs font-semibold text-ink-2">
              URL base (https://…/v1)
            </label>
            <input
              id={idUrl}
              type="url"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="https://ia.example.net/v1"
              className={`${claseCampo} font-mono text-xs placeholder:font-sans`}
            />
          </div>
        )}
        {elegido?.aviso && <p className="text-xs text-ink-2">{elegido.aviso}</p>}
        {cambia && (
          <p className="text-xs text-warn">
            Al cambiar de proveedor se borran la clave y el modelo de esta IA: la clave de un proveedor
            no vale en otro.
          </p>
        )}
      </form>
    </Modal>
  )
}

/** Ventana del tope diario de consultas de una ranura. */
function VentanaTopeIa({
  abierto,
  ranura,
  actual,
  guardando,
  onCerrar,
  onGuardar,
}: {
  abierto: boolean
  ranura: RanuraIa
  actual: number
  guardando: boolean
  onCerrar: () => void
  onGuardar: (cuota: number) => void
}) {
  const [valor, setValor] = React.useState(String(actual))
  React.useEffect(() => {
    if (abierto) setValor(String(actual))
  }, [abierto, actual])
  const n = Number(valor)
  const valido = Number.isInteger(n) && n >= 1 && n <= 5000
  const id = `tope-ia-${ranura}`
  return (
    <Modal
      abierto={abierto}
      onCerrar={onCerrar}
      titulo={`Tope diario de la ${TITULO_RANURA[ranura].toLowerCase()}`}
      descripcion="Consultas al día como mucho, para no vaciar la cuenta del proveedor. Se reinicia a medianoche."
      pie={
        <>
          <Boton variante="contorno" onClick={onCerrar} disabled={guardando}>
            Cancelar
          </Boton>
          <Boton disabled={!valido || n === actual || guardando} onClick={() => onGuardar(n)}>
            {guardando ? 'Guardando…' : 'Guardar'}
          </Boton>
        </>
      }
    >
      <form
        onSubmit={(e) => {
          e.preventDefault()
          if (valido && n !== actual) onGuardar(n)
        }}
      >
        <label htmlFor={id} className="mb-1 block text-xs font-semibold text-ink-2">
          Consultas al día (1 a 5000)
        </label>
        <input
          id={id}
          type="number"
          min={1}
          max={5000}
          value={valor}
          onChange={(e) => setValor(e.target.value)}
          className={claseCampo}
        />
      </form>
    </Modal>
  )
}

/** Una ranura de la IA (principal o respaldo): proveedor, clave, modelo y tope diario. */
function BloqueRanuraIa({
  ranura,
  info,
  proveedores,
  onAviso,
  recargar,
}: {
  ranura: RanuraIa
  info: IaRanuraEstado
  proveedores: IaProveedor[]
  onAviso: (a: AvisoIa) => void
  recargar: () => void
}) {
  const queryClient = useQueryClient()
  const [ventana, setVentana] = React.useState<'proveedor' | 'tope' | 'quitar' | null>(null)
  const prov = proveedores.find((p) => p.id === info.proveedor)
  const sinRespaldo = ranura === 'respaldo' && !info.proveedor
  const nombre = info.nombre || prov?.nombre || 'la IA'
  const claveModelos = ['ia-modelos', ranura, info.proveedor, info.url] as const

  const mutGuardar = useMutation({
    mutationFn: (datos: GuardarIaDatos) => guardarIa(ranura, datos),
    onSuccess: (res) => {
      recargar()
      void queryClient.invalidateQueries({ queryKey: ['ia-modelos', ranura] })
      onAviso({ titulo: `${TITULO_RANURA[ranura]} actualizada`, mensaje: res.mensaje || 'Guardado.', tono: 'ok' })
    },
    onError: (err) => {
      onAviso({
        titulo: `No se guardó la ${TITULO_RANURA[ranura].toLowerCase()}`,
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al guardar la IA.',
        tono: 'bad',
      })
    },
  })

  const mutProbarClave = useMutation({
    mutationFn: (clave: string) =>
      listarModelosIa(ranura, clave ? { proveedor: info.proveedor, url: info.url, clave } : {}),
    onSuccess: (res, clave) => {
      const origen = clave ? 'la clave pegada (aún sin guardar)' : 'la clave guardada'
      onAviso({
        titulo: res.ok ? 'Comprobación: Válida' : 'Comprobación: No es válida',
        mensaje: `Se comprobó ${origen}: ${res.msg}`,
        tono: res.ok ? 'ok' : 'bad',
      })
    },
    onError: (err) => {
      onAviso({
        titulo: 'No se pudo comprobar la clave',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al comprobar la clave.',
        tono: 'bad',
      })
    },
  })

  const mutProbarModelo = useMutation({
    mutationFn: () => comprobarModeloIa(ranura),
    onSuccess: (res) => {
      recargar()
      onAviso({
        titulo: res.ok ? 'Modelo operativo' : 'El modelo no responde',
        mensaje: res.msg || (res.ok ? `El modelo responde en ${res.ms} ms.` : 'El modelo no respondió.'),
        tono: res.ok ? 'ok' : 'bad',
      })
    },
    onError: (err) => {
      onAviso({
        titulo: 'No se pudo comprobar el modelo',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al comprobar el modelo.',
        tono: 'bad',
      })
    },
  })

  const cerrar = () => setVentana(null)
  const pausa = horaCorta(info.pausa_hasta)
  const idBloque = `ia-${ranura}`

  return (
    <section aria-labelledby={`${idBloque}-titulo`} className="space-y-2.5 rounded-[10px] border border-line-2 p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h4 id={`${idBloque}-titulo`} className="text-sm font-semibold text-ink">
          {ranura === 'principal' ? 'Principal' : 'Respaldo (opcional)'}
        </h4>
        {sinRespaldo ? (
          <Chip variante="muted">sin respaldo</Chip>
        ) : (
          <Chip variante={info.tiene_clave && info.modelo ? 'ok' : 'warn'}>{nombre}</Chip>
        )}
      </div>

      {sinRespaldo ? (
        <div className="space-y-2 text-xs text-ink-2">
          <p>
            Entra sola cuando la principal responde que se agotó su límite (HTTP 429) o se queda sin
            cupo del día, y deja de usarse cuando la principal vuelve.
          </p>
          <Boton tamano="sm" onClick={() => setVentana('proveedor')}>
            <Plus className="size-3.5" aria-hidden="true" />
            Añadir respaldo
          </Boton>
        </div>
      ) : (
        <>
          <div className="space-y-1.5 text-xs text-ink-2">
            {info.url && (
              <p>
                URL: <code className="break-all font-mono text-ink">{info.url}</code>
              </p>
            )}
            {prov?.aviso && <p>{prov.aviso}</p>}
            {(prov?.consola || prov?.claves) && (
              <p className="flex flex-wrap items-center gap-1.5">
                {prov?.consola && <EnlaceServicio href={prov.consola}>Consola de {nombre}</EnlaceServicio>}
                {prov?.claves && prov.claves !== prov.consola && (
                  <EnlaceServicio href={prov.claves}>Claves de API</EnlaceServicio>
                )}
              </p>
            )}
            <div className="flex flex-wrap gap-2 pt-1">
              <Boton tamano="sm" variante="contorno" onClick={() => setVentana('proveedor')}>
                <Pencil className="size-3.5" aria-hidden="true" />
                Cambiar proveedor
              </Boton>
              {ranura === 'respaldo' && (
                <Boton tamano="sm" variante="contorno" onClick={() => setVentana('quitar')}>
                  <Trash2 className="size-3.5 text-bad" aria-hidden="true" />
                  Quitar respaldo
                </Boton>
              )}
            </div>
          </div>

          <GestionClave
            id={`clave-ia-${ranura}`}
            etiqueta={`Clave de ${nombre}`}
            nombre="clave"
            servicio={nombre}
            marcador={info.proveedor === 'groq' ? 'pega tu clave de Groq (gsk_…)' : `pega tu clave de ${nombre}`}
            info={info}
            guardando={mutGuardar.isPending}
            probando={mutProbarClave.isPending}
            aviso={
              ranura === 'principal'
                ? 'La IA principal deja de responder y el modelo elegido se borra.'
                : 'El respaldo deja de responder y el modelo elegido se borra.'
            }
            onGuardar={(clave, listo) =>
              mutGuardar.mutate({ proveedor: info.proveedor, clave }, { onSuccess: listo })
            }
            onEliminar={(listo) =>
              mutGuardar.mutate({ proveedor: info.proveedor, clave: 'BORRAR' }, { onSuccess: listo })
            }
            onProbar={(clave) => mutProbarClave.mutate(clave)}
          >
            {info.tiene_clave && (
              <ModeloGroq
                actual={info.modelo}
                estado={info.modelo_estado}
                guardando={mutGuardar.isPending}
                probando={mutProbarModelo.isPending}
                servicio={nombre}
                selector={{
                  idCampo: `modelo-ia-${ranura}`,
                  claveConsulta: claveModelos,
                  listar: () => listarModelosIa(ranura),
                }}
                onGuardar={(modelo, listo) =>
                  mutGuardar.mutate({ proveedor: info.proveedor, modelo }, { onSuccess: listo })
                }
                onProbar={() => mutProbarModelo.mutate()}
              />
            )}
          </GestionClave>

          <div className="flex flex-wrap items-center gap-2 border-t border-line-2 pt-2.5 text-xs text-ink-2">
            <span>
              <strong className="font-semibold text-ink">{info.gastadas}</strong> de {info.cuota} consultas hoy
            </span>
            {pausa && <Chip variante="warn">En pausa hasta las {pausa}</Chip>}
            <Boton tamano="sm" variante="fantasma" onClick={() => setVentana('tope')}>
              <Pencil className="size-3.5" aria-hidden="true" />
              Tope diario
            </Boton>
          </div>
        </>
      )}

      <VentanaProveedorIa
        abierto={ventana === 'proveedor'}
        ranura={ranura}
        info={info}
        proveedores={proveedores}
        guardando={mutGuardar.isPending}
        onCerrar={cerrar}
        onGuardar={(proveedor, url) =>
          mutGuardar.mutate({ proveedor, ...(url ? { url } : {}) }, { onSuccess: cerrar })
        }
      />
      <VentanaTopeIa
        abierto={ventana === 'tope'}
        ranura={ranura}
        actual={info.cuota}
        guardando={mutGuardar.isPending}
        onCerrar={cerrar}
        onGuardar={(cuota) => mutGuardar.mutate({ proveedor: info.proveedor, cuota }, { onSuccess: cerrar })}
      />
      <Confirmar
        abierto={ventana === 'quitar'}
        onCerrar={cerrar}
        onConfirmar={() => mutGuardar.mutate({ proveedor: '' }, { onSuccess: cerrar })}
        titulo="Quitar la IA de respaldo"
        mensaje="Se borran su proveedor, su clave y su modelo. Cuando la principal se quede sin cupo, la IA no responderá hasta que vuelva."
        textoConfirmar="Quitar"
        peligro
        ocupado={mutGuardar.isPending}
      />
    </section>
  )
}

/** Tarjeta «IA»: proveedor principal y de respaldo (el user, 2026-12-26). */
function TarjetaIa({
  ia,
  onAviso,
  recargar,
}: {
  ia: IaAjustes
  onAviso: (a: AvisoIa) => void
  recargar: () => void
}) {
  return (
    <Tarjeta id="feed-groq" className="flex flex-col">
      <TarjetaCabecera>
        <div>
          <TarjetaTitulo>IA</TarjetaTitulo>
          <p className="text-xs text-ink-2">Análisis con IA (opcional)</p>
        </div>
        <Chip variante={ia.principal.tiene_clave && ia.principal.modelo ? 'ok' : 'warn'}>
          {ia.principal.tiene_clave && ia.principal.modelo ? ia.principal.nombre : 'sin configurar'}
        </Chip>
      </TarjetaCabecera>
      <TarjetaCuerpo className="flex flex-1 flex-col gap-3">
        <p className="text-xs text-ink-2">
          Explica la evidencia en lenguaje llano, señala falsos positivos y revisa dominios. La IA solo
          recomienda: nunca bloquea por su cuenta (salvo «Bloqueados por la IA» del DNS, si lo activas).
        </p>
        <BloqueRanuraIa
          ranura="principal"
          info={ia.principal}
          proveedores={ia.proveedores}
          onAviso={onAviso}
          recargar={recargar}
        />
        <BloqueRanuraIa
          ranura="respaldo"
          info={ia.respaldo}
          proveedores={ia.proveedores}
          onAviso={onAviso}
          recargar={recargar}
        />
      </TarjetaCuerpo>
    </Tarjeta>
  )
}

/** Sub-ruta `/ajustes/feeds`: claves cifradas (nunca mostradas), comprobación y estado/sondeo de feeds. */
export function AjusteFeeds() {
  const { puede } = useSesion()
  const queryClient = useQueryClient()
  const permitido = puede('ajustes.feeds')

  const [sondeoReciente, setSondeoReciente] = React.useState(false)
  const consulta = useFeeds(permitido, sondeoReciente)

  const [reportarAidb, setReportarAidb] = React.useState(false)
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
    mutationFn: (clave: string) => guardarClaveAbuseCh(clave),
    onSuccess: (res) => {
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
    mutationFn: (clave: string) => guardarClaveAidb(clave),
    onSuccess: (res) => {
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
    mutationFn: ({ clave, modelo }: { clave: string; modelo: string }) => guardarClaveGroq(clave, modelo),
    onSuccess: (res) => {
      recargar()
      void queryClient.invalidateQueries({ queryKey: ['groq-modelos'] })   // otra clave, otra lista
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

  const mutProbarModelo = useMutation({
    mutationFn: () => comprobarModeloGroq(),
    onSuccess: (res) => {
      recargar()
      setAviso({
        titulo: res.ok ? 'Modelo operativo' : 'El modelo no responde',
        mensaje:
          res.msg ||
          (res.ok
            ? `El modelo responde en ${res.ms} ms.`
            : 'El modelo no respondió correctamente.'),
        tono: res.ok ? 'ok' : 'bad',
      })
    },
    onError: (err) => {
      setAviso({
        titulo: 'No se pudo comprobar el modelo',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al comprobar el modelo de Groq.',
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
        descripcion="Cada clave se comprueba contra su servicio antes de guardarse, queda cifrada en el servidor y nunca se vuelve a mostrar. Se agrega, cambia o elimina con sus botones; «Comprobar» prueba la guardada."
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
                    <li>Crea la <strong className="text-ink">Auth-Key</strong> en el apartado Optional y agrégala abajo.</li>
                  </ol>
                </div>

                <GestionClave
                  id="clave-abusech"
                  etiqueta="Auth-Key de abuse.ch"
                  nombre="Auth-Key"
                  servicio="abuse.ch"
                  marcador="pega tu Auth-Key"
                  info={datos?.abusech}
                  guardando={mutAbuseCh.isPending}
                  probando={mutProbar.isPending}
                  aviso="URLhaus, ThreatFox y ThreatFox C2 quedarán «sin-clave»."
                  onGuardar={(clave, listo) => mutAbuseCh.mutate(clave, { onSuccess: listo })}
                  onEliminar={(listo) => mutAbuseCh.mutate('BORRAR', { onSuccess: listo })}
                  onProbar={(clave) => mutProbar.mutate({ servicio: 'abusech', clave })}
                />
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

                <div className="space-y-3">
                  <GestionClave
                    id="clave-aidb"
                    etiqueta="Clave de AbuseIPDB"
                    nombre="clave"
                    servicio="AbuseIPDB"
                    marcador="pega tu clave de AbuseIPDB"
                    info={datos?.aidb}
                    guardando={mutAidb.isPending}
                    probando={mutProbar.isPending}
                    aviso="La fuente abuseipdb quedará «sin-clave» y Consultar IP dejará de funcionar."
                    onGuardar={(clave, listo) => mutAidb.mutate(clave, { onSuccess: listo })}
                    onEliminar={(listo) => mutAidb.mutate('BORRAR', { onSuccess: listo })}
                    onProbar={(clave) => mutProbar.mutate({ servicio: 'aidb', clave })}
                  />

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

            {datos?.ia ? (
              <TarjetaIa ia={datos.ia} onAviso={setAviso} recargar={recargar} />
            ) : (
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

                  <GestionClave
                    id="clave-groq"
                    etiqueta="Clave de Groq"
                    nombre="clave"
                    servicio="Groq"
                    marcador="pega tu clave de Groq (gsk_…)"
                    info={datos?.groq}
                    guardando={mutGroq.isPending}
                    probando={mutProbar.isPending}
                    aviso="El análisis con IA se apaga y el modelo elegido se borra."
                    onGuardar={(clave, listo) =>
                      mutGroq.mutate({ clave, modelo: modeloGroq.trim() }, { onSuccess: listo })
                    }
                    onEliminar={(listo) =>
                      mutGroq.mutate({ clave: 'BORRAR', modelo: '' }, { onSuccess: listo })
                    }
                    onProbar={(clave) => mutProbar.mutate({ servicio: 'groq', clave })}
                  >
                    {datos?.groq.tiene_clave && (
                      <ModeloGroq
                        actual={datos.groq.modelo}
                        estado={datos.groq.modelo_estado}
                        guardando={mutGroq.isPending}
                        probando={mutProbarModelo.isPending}
                        onGuardar={(modelo, listo) => {
                          setModeloGroq(modelo)
                          mutGroq.mutate({ clave: '', modelo }, { onSuccess: listo })
                        }}
                        onProbar={() => mutProbarModelo.mutate()}
                      />
                    )}
                  </GestionClave>
                </TarjetaCuerpo>
              </Tarjeta>
            )}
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
