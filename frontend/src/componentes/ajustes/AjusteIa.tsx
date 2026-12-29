import * as React from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Loader2, Pencil, Sparkles, Star } from 'lucide-react'
import {
  FEEDS_ENLACES,
  comprobarModeloGroq,
  comprobarModeloIa,
  guardarClaveGroq,
  guardarIa,
  listarModelosIa,
  preferidaIa,
  probarClaveFeed,
  repartoIa,
  useFeeds,
  type GuardarIaDatos,
  type IaAjustes,
  type IaFicha,
  type IaProveedor,
  type IdIa,
} from '../../api/ajustes'
import { ErrorApi } from '../../api/cliente'
import { useSesion } from '../../contexto/SesionContexto'
import { Aviso, type TonoAviso } from '../ui/Aviso'
import { Boton } from '../ui/Boton'
import { Chip, type VarianteChip } from '../ui/Chip'
import { Modal } from '../ui/Modal'
import { Tarjeta, TarjetaCabecera, TarjetaCuerpo, TarjetaTitulo } from '../ui/Tarjeta'
import { ChipEstadoClave, EnlaceServicio, GestionClave, ModeloGroq, claseCampo } from './AjusteFeeds'
import { CabeceraAjuste, SinPermisoAjuste } from './CabeceraAjuste'
import { IaDns } from './IaDns'

// Apartado propio de Ajustes para la IA (el user, 2026-12-26: «saquemos a ajustes un apartado solo»).
// Antes era la tarjeta «IA» de Feeds y reputación; la API sigue siendo la misma (GET /api/v1/ajustes/feeds).

type AvisoIa = { titulo: string; mensaje: string; tono: TonoAviso }

function horaCorta(iso: string | null): string {
  if (!iso) return ''
  const d = new Date(iso)
  return Number.isNaN(d.getTime())
    ? ''
    : d.toLocaleTimeString('es-EC', { hour: '2-digit', minute: '2-digit', hour12: false })
}

/** Lo mismo que valida el servidor (ia_proveedores.validar_url): https a cualquier sitio, o http solo
 * hacia la IP privada de una máquina de la red (un Ollama: issue #14), nunca un nombre ni 127.0.0.1. */
function urlIaValida(texto: string): boolean {
  const url = texto.trim()
  if (/^https:\/\/[^\s/@]\S*$/i.test(url)) return true
  const m = /^http:\/\/(\[[0-9a-f:]+\]|\d{1,3}(?:\.\d{1,3}){3})(?::\d{1,5})?(?:\/\S*)?$/i.exec(url)
  if (!m || /[?#]/.test(url)) return false
  const host = m[1].toLowerCase()
  if (host.startsWith('[')) return /^\[f[cd][0-9a-f]{0,2}:/.test(host)
  const o = host.split('.').map(Number)
  if (o.some((x, k) => x > 255 || (host.split('.')[k].length > 1 && host.split('.')[k].startsWith('0')))) return false
  return o[0] === 10 || (o[0] === 172 && o[1] >= 16 && o[1] <= 31) || (o[0] === 192 && o[1] === 168)
}

/** Ventana del tope diario de consultas de una IA. */
function VentanaTopeIa({
  abierto,
  id,
  nombre,
  actual,
  guardando,
  onCerrar,
  onGuardar,
}: {
  abierto: boolean
  id: IdIa
  nombre: string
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
  const idCampo = `tope-ia-${id}`
  return (
    <Modal
      abierto={abierto}
      onCerrar={onCerrar}
      titulo={`Tope diario de ${nombre}`}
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
        <label htmlFor={idCampo} className="mb-1 block text-xs font-semibold text-ink-2">
          Consultas al día (1 a 5000)
        </label>
        <input
          id={idCampo}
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

const VARIANTE_USO: Record<string, VarianteChip> = { aprobado: 'ok', condicionado: 'warn', pendiente: 'warn', prohibido: 'bad' }

/** Qué permite el proveedor y qué hace con los datos (issue #32). Informa siempre; en comercial, dice además por qué está bloqueada. */
function CondicionesIa({ licencia }: { licencia: NonNullable<IaFicha['licencia']> }) {
  const datos = [
    ['Uso comercial', licencia.uso_comercial],
    ['Entrena con los datos', licencia.entrenamiento],
    ['Conservación', licencia.conservacion],
    ['Ubicación', licencia.ubicacion],
  ].filter(([, valor]) => valor)
  return (
    <>
      {!licencia.permitida && (
        <p className="text-xs font-semibold text-bad">
          Sin aprobar en la edición comercial: no recibe consultas. Clave para autorizarla en el servidor:{' '}
          <code className="break-all font-mono font-normal text-ink">{licencia.clave}</code>
        </p>
      )}
      <details className="text-xs text-ink-2">
        <summary className="cursor-pointer select-none">
          Condiciones y privacidad{' '}
          <Chip variante={VARIANTE_USO[licencia.estado] ?? 'muted'}>uso comercial: {licencia.estado}</Chip>
        </summary>
        <p className="mt-2">{licencia.motivo}</p>
        <dl className="mt-1.5 grid gap-1">
          {datos.map(([nombre, valor]) => (
            <div key={nombre}>
              <dt className="inline font-semibold">{nombre}: </dt>
              <dd className="inline">{valor}</dd>
            </div>
          ))}
        </dl>
        {licencia.condiciones && (
          <p className="mt-1.5">
            <EnlaceServicio href={licencia.condiciones}>Condiciones oficiales</EnlaceServicio>
          </p>
        )}
      </details>
    </>
  )
}

/** Por qué una IA no está recibiendo consultas (o «» si está en el reparto). «Falta la clave» ya lo
 * dice la línea de la clave, junto al botón «Agregar clave». */
function motivoFuera(info: IaFicha, urlLibre: boolean): string {
  if (urlLibre && !info.url) return 'Falta la URL'
  if (!info.tiene_clave) return ''
  if (!info.modelo) return 'Falta elegir el modelo'
  if (!info.activa) return 'Apagada'
  return ''
}

/**
 * Ficha de una IA (el user, 2026-12-26: «todas las IAs deben poderse usar»). Desde el primer momento,
 * sin pasos previos: la URL (Ollama/Otro), «Agregar clave», luego «Elegir modelo», y el interruptor
 * «En el reparto», que puede estar encendido en todas a la vez.
 */
function FichaIa({
  info,
  prov,
  posicion,
  onAviso,
  recargar,
}: {
  info: IaFicha
  prov?: IaProveedor
  /** Puesto en el orden actual del reparto (1 = la siguiente consulta), o 0 si no entra. */
  posicion: number
  onAviso: (a: AvisoIa) => void
  recargar: () => void
}) {
  const queryClient = useQueryClient()
  const [ventana, setVentana] = React.useState<'tope' | null>(null)
  const [url, setUrl] = React.useState(info.url)
  React.useEffect(() => setUrl(info.url), [info.url])
  const id = info.id
  const nombre = info.nombre || prov?.nombre || id
  const urlLibre = Boolean(prov?.url_libre)
  const urlNueva = urlLibre && url.trim() !== info.url && urlIaValida(url)
  const claveModelos = ['ia-modelos', id, info.url] as const
  const motivo = motivoFuera(info, urlLibre)

  const avisoError = (titulo: string) => (err: unknown) =>
    onAviso({ titulo, mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al guardar la IA.', tono: 'bad' })

  const mutGuardar = useMutation({
    mutationFn: (datos: GuardarIaDatos) => guardarIa(id, datos),
    onSuccess: (res) => {
      recargar()
      void queryClient.invalidateQueries({ queryKey: ['ia-modelos', id] })
      onAviso({ titulo: `${nombre} actualizada`, mensaje: res.mensaje || 'Guardado.', tono: 'ok' })
    },
    onError: avisoError(`No se guardó ${nombre}`),
  })

  const mutReparto = useMutation({
    mutationFn: (activa: boolean) => repartoIa(id, activa),
    onSuccess: (res) => {
      recargar()
      onAviso({ titulo: 'Reparto actualizado', mensaje: res.mensaje || 'Guardado.', tono: 'ok' })
    },
    onError: avisoError(`No se cambió ${nombre} en el reparto`),
  })

  const mutPreferida = useMutation({
    mutationFn: (preferida: boolean) => preferidaIa(id, preferida),
    onSuccess: (res) => {
      recargar()
      onAviso({ titulo: 'Reparto actualizado', mensaje: res.mensaje || 'Guardado.', tono: 'ok' })
    },
    onError: avisoError(`No se cambió la preferencia de ${nombre}`),
  })

  const mutProbarClave = useMutation({
    mutationFn: (clave: string) =>
      listarModelosIa(id, clave ? { ...(urlLibre && url.trim() ? { url: url.trim() } : {}), clave } : {}),
    onSuccess: (res, clave) => {
      const origen = clave ? 'la clave pegada (aún sin guardar)' : 'la clave guardada'
      onAviso({
        titulo: res.ok ? 'Comprobación: Válida' : 'Comprobación: No es válida',
        mensaje: `Se comprobó ${origen}: ${res.msg}`,
        tono: res.ok ? 'ok' : 'bad',
      })
    },
    onError: (err) =>
      onAviso({
        titulo: 'No se pudo comprobar la clave',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al comprobar la clave.',
        tono: 'bad',
      }),
  })

  const mutProbarModelo = useMutation({
    mutationFn: () => comprobarModeloIa(id),
    onSuccess: (res) => {
      recargar()
      onAviso({
        titulo: res.ok ? 'Modelo operativo' : 'El modelo no responde',
        mensaje: res.msg || (res.ok ? `El modelo responde en ${res.ms} ms.` : 'El modelo no respondió.'),
        tono: res.ok ? 'ok' : 'bad',
      })
    },
    onError: (err) =>
      onAviso({
        titulo: 'No se pudo comprobar el modelo',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al comprobar el modelo.',
        tono: 'bad',
      }),
  })

  const pausa = horaCorta(info.pausa_hasta)
  const averia = info.averia ?? null
  const reintento = horaCorta(averia?.hasta ?? null)
  const ocupado = mutGuardar.isPending || mutReparto.isPending || mutPreferida.isPending
  const idUrl = `url-ia-${id}`

  return (
    <li
      data-prueba={`ia-soportada-${id}`}
      aria-label={`Ficha de ${nombre}`}
      className="flex flex-col gap-2.5 rounded-[10px] border border-line-2 bg-surface-2/40 p-3"
    >
      <div className="flex flex-wrap items-center gap-2">
        <strong className="text-sm text-ink">{nombre}</strong>
        {info.en_reparto ? (
          <Chip variante="ok">En el reparto{posicion ? ` · ${posicion}.ª` : ''}</Chip>
        ) : averia ? (
          <Chip variante="bad">Fuera del reparto por error</Chip>
        ) : (
          <Chip variante="muted">Fuera del reparto</Chip>
        )}
        {info.preferida && <Chip variante="ok">Preferida</Chip>}
        {info.decision && <Chip variante="muted">Solo revisa dominios</Chip>}
        {pausa && <Chip variante="warn">En pausa (429) hasta las {pausa}</Chip>}
        <span className="ml-auto flex items-center gap-2 text-xs text-ink-2">
          En el reparto
          <button
            type="button"
            role="switch"
            aria-checked={info.activa}
            aria-label={`En el reparto: ${nombre}`}
            disabled={ocupado}
            onClick={() => mutReparto.mutate(!info.activa)}
            className={`relative inline-flex h-5 w-9 shrink-0 cursor-pointer items-center rounded-full border transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50 disabled:opacity-50 ${
              info.activa ? 'border-brand bg-brand' : 'border-line bg-surface-2'
            }`}
          >
            <span
              aria-hidden="true"
              className={`inline-block size-3.5 rounded-full bg-white shadow transition-transform ${
                info.activa ? 'translate-x-4' : 'translate-x-0.5'
              }`}
            />
          </button>
        </span>
      </div>
      {motivo && <p className="text-xs font-semibold text-warn">{motivo}</p>}
      {averia && (
        <p data-prueba={`ia-averia-${id}`} className="text-xs font-semibold text-bad">
          Fuera del reparto: {averia.motivo || 'error de cuenta o configuración'}
          {reintento ? ` · se reintenta a las ${reintento}` : ''}
        </p>
      )}
      {prov?.aviso && <p className="text-xs text-ink-2">{prov.aviso}</p>}
      {info.licencia && <CondicionesIa licencia={info.licencia} />}
      {(prov?.consola || prov?.claves) && (
        <div className="flex flex-wrap gap-1.5">
          {prov?.consola && <EnlaceServicio href={prov.consola}>Consola</EnlaceServicio>}
          {prov?.claves && prov.claves !== prov.consola && <EnlaceServicio href={prov.claves}>Claves de API</EnlaceServicio>}
        </div>
      )}

      {urlLibre && (
        <form
          className="flex flex-wrap items-end gap-2"
          onSubmit={(e) => {
            e.preventDefault()
            if (urlNueva) mutGuardar.mutate({ url: url.trim() })
          }}
        >
          <div className="min-w-0 flex-1">
            <label htmlFor={idUrl} className="mb-1 block text-xs font-semibold text-ink-2">
              URL de {nombre}
            </label>
            <input
              id={idUrl}
              type="url"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder={id === 'ollama' ? 'http://10.0.0.5:11434/v1' : 'https://ia.example.net/v1'}
              className={`${claseCampo} font-mono text-xs placeholder:font-sans`}
            />
          </div>
          <Boton tamano="sm" variante="contorno" type="submit" disabled={!urlNueva || ocupado}>
            Guardar URL
          </Boton>
          {url.trim() && !urlIaValida(url) && (
            <p className="w-full text-xs text-warn">
              https://… a cualquier sitio, o http:// solo hacia la IP privada de una máquina de tu red.
            </p>
          )}
        </form>
      )}

      <GestionClave
        id={`clave-ia-${id}`}
        etiqueta={`Clave de ${nombre}`}
        nombre="clave"
        servicio={nombre}
        marcador={id === 'groq' ? 'pega tu clave de Groq (gsk_…)' : id === 'ollama' ? 'cualquier palabra (Ollama no la mira)' : `pega tu clave de ${nombre}`}
        info={info}
        textoSinClave="Falta la clave"
        guardando={mutGuardar.isPending}
        probando={mutProbarClave.isPending}
        aviso={`${nombre} sale del reparto y el modelo elegido se borra.`}
        onGuardar={(clave, listo) =>
          mutGuardar.mutate({ clave, ...(urlNueva ? { url: url.trim() } : {}) }, { onSuccess: listo })
        }
        onEliminar={(listo) => mutGuardar.mutate({ clave: 'BORRAR' }, { onSuccess: listo })}
        onProbar={(clave) => mutProbarClave.mutate(clave)}
      >
        {info.tiene_clave ? (
          <ModeloGroq
            actual={info.modelo}
            estado={info.modelo_estado}
            guardando={mutGuardar.isPending}
            probando={mutProbarModelo.isPending}
            servicio={nombre}
            selector={{ idCampo: `modelo-ia-${id}`, claveConsulta: claveModelos, listar: (forzar) => listarModelosIa(id, { probar: true, ...(forzar ? { forzar: true } : {}) }), prueba: true }}
            onGuardar={(modelo, listo) => mutGuardar.mutate({ modelo }, { onSuccess: listo })}
            onProbar={() => mutProbarModelo.mutate()}
          />
        ) : (
          <p className="text-xs text-ink-3">Elegir modelo: se elige en cuanto la clave esté guardada.</p>
        )}
      </GestionClave>

      <div className="mt-auto flex flex-wrap items-center gap-2 border-t border-line-2 pt-2.5 text-xs text-ink-2">
        <span>
          <strong className="font-semibold text-ink">{info.gastadas}</strong> de {info.cuota} consultas hoy
        </span>
        <span>· {info.atendidas} atendidas hoy</span>
        <Boton tamano="sm" variante="fantasma" onClick={() => setVentana('tope')}>
          <Pencil className="size-3.5" aria-hidden="true" />
          Tope diario
        </Boton>
        {prov?.preferible && (
          <Boton tamano="sm" variante="fantasma" disabled={ocupado} onClick={() => mutPreferida.mutate(!info.preferida)}>
            <Star className="size-3.5" aria-hidden="true" />
            {info.preferida ? 'Quitar preferida' : 'Marcar como preferida'}
          </Boton>
        )}
      </div>

      <VentanaTopeIa
        abierto={ventana === 'tope'}
        id={id}
        nombre={nombre}
        actual={info.cuota}
        guardando={mutGuardar.isPending}
        onCerrar={() => setVentana(null)}
        onGuardar={(cuota) => mutGuardar.mutate({ cuota }, { onSuccess: () => setVentana(null) })}
      />
    </li>
  )
}

/** ¿La IA está en pausa por 429 ahora mismo? */
function enPausa(f: IaFicha, ahora: number): boolean {
  if (!f.pausa_hasta) return false
  const t = new Date(f.pausa_hasta).getTime()
  return !Number.isNaN(t) && t > ahora
}

/**
 * La línea de encima de las fichas, según el estado real (el user, 2026-12-27: con tres IAs con clave
 * y modelo, todas fuera por error, decía «agrega la clave de una»).
 */
function textoOrdenIa(ia: IaAjustes): string {
  const ahora = Date.now()
  const enOrden = ia.orden
    .map((x) => ia.ias.find((f) => f.id === x))
    .filter((f): f is IaFicha => Boolean(f))
  if (enOrden.length) {
    const pausadas = enOrden.filter((f) => enPausa(f, ahora))
    if (pausadas.length === enOrden.length) {
      const primera = pausadas
        .map((f) => f.pausa_hasta as string)
        .sort((a, b) => new Date(a).getTime() - new Date(b).getTime())[0]
      return `Todas las IAs del reparto están en pausa por límite (429); la primera se reanuda a las ${horaCorta(primera)}.`
    }
    const orden = `Orden ahora: ${enOrden
      .map((f) => (enPausa(f, ahora) ? `${f.nombre} (en pausa hasta las ${horaCorta(f.pausa_hasta)})` : f.nombre))
      .join(' → ')}`
    return enOrden.every((f) => f.decision)
      ? `${orden}. Solo hay modelos de decisión: revisan dominios; para las fichas, el plan y las denuncias hace falta una IA de chat.`
      : orden
  }
  const averiadas = ia.ias.filter((f) => f.averia && f.util && f.activa)
  if (averiadas.length) {
    return (
      `Ninguna IA puede responder ahora: las que están encendidas quedaron fuera por un error ` +
      `(${averiadas.map((f) => f.nombre).join(', ')}). Mira el motivo en cada ficha; corrígelo y pulsa ` +
      `«Comprobar modelo», o espera el reintento automático.`
    )
  }
  if (ia.ias.some((f) => f.util && !f.activa)) {
    return 'Las IAs configuradas están apagadas: enciende alguna con su interruptor «En el reparto».'
  }
  return 'Ninguna IA en el reparto todavía: agrega la clave de una, elige su modelo y enciéndela.'
}

/** Tarjeta «IAs soportadas»: el sitio donde se configura cada IA y se decide quién entra en el reparto. */
function ReparteIa({
  ia,
  onAviso,
  recargar,
}: {
  ia: IaAjustes
  onAviso: (a: AvisoIa) => void
  recargar: () => void
}) {
  const textoOrden = textoOrdenIa(ia)
  return (
    <Tarjeta id="ia-soportadas" aria-labelledby="ia-soportadas-titulo">
      <TarjetaCabecera>
        <div>
          <TarjetaTitulo id="ia-soportadas-titulo">IAs soportadas</TarjetaTitulo>
          <p className="text-xs text-ink-2">
            El trabajo se reparte entre todas las que estén en el reparto: cada consulta va a la que tenga más cupo
            del día en porcentaje (las preferidas primero y, entre ellas, la de más cupo); si una responde que se agotó su límite (HTTP 429) o
            gasta su tope, la misma consulta pasa a la siguiente. Puedes encenderlas todas a la vez.
          </p>
        </div>
      </TarjetaCabecera>
      <TarjetaCuerpo className="space-y-3">
        <p className="text-xs text-ink-2" data-prueba="ia-orden">
          {textoOrden}
        </p>
        <ul className="grid gap-3 md:grid-cols-2">
          {ia.ias.map((f) => (
            <FichaIa
              key={f.id}
              info={f}
              prov={ia.proveedores.find((p) => p.id === f.id)}
              posicion={ia.orden.indexOf(f.id) + 1}
              onAviso={onAviso}
              recargar={recargar}
            />
          ))}
        </ul>
      </TarjetaCuerpo>
    </Tarjeta>
  )
}

/** Sub-ruta `/ajustes/ia`: reparto entre todas las IAs, cada una con su ficha (clave, modelo, URL, tope). */
export function AjusteIa() {
  const { puede } = useSesion()
  const queryClient = useQueryClient()
  const permitido = puede('ajustes.feeds')
  const verDns = puede('ajustes.dnsids')
  const consulta = useFeeds(permitido, false)
  const [modeloGroq, setModeloGroq] = React.useState('')
  const [aviso, setAviso] = React.useState<AvisoIa | null>(null)

  React.useEffect(() => {
    if (consulta.error) {
      setAviso({
        titulo: 'No se pudo cargar la IA',
        mensaje: consulta.error instanceof ErrorApi ? consulta.error.mensaje : 'Error al consultar la configuración de la IA.',
        tono: 'bad',
      })
    }
  }, [consulta.error])

  const recargar = () => {
    void queryClient.invalidateQueries({ queryKey: ['ajustes-feeds'] })
  }

  // tarjeta Groq de reserva: solo si el panel no devuelve «ia» (un panel anterior a los proveedores)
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

  if (!permitido && !verDns) {
    return <SinPermisoAjuste permiso="ajustes.feeds" />
  }

  const datos = consulta.data

  return (
    <div className="space-y-5">
      <CabeceraAjuste
        titulo="IA"
        icono={Sparkles}
        descripcion="Explica la evidencia en lenguaje llano, señala falsos positivos y revisa dominios. Solo recomienda: nunca bloquea por su cuenta (salvo «Bloqueados por la IA» del DNS, si lo activas). Cada clave se comprueba antes de guardarse, queda cifrada en el servidor y no se vuelve a mostrar."
      />

      {!permitido ? null : consulta.isLoading ? (
        <Tarjeta>
          <TarjetaCuerpo className="flex items-center justify-center gap-2 py-12 text-sm text-ink-2">
            <Loader2 className="size-4 animate-spin" aria-hidden="true" />
            Cargando la IA…
          </TarjetaCuerpo>
        </Tarjeta>
      ) : (
        <div id="ia-ranuras" className="grid items-start gap-4">
          {datos?.ia?.ias ? (
            <ReparteIa ia={datos.ia} onAviso={setAviso} recargar={recargar} />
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
                    mutGroq.mutate({ clave, modelo: modeloGroq.trim() || datos?.groq.modelo || '' }, { onSuccess: listo })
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
      )}

      {verDns && <IaDns onAviso={setAviso} />}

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
