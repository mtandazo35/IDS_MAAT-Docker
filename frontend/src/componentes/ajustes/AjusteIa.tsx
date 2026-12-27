import * as React from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Loader2, Pencil, Plus, Sparkles, Trash2 } from 'lucide-react'
import {
  FEEDS_ENLACES,
  comprobarModeloGroq,
  comprobarModeloIa,
  guardarClaveGroq,
  guardarIa,
  listarModelosIa,
  probarClaveFeed,
  useFeeds,
  type GuardarIaDatos,
  type IaProveedor,
  type IaRanuraEstado,
  type RanuraIa,
} from '../../api/ajustes'
import { ErrorApi } from '../../api/cliente'
import { useSesion } from '../../contexto/SesionContexto'
import { Aviso, type TonoAviso } from '../ui/Aviso'
import { Boton } from '../ui/Boton'
import { Chip } from '../ui/Chip'
import { Confirmar } from '../ui/Confirmar'
import { Modal } from '../ui/Modal'
import { Tarjeta, TarjetaCabecera, TarjetaCuerpo, TarjetaTitulo } from '../ui/Tarjeta'
import { ChipEstadoClave, EnlaceServicio, GestionClave, ModeloGroq, claseCampo } from './AjusteFeeds'
import { CabeceraAjuste, SinPermisoAjuste } from './CabeceraAjuste'
import { IaDns } from './IaDns'

// Apartado propio de Ajustes para la IA (el user, 2026-12-26: «saquemos a ajustes un apartado solo»).
// Antes era la tarjeta «IA» de Feeds y reputación; la API sigue siendo la misma (GET /api/v1/ajustes/feeds).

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

function VentanaProveedorIa({
  abierto,
  ranura,
  info,
  proveedores,
  guardando,
  inicial,
  onCerrar,
  onGuardar,
}: {
  abierto: boolean
  ranura: RanuraIa
  info: IaRanuraEstado
  proveedores: IaProveedor[]
  guardando: boolean
  /** Desde «IAs soportadas»: el proveedor ya elegido (y la URL de partida con «Otro»). */
  inicial?: { proveedor: string; url: string; marcador?: string }
  onCerrar: () => void
  onGuardar: (proveedor: string, url: string) => void
}) {
  const provInicial = inicial?.proveedor || info.proveedor || proveedores[0]?.id || ''
  const urlInicial = inicial ? inicial.url : info.url
  const [prov, setProv] = React.useState(provInicial)
  const [url, setUrl] = React.useState(urlInicial)
  React.useEffect(() => {
    if (abierto) {
      setProv(provInicial)
      setUrl(urlInicial)
    }
  }, [abierto, provInicial, urlInicial])
  const elegido = proveedores.find((p) => p.id === prov)
  const cambia = Boolean(info.proveedor) && (prov !== info.proveedor || (elegido?.url_libre && url.trim() !== info.url))
  const valido = Boolean(elegido) && (!elegido?.url_libre || urlIaValida(url))
  const idSel = `proveedor-ia-${ranura}`
  const idUrl = `url-ia-${ranura}`
  return (
    <Modal
      abierto={abierto}
      onCerrar={onCerrar}
      titulo={`Proveedor de la ${TITULO_RANURA[ranura]}`}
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
              URL base (https://…/v1, o http://IP-privada:11434/v1 para un Ollama de tu red)
            </label>
            <input
              id={idUrl}
              type="url"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder={inicial?.marcador || 'https://ia.example.net/v1'}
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
      titulo={`Tope diario de la ${TITULO_RANURA[ranura]}`}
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
        titulo: `No se guardó la ${TITULO_RANURA[ranura]}`,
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
    <Tarjeta id={idBloque} aria-labelledby={`${idBloque}-titulo`} className="flex flex-col">
      <TarjetaCabecera>
        <div>
          <TarjetaTitulo id={`${idBloque}-titulo`}>
            {ranura === 'principal' ? 'Principal' : 'Respaldo (opcional)'}
          </TarjetaTitulo>
          <p className="text-xs text-ink-2">
            {ranura === 'principal' ? 'La que responde siempre' : 'Entra sola si la principal se agota'}
          </p>
        </div>
        {sinRespaldo ? (
          <Chip variante="muted">sin respaldo</Chip>
        ) : (
          <Chip variante={info.tiene_clave && info.modelo ? 'ok' : 'warn'}>{nombre}</Chip>
        )}
      </TarjetaCabecera>
      <TarjetaCuerpo className="space-y-2.5">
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
      </TarjetaCuerpo>
    </Tarjeta>
  )
}

/** Fila de «IAs soportadas»: un proveedor (u Ollama, que va por «Otro» con http a una IP privada). */
type FilaCatalogo = {
  clave: string
  proveedor: string
  nombre: string
  aviso: string
  consola: string
  claves: string
  marcador?: string
  /** ¿Esta fila es lo que usa la ranura? «Otro» con http:// es Ollama; con https://, un servicio externo. */
  enUso: (r: IaRanuraEstado) => boolean
}

const OLLAMA_AVISO =
  'Gratis y sin salir de tu red: un Ollama en otra máquina de tu red privada, por http con su IP ' +
  '(http://IP-privada:11434/v1) y cualquier palabra como clave. Gasta la RAM y la CPU de esa máquina; ' +
  'con poca, un modelo pequeño cuantizado (Qwen o Gemma de 4 a 8 B). No publiques el puerto 11434 a internet.'

function filasCatalogo(proveedores: IaProveedor[]): FilaCatalogo[] {
  const filas: FilaCatalogo[] = []
  for (const p of proveedores) {
    if (p.url_libre) {
      filas.push({
        clave: 'ollama', proveedor: p.id, nombre: 'Ollama (red privada)', aviso: OLLAMA_AVISO,
        consola: 'https://ollama.com/', claves: '', marcador: 'http://10.0.0.5:11434/v1',
        enUso: (r) => r.proveedor === p.id && /^http:\/\//i.test(r.url),
      })
      filas.push({
        clave: p.id, proveedor: p.id, nombre: p.nombre, aviso: p.aviso, consola: p.consola, claves: p.claves,
        enUso: (r) => r.proveedor === p.id && !/^http:\/\//i.test(r.url),
      })
    } else {
      filas.push({
        clave: p.id, proveedor: p.id, nombre: p.nombre, aviso: p.aviso, consola: p.consola, claves: p.claves,
        enUso: (r) => r.proveedor === p.id,
      })
    }
  }
  return filas
}

/** Tarjeta «IAs soportadas» (el user, 2026-12-26: «aquí deben salir todas las IAs soportadas»): cada
 * proveedor con lo que da, sus enlaces, si está en uso y botones para ponerlo de principal o de respaldo. */
function CatalogoIa({
  proveedores,
  principal,
  respaldo,
  onAviso,
  recargar,
}: {
  proveedores: IaProveedor[]
  principal: IaRanuraEstado
  respaldo: IaRanuraEstado
  onAviso: (a: AvisoIa) => void
  recargar: () => void
}) {
  const queryClient = useQueryClient()
  const [eleccion, setEleccion] = React.useState<{ ranura: RanuraIa; fila: FilaCatalogo } | null>(null)
  const info = (r: RanuraIa) => (r === 'principal' ? principal : respaldo)
  const mutGuardar = useMutation({
    mutationFn: ({ ranura, datos }: { ranura: RanuraIa; datos: GuardarIaDatos }) => guardarIa(ranura, datos),
    onSuccess: (res, { ranura }) => {
      setEleccion(null)
      recargar()
      void queryClient.invalidateQueries({ queryKey: ['ia-modelos', ranura] })
      onAviso({
        titulo: `${TITULO_RANURA[ranura]} actualizada`,
        mensaje: `${res.mensaje || 'Guardado.'} Falta pegar su clave y elegir el modelo en la tarjeta de arriba.`,
        tono: 'ok',
      })
    },
    onError: (err, { ranura }) => {
      onAviso({
        titulo: `No se guardó la ${TITULO_RANURA[ranura]}`,
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al guardar la IA.',
        tono: 'bad',
      })
    },
  })
  const filas = filasCatalogo(proveedores)
  return (
    <Tarjeta id="ia-soportadas" aria-labelledby="ia-soportadas-titulo">
      <TarjetaCabecera>
        <div>
          <TarjetaTitulo id="ia-soportadas-titulo">IAs soportadas</TarjetaTitulo>
          <p className="text-xs text-ink-2">
            Todas hablan la API de OpenAI. Elige una como principal o como respaldo; la clave y el modelo se
            ponen después en su tarjeta.
          </p>
        </div>
      </TarjetaCabecera>
      <TarjetaCuerpo>
        <ul className="grid gap-3 md:grid-cols-2">
          {filas.map((f) => {
            const usoP = f.enUso(principal)
            const usoR = Boolean(respaldo.proveedor) && f.enUso(respaldo)
            return (
              <li
                key={f.clave}
                data-prueba={`ia-soportada-${f.clave}`}
                className="flex flex-col gap-2 rounded-[10px] border border-line-2 bg-surface-2/40 p-3"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <strong className="text-sm text-ink">{f.nombre}</strong>
                  {usoP && <Chip variante="ok">En uso: principal</Chip>}
                  {usoR && <Chip variante="ok">En uso: respaldo</Chip>}
                </div>
                <p className="text-xs text-ink-2">{f.aviso}</p>
                {(f.consola || f.claves) && (
                  <div className="flex flex-wrap gap-1.5">
                    {f.consola && <EnlaceServicio href={f.consola}>{f.clave === 'ollama' ? 'ollama.com' : 'Consola'}</EnlaceServicio>}
                    {f.claves && f.claves !== f.consola && <EnlaceServicio href={f.claves}>Claves de API</EnlaceServicio>}
                  </div>
                )}
                <div className="mt-auto flex flex-wrap gap-2 pt-1">
                  <Boton
                    tamano="sm"
                    variante="contorno"
                    disabled={usoP}
                    onClick={() => setEleccion({ ranura: 'principal', fila: f })}
                  >
                    Usar como principal
                  </Boton>
                  <Boton
                    tamano="sm"
                    variante="contorno"
                    disabled={usoR}
                    onClick={() => setEleccion({ ranura: 'respaldo', fila: f })}
                  >
                    Usar como respaldo
                  </Boton>
                </div>
              </li>
            )
          })}
        </ul>
        {eleccion && (
          <VentanaProveedorIa
            abierto
            ranura={eleccion.ranura}
            info={info(eleccion.ranura)}
            proveedores={proveedores}
            guardando={mutGuardar.isPending}
            inicial={{
              proveedor: eleccion.fila.proveedor,
              url: eleccion.fila.enUso(info(eleccion.ranura)) ? info(eleccion.ranura).url : '',
              marcador: eleccion.fila.marcador,
            }}
            onCerrar={() => setEleccion(null)}
            onGuardar={(proveedor, url) =>
              mutGuardar.mutate({ ranura: eleccion.ranura, datos: { proveedor, ...(url ? { url } : {}) } })
            }
          />
        )}
      </TarjetaCuerpo>
    </Tarjeta>
  )
}

/** Sub-ruta `/ajustes/ia`: proveedor principal y de respaldo, cada uno con clave, modelo y tope diario. */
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
        <div id="ia-ranuras" className="grid items-start gap-4 lg:grid-cols-2">
          {datos?.ia ? (
            <>
              <BloqueRanuraIa
                ranura="principal"
                info={datos.ia.principal}
                proveedores={datos.ia.proveedores}
                onAviso={setAviso}
                recargar={recargar}
              />
              <BloqueRanuraIa
                ranura="respaldo"
                info={datos.ia.respaldo}
                proveedores={datos.ia.proveedores}
                onAviso={setAviso}
                recargar={recargar}
              />
            </>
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

      {permitido && datos?.ia && (
        <CatalogoIa
          proveedores={datos.ia.proveedores}
          principal={datos.ia.principal}
          respaldo={datos.ia.respaldo}
          onAviso={setAviso}
          recargar={recargar}
        />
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
