import * as React from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { CheckCircle2, ExternalLink, Globe, Loader2, Search, Send } from 'lucide-react'
import {
  FEEDS_ENLACES,
  detectarChatsTelegram,
  guardarResolutores,
  guardarTelegram,
  probarClaveFeed,
  probarMensajeTelegram,
  useResolutores,
  useTelegram,
  type ChatTelegramDetectado,
} from '../../api/ajustes'
import { ErrorApi } from '../../api/cliente'
import { useSesion } from '../../contexto/SesionContexto'
import { Aviso, type TonoAviso } from '../ui/Aviso'
import { Boton } from '../ui/Boton'
import { Chip } from '../ui/Chip'
import { Tarjeta, TarjetaCabecera, TarjetaCuerpo, TarjetaTitulo } from '../ui/Tarjeta'
import { CabeceraAjuste, SinPermisoAjuste } from './CabeceraAjuste'

/** Sub-ruta `/app/ajustes/dns`: lista de resolutores DNS conocidos. */
export function AjusteDns() {
  const { puede } = useSesion()
  const queryClient = useQueryClient()
  const permitido = puede('ajustes.dns')

  const consulta = useResolutores(permitido)
  const [texto, setTexto] = React.useState('')
  const [inicializado, setInicializado] = React.useState(false)
  const [aviso, setAviso] = React.useState<{
    titulo: string
    mensaje: string
    tono: TonoAviso
  } | null>(null)

  React.useEffect(() => {
    if (consulta.data && !inicializado) {
      setTexto(consulta.data.resolutores ?? '')
      setInicializado(true)
    }
  }, [consulta.data, inicializado])

  React.useEffect(() => {
    if (consulta.error) {
      setAviso({
        titulo: 'No se pudieron cargar los resolutores',
        mensaje:
          consulta.error instanceof ErrorApi
            ? consulta.error.mensaje
            : 'Error al consultar los resolutores DNS.',
        tono: 'bad',
      })
    }
  }, [consulta.error])

  const mutGuardar = useMutation({
    mutationFn: () => guardarResolutores(texto),
    onSuccess: (res) => {
      void queryClient.invalidateQueries({ queryKey: ['ajustes-dns'] })
      setAviso({
        titulo: 'Resolutores DNS guardados',
        mensaje: `Resolutores DNS guardados (${res.cantidad}). Las consultas maliciosas a ellos cuentan contra el CPE, no como ataque al DNS; se nota en el próximo reporte.`,
        tono: 'ok',
      })
    },
    onError: (err) => {
      setAviso({
        titulo: 'No se pudo guardar',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al guardar los resolutores DNS.',
        tono: 'bad',
      })
    },
  })

  if (!permitido) {
    return <SinPermisoAjuste permiso="ajustes.dns" />
  }

  const totalActivos = texto
    .split(/\r?\n/)
    .map((l) => l.split('#', 1)[0].trim())
    .filter(Boolean).length

  return (
    <div className="space-y-5">
      <CabeceraAjuste
        titulo="DNS resolutores"
        icono={Globe}
        descripcion="Un CPE que consulta un dominio de malware a uno de estos servidores DNS no lo está atacando: lo está usando. Con esta lista, la evidencia recae sobre el CPE (dominio consultado) en lugar de inflar Top destinos con tus resolutores. Vienen de serie los públicos (Cloudflare, Google, Quad9, OpenDNS); añade los de tu red."
      />

      {consulta.isLoading ? (
        <Tarjeta>
          <TarjetaCuerpo className="flex items-center justify-center gap-2 py-12 text-sm text-ink-2">
            <Loader2 className="size-4 animate-spin" aria-hidden="true" />
            Cargando resolutores DNS…
          </TarjetaCuerpo>
        </Tarjeta>
      ) : (
        <Tarjeta className="max-w-3xl">
          <TarjetaCabecera>
            <TarjetaTitulo>Resolutores conocidos</TarjetaTitulo>
            <Chip variante="default">{totalActivos} en lista</Chip>
          </TarjetaCabecera>
          <TarjetaCuerpo>
            <form
              onSubmit={(e) => {
                e.preventDefault()
                mutGuardar.mutate()
              }}
              className="space-y-3"
            >
              <div>
                <label htmlFor="dns-resolutores-txt" className="mb-1 block text-xs font-semibold text-ink-2">
                  Una IP o CIDR por línea (se admiten comentarios con #)
                </label>
                <textarea
                  id="dns-resolutores-txt"
                  rows={10}
                  value={texto}
                  onChange={(e) => setTexto(e.target.value)}
                  placeholder={'1.1.1.1\n203.0.113.53'}
                  className="w-full rounded-[8px] border border-line bg-surface p-3 font-mono text-xs leading-relaxed text-ink placeholder:text-ink-3 focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/25"
                />
                <p className="mt-1.5 text-xs text-ink-3">
                  Solo cuenta como consulta lo que va al puerto 53 o lleva firma DNS: si atacan a uno
                  de estos servidores por otro puerto, sigue apareciendo como ataque. Las líneas que
                  no sean IP o CIDR válidos se descartan al guardar.
                </p>
              </div>
              <div className="flex justify-end">
                <Boton type="submit" disabled={mutGuardar.isPending}>
                  {mutGuardar.isPending ? 'Guardando…' : 'Guardar resolutores'}
                </Boton>
              </div>
            </form>
          </TarjetaCuerpo>
        </Tarjeta>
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

/** Sub-ruta `/app/ajustes/telegram`: token cifrado del bot, Chat ID global, detección y prueba. */
export function AjusteTelegram() {
  const { puede } = useSesion()
  const queryClient = useQueryClient()
  const permitido = puede('ajustes.telegram')
  const puedeProbarFeed = puede('ajustes.feeds')

  const consulta = useTelegram(permitido)

  const [token, setToken] = React.useState('')
  const [chat, setChat] = React.useState('')
  const [inicializado, setInicializado] = React.useState(false)
  const [botUsuario, setBotUsuario] = React.useState('')
  const [chatsDetectados, setChatsDetectados] = React.useState<ChatTelegramDetectado[]>([])
  const [aviso, setAviso] = React.useState<{
    titulo: string
    mensaje: string
    tono: TonoAviso
  } | null>(null)

  React.useEffect(() => {
    if (consulta.data && !inicializado) {
      setChat(consulta.data.chat ?? '')
      setInicializado(true)
    }
  }, [consulta.data, inicializado])

  React.useEffect(() => {
    if (consulta.error) {
      setAviso({
        titulo: 'No se pudo cargar Telegram',
        mensaje:
          consulta.error instanceof ErrorApi
            ? consulta.error.mensaje
            : 'Error al consultar la configuración de Telegram.',
        tono: 'bad',
      })
    }
  }, [consulta.error])

  const mutGuardar = useMutation({
    mutationFn: () => guardarTelegram(token, chat.trim()),
    onSuccess: (res) => {
      setToken('')
      void queryClient.invalidateQueries({ queryKey: ['ajustes-telegram'] })
      setAviso({
        titulo: 'Telegram guardado',
        mensaje: res.mensaje || 'Configuración de Telegram guardada.',
        tono: 'ok',
      })
    },
    onError: (err) => {
      setAviso({
        titulo: 'No se guardó Telegram',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al guardar Telegram.',
        tono: 'bad',
      })
    },
  })

  const mutDetectar = useMutation({
    mutationFn: () => detectarChatsTelegram(token, chat.trim()),
    onSuccess: (res) => {
      if (res.bot) setBotUsuario(res.bot.replace(/^@/, ''))
      const lista = res.chats ?? []
      if (!res.ok || lista.length === 0) {
        setChatsDetectados([])
        setAviso({
          titulo: 'Sin chats detectados',
          mensaje: res.msg || 'Todavía nadie le ha escrito al bot.',
          tono: 'info',
        })
        return
      }
      if (lista.length === 1) {
        setChat(lista[0].id)
        setChatsDetectados([])
        setAviso({
          titulo: 'Chat detectado',
          mensaje: `Se rellenó el chat ${lista[0].nombre || lista[0].id} (${lista[0].id}). Ahora pulsa «Enviar mensaje de prueba».`,
          tono: 'ok',
        })
        return
      }
      setChatsDetectados(lista)
    },
    onError: (err) => {
      setAviso({
        titulo: 'No se pudo detectar el Chat ID',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al consultar Telegram.',
        tono: 'bad',
      })
    },
  })

  const mutPrueba = useMutation({
    mutationFn: () => probarMensajeTelegram(token, chat.trim()),
    onSuccess: (res) => {
      setAviso({
        titulo: res.ok ? 'Mensaje de prueba enviado' : 'No se pudo enviar el mensaje',
        mensaje: res.ok
          ? `${res.msg || 'Mensaje enviado'}. Si te llegó a Telegram, pulsa «Guardar Telegram».`
          : res.msg || 'Revisa el token y el Chat ID.',
        tono: res.ok ? 'ok' : 'bad',
      })
    },
    onError: (err) => {
      setAviso({
        titulo: 'Error al enviar prueba',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'No se pudo enviar el mensaje de prueba.',
        tono: 'bad',
      })
    },
  })

  const mutComprobarClave = useMutation({
    mutationFn: () => probarClaveFeed('telegram', token, chat.trim()),
    onSuccess: (res) => {
      setAviso({
        titulo: res.estado === 'valida' ? 'Token válido' : 'Resultado de comprobación',
        mensaje: res.msg || res.estado,
        tono: res.estado === 'valida' ? 'ok' : res.estado === 'invalida' ? 'bad' : 'info',
      })
    },
    onError: (err) => {
      setAviso({
        titulo: 'No se pudo comprobar',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al comprobar el token.',
        tono: 'bad',
      })
    },
  })

  if (!permitido) {
    return <SinPermisoAjuste permiso="ajustes.telegram" />
  }

  const configurado = Boolean(consulta.data?.tiene_clave && consulta.data?.chat)

  return (
    <div className="space-y-5">
      <CabeceraAjuste
        titulo="Telegram"
        icono={Send}
        descripcion="Envía avisos inmediatos de cuarentena, alertas de salud de sensores y el informe diario de las 07:30 a un chat personal o grupo de Telegram."
      />

      {consulta.isLoading ? (
        <Tarjeta>
          <TarjetaCuerpo className="flex items-center justify-center gap-2 py-12 text-sm text-ink-2">
            <Loader2 className="size-4 animate-spin" aria-hidden="true" />
            Cargando configuración de Telegram…
          </TarjetaCuerpo>
        </Tarjeta>
      ) : (
        <Tarjeta className="max-w-3xl">
          <TarjetaCabecera>
            <TarjetaTitulo>Bot y chat global</TarjetaTitulo>
            <Chip variante={configurado ? 'ok' : 'warn'}>
              {configurado ? 'configurado' : 'sin configurar'}
            </Chip>
          </TarjetaCabecera>
          <TarjetaCuerpo className="space-y-4">
            <ol className="list-decimal space-y-1.5 pl-4 text-xs text-ink-2">
              <li>
                Abre{' '}
                <a
                  href={FEEDS_ENLACES.botfather}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 rounded-full border border-brand/25 bg-brand-soft px-2 py-0.5 font-semibold text-brand-ink hover:bg-brand/15"
                >
                  @BotFather <ExternalLink className="size-3" aria-hidden="true" />
                </a>
                , envíale <code className="rounded bg-surface-2 px-1 font-mono">/newbot</code> y pega
                abajo el token que te entrega.
              </li>
              <li>
                Escríbele cualquier mensaje a tu bot (o añádelo al grupo y escribe un mensaje ahí).
              </li>
              <li>
                Pulsa <strong className="text-ink">Detectar Chat ID</strong>: si hay un único chat se
                rellena solo; si hay varios, elige uno de la lista.
              </li>
              <li>
                Pulsa <strong className="text-ink">Enviar mensaje de prueba</strong> y, cuando te
                llegue, pulsa <strong className="text-ink">Guardar Telegram</strong>.{' '}
                <a
                  href={FEEDS_ENLACES.telegram_guia}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 font-semibold text-brand hover:underline"
                >
                  Guía oficial de bots <ExternalLink className="size-3" aria-hidden="true" />
                </a>
              </li>
            </ol>

            <form
              onSubmit={(e) => {
                e.preventDefault()
                mutGuardar.mutate()
              }}
              className="space-y-4 border-t border-line-2 pt-4"
            >
              <div>
                <label htmlFor="tg-token" className="mb-1 block text-xs font-semibold text-ink-2">
                  Token del bot
                </label>
                <input
                  id="tg-token"
                  type="password"
                  autoComplete="new-password"
                  value={token}
                  onChange={(e) => setToken(e.target.value)}
                  placeholder={
                    consulta.data?.tiene_clave
                      ? 'dejar vacío para conservar'
                      : 'pega el token de @BotFather'
                  }
                  className="h-9 w-full rounded-[8px] border border-line bg-surface px-3 text-sm text-ink placeholder:text-ink-3 focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/25"
                />
                {botUsuario && (
                  <p className="mt-1.5 text-xs text-ink-2">
                    Tu bot:{' '}
                    <a
                      href={`https://t.me/${encodeURIComponent(botUsuario)}`}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1 font-semibold text-brand hover:underline"
                    >
                      @{botUsuario} <ExternalLink className="size-3" aria-hidden="true" />
                    </a>{' '}
                    (ábrelo y escríbele algo si aún no detecta tu chat).
                  </p>
                )}
              </div>

              <div>
                <label htmlFor="tg-chat" className="mb-1 block text-xs font-semibold text-ink-2">
                  Chat ID
                </label>
                <div className="flex flex-wrap gap-2">
                  <input
                    id="tg-chat"
                    type="text"
                    autoComplete="off"
                    value={chat}
                    onChange={(e) => setChat(e.target.value)}
                    placeholder="1234567890 o -1001234567890"
                    className="h-9 min-w-[13rem] flex-1 rounded-[8px] border border-line bg-surface px-3 font-mono text-sm text-ink placeholder:font-sans placeholder:text-ink-3 focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/25"
                  />
                  <Boton
                    type="button"
                    variante="contorno"
                    disabled={mutDetectar.isPending}
                    onClick={() => mutDetectar.mutate()}
                  >
                    <Search className="size-4" aria-hidden="true" />
                    {mutDetectar.isPending ? 'Detectando…' : 'Detectar Chat ID'}
                  </Boton>
                  <Boton
                    type="button"
                    variante="contorno"
                    disabled={mutPrueba.isPending}
                    onClick={() => mutPrueba.mutate()}
                  >
                    <Send className="size-4" aria-hidden="true" />
                    {mutPrueba.isPending ? 'Enviando…' : 'Enviar mensaje de prueba'}
                  </Boton>
                </div>

                {chatsDetectados.length > 0 && (
                  <div className="mt-2.5 rounded-[10px] border border-line bg-surface-2 p-3">
                    <p className="mb-2 text-xs font-semibold text-ink">
                      Elige el chat destinatario:
                    </p>
                    <div className="flex flex-wrap gap-2">
                      {chatsDetectados.map((c) => (
                        <Boton
                          key={c.id}
                          type="button"
                          variante="secundario"
                          tamano="sm"
                          onClick={() => {
                            setChat(c.id)
                            setChatsDetectados([])
                          }}
                        >
                          {c.nombre || 'Chat'} {c.tipo ? `(${c.tipo})` : ''} · {c.id}
                        </Boton>
                      ))}
                    </div>
                  </div>
                )}

                <p className="mt-1.5 text-xs text-ink-3">
                  Personal: un número. Grupo: empieza por <code className="font-mono">-</code> (o{' '}
                  <code className="font-mono">-100…</code> en supergrupos). El token se cifra al
                  guardar y nunca se vuelve a mostrar; para borrarlo, escribe{' '}
                  <code className="font-mono">BORRAR</code>.
                </p>
              </div>

              <div className="flex flex-wrap items-center gap-2 pt-1">
                <Boton type="submit" disabled={mutGuardar.isPending}>
                  {mutGuardar.isPending ? 'Guardando…' : 'Guardar Telegram'}
                </Boton>
                {puedeProbarFeed && (
                  <Boton
                    type="button"
                    variante="contorno"
                    disabled={mutComprobarClave.isPending}
                    onClick={() => mutComprobarClave.mutate()}
                  >
                    <CheckCircle2 className="size-4" aria-hidden="true" />
                    Comprobar
                  </Boton>
                )}
              </div>
            </form>
          </TarjetaCuerpo>
        </Tarjeta>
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
