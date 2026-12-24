import * as React from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { CheckCircle2, ExternalLink, Loader2, Search, Send } from 'lucide-react'
import {
  FEEDS_ENLACES,
  cambiarAvisoPhishingTelegram,
  detectarChatsTelegram,
  guardarTelegram,
  probarClaveFeed,
  probarMensajeTelegram,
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

/** Sub-ruta `/ajustes/telegram`: token cifrado del bot, Chat ID global, detección y prueba. */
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

  const mutAvisoPhishing = useMutation({
    mutationFn: (activo: boolean) => cambiarAvisoPhishingTelegram(activo),
    onSuccess: (res, activo) => {
      void queryClient.invalidateQueries({ queryKey: ['ajustes-telegram'] })
      setAviso({
        titulo: activo ? 'Avisos de phishing activados' : 'Avisos de phishing desactivados',
        mensaje:
          res.mensaje ||
          (activo
            ? 'Se avisará por Telegram cuando un abonado visite un sitio de phishing.'
            : 'No se enviarán avisos de víctimas de phishing por Telegram.'),
        tono: 'ok',
      })
    },
    onError: (err) => {
      setAviso({
        titulo: 'No se pudo cambiar el aviso de phishing',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al actualizar el ajuste.',
        tono: 'bad',
      })
    },
  })

  if (!permitido) {
    return <SinPermisoAjuste permiso="ajustes.telegram" />
  }

  const configurado = Boolean(consulta.data?.tiene_clave && consulta.data?.chat)
  const avisarPhishing = consulta.data?.avisar_phishing ?? true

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
        <>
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

        <Tarjeta className="max-w-3xl">
          <TarjetaCabecera>
            <div>
              <TarjetaTitulo>Avisos de phishing</TarjetaTitulo>
              <p className="mt-0.5 text-xs text-ink-2">
                Notifica cuando un abonado visita un sitio de phishing (máx. 1 vez cada 24 h por equipo).
              </p>
            </div>
          </TarjetaCabecera>
          <TarjetaCuerpo className="flex items-center justify-between gap-4">
            <div className="space-y-0.5">
              <p className="text-sm font-semibold text-ink">Avisar víctimas de phishing</p>
              <p className="text-xs text-ink-2">
                Envía el aviso al chat global y al chat propio del punto afectado.
              </p>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={avisarPhishing}
              aria-label="Avisar víctimas de phishing"
              disabled={mutAvisoPhishing.isPending}
              onClick={() => mutAvisoPhishing.mutate(!avisarPhishing)}
              className={`relative inline-flex h-5 w-9 shrink-0 cursor-pointer items-center rounded-full border transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50 disabled:opacity-50 ${
                avisarPhishing ? 'border-brand bg-brand' : 'border-line bg-surface-2'
              }`}
            >
              <span
                aria-hidden="true"
                className={`inline-block size-3.5 rounded-full bg-white shadow transition-transform ${
                  avisarPhishing ? 'translate-x-4' : 'translate-x-0.5'
                }`}
              />
            </button>
          </TarjetaCuerpo>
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
