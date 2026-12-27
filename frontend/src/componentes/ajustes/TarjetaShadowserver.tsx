import * as React from 'react'
import { useMutation } from '@tanstack/react-query'
import {
  comprobarShadowserver,
  guardarClaveShadowserver,
  quitarClaveShadowserver,
  type EstadoClaveFeed,
} from '../../api/ajustes'
import { ErrorApi } from '../../api/cliente'
import { type TonoAviso } from '../ui/Aviso'
import { Tarjeta, TarjetaCabecera, TarjetaCuerpo, TarjetaTitulo } from '../ui/Tarjeta'
import { ChipEstadoClave, EnlaceServicio, GestionClave, claseCampo } from './AjusteFeeds'

const ALTA = 'https://www.shadowserver.org/what-we-do/network-reporting/get-reports/'

/** Clave y secreto de Shadowserver para «Hallazgos en mi red» (issue #22). Solo escritura. */
export function TarjetaShadowserver({
  info,
  onCambio,
  onAviso,
}: {
  info?: EstadoClaveFeed
  onCambio: () => void
  onAviso: (titulo: string, mensaje: string, tono: TonoAviso) => void
}) {
  const [secreto, setSecreto] = React.useState('')
  const error = (titulo: string) => (err: unknown) =>
    onAviso(titulo, err instanceof ErrorApi ? err.mensaje : 'No se pudo completar la acción.', 'bad')

  const mutGuardar = useMutation({
    mutationFn: ({ clave }: { clave: string; listo: () => void }) => guardarClaveShadowserver(clave, secreto.trim()),
    onSuccess: (res, { listo }) => {
      setSecreto('')
      listo()
      onCambio()
      onAviso('Shadowserver', res.mensaje || 'Clave guardada.', 'ok')
    },
    onError: error('No se pudo guardar la clave'),
  })
  const mutQuitar = useMutation({
    mutationFn: () => quitarClaveShadowserver(),
    onSuccess: (res) => {
      onCambio()
      onAviso('Shadowserver', res.mensaje || 'Clave quitada.', 'ok')
    },
    onError: error('No se pudo quitar la clave'),
  })
  const mutProbar = useMutation({
    mutationFn: (clave: string) => comprobarShadowserver(clave, clave ? secreto.trim() : ''),
    onSuccess: (res) => {
      onCambio()
      const tono: TonoAviso = res.estado === 'valida' ? 'ok' : res.estado === 'invalida' ? 'bad' : 'info'
      const origen = res.guardada ? 'la clave guardada' : 'la clave pegada (aún sin guardar)'
      onAviso('Comprobación de Shadowserver', `Se comprobó ${origen}: ${res.msg || res.estado}`, tono)
    },
    onError: error('No se pudo comprobar la clave'),
  })

  return (
    <Tarjeta id="feed-shadowserver" className="flex flex-col">
      <TarjetaCabecera>
        <div>
          <TarjetaTitulo>Shadowserver</TarjetaTitulo>
          <p className="text-xs text-ink-2">Hallazgos en mi red</p>
        </div>
        <ChipEstadoClave info={info} />
      </TarjetaCabecera>
      <TarjetaCuerpo className="flex flex-1 flex-col justify-between gap-4">
        <div className="space-y-2.5 text-xs text-ink-2">
          <p>
            Informes diarios y gratuitos de lo que Shadowserver ve en <strong className="text-ink">tus</strong> IPs:
            equipos infectados, servicios expuestos y ataques que salen de tu red. Se ven en Reputación → Hallazgos
            en mi red; nunca se usan para bloquear.
          </p>
          <ol className="list-decimal space-y-1.5 pl-4">
            <li>
              <EnlaceServicio href={ALTA}>Pide el alta</EnlaceServicio> registrando solo tus propios rangos.
            </li>
            <li>
              Pide la clave de la API y su <strong className="text-ink">secreto</strong> y agrégalos abajo.
            </li>
          </ol>
          <p className="text-ink-3">Licencia de Shadowserver: solo uso interno.</p>
        </div>

        <GestionClave
          id="clave-shadowserver"
          etiqueta="Clave de la API de Shadowserver"
          nombre="clave"
          servicio="Shadowserver"
          marcador="pega tu clave de la API"
          info={info}
          guardando={mutGuardar.isPending || mutQuitar.isPending}
          probando={mutProbar.isPending}
          aviso="Los informes dejarán de bajarse; los hallazgos ya guardados se borran solos a los 30 días."
          onGuardar={(clave, listo) => mutGuardar.mutate({ clave, listo })}
          onEliminar={(listo) => mutQuitar.mutate(undefined, { onSuccess: listo })}
          onProbar={(clave) => mutProbar.mutate(clave)}
          extraModal={
            <div>
              <label htmlFor="secreto-shadowserver" className="mb-1 block text-xs font-semibold text-ink-2">
                Secreto de Shadowserver
              </label>
              <input
                id="secreto-shadowserver"
                type="password"
                autoComplete="new-password"
                value={secreto}
                onChange={(e) => setSecreto(e.target.value)}
                placeholder="pega el secreto"
                className={claseCampo}
              />
            </div>
          }
        />
      </TarjetaCuerpo>
    </Tarjeta>
  )
}
