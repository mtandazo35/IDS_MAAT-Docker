import * as React from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { KeyRound, Loader2 } from 'lucide-react'
import { guardarSuscripcion, useSuscripcion } from '../../api/ajustes'
import { ErrorApi } from '../../api/cliente'
import { useSesion } from '../../contexto/SesionContexto'
import { Aviso, type TonoAviso } from '../ui/Aviso'
import { Boton } from '../ui/Boton'
import { Chip, type VarianteChip } from '../ui/Chip'
import { Tarjeta, TarjetaCabecera, TarjetaCuerpo, TarjetaTitulo } from '../ui/Tarjeta'
import { CabeceraAjuste, SinPermisoAjuste } from './CabeceraAjuste'

const ESTADOS: Record<string, { texto: string; variante: VarianteChip }> = {
  activa: { texto: 'Activa', variante: 'ok' },
  'por-vencer': { texto: 'Por vencer', variante: 'warn' },
  gracia: { texto: 'En días de gracia', variante: 'warn' },
  vencida: { texto: 'Vencida', variante: 'bad' },
  invalida: { texto: 'No válida', variante: 'bad' },
  'sin-licencia': { texto: 'Sin licencia', variante: 'bad' },
}

function Dato({ etiqueta, children }: { etiqueta: string; children: React.ReactNode }) {
  return (
    <div>
      <dt className="text-xs text-ink-3">{etiqueta}</dt>
      <dd className="mt-0.5 text-sm font-semibold text-ink">{children}</dd>
    </div>
  )
}

/** Sub-ruta `/ajustes/suscripcion`: la licencia de este servidor (issue #28). */
export function AjusteSuscripcion() {
  const { puede } = useSesion()
  const permitido = puede('ajustes.actualizar')
  const consulta = useSuscripcion(permitido)
  const cliente = useQueryClient()
  const [licencia, setLicencia] = React.useState('')
  const [aviso, setAviso] = React.useState<{ titulo: string; mensaje: string; tono: TonoAviso } | null>(null)

  const guardar = useMutation({
    mutationFn: () => guardarSuscripcion(licencia),
    onSuccess: (res) => {
      setLicencia('')
      cliente.setQueryData(['ajustes-suscripcion'], res)
      void cliente.invalidateQueries({ queryKey: ['sesion'] })
      setAviso({ titulo: 'Licencia guardada', mensaje: 'La licencia es válida para este servidor.', tono: 'ok' })
    },
    onError: (err) =>
      setAviso({
        titulo: 'No se guardó la licencia',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'No se pudo completar la acción.',
        tono: 'bad',
      }),
  })

  if (!permitido) return <SinPermisoAjuste permiso="ajustes.actualizar" />
  const d = consulta.data
  const est = d && ESTADOS[d.estado]

  return (
    <div className="space-y-5">
      <CabeceraAjuste
        titulo="Suscripción"
        icono={KeyRound}
        descripcion="Si vence, dejan de poder agregarse puntos y actualizar el sistema. La detección, el DNS y tus datos siguen disponibles."
      />
      {consulta.isLoading && <p className="text-sm text-ink-2">Cargando…</p>}
      {consulta.error && <p className="text-sm text-bad">No se pudo consultar la suscripción.</p>}
      {d && !d.aplica && (
        <Tarjeta>
          <TarjetaCuerpo>
            <p className="text-sm text-ink-2">Este servidor es de edición laboratorio y no necesita licencia.</p>
          </TarjetaCuerpo>
        </Tarjeta>
      )}
      {d?.aplica && (
        <>
          <Tarjeta>
            <TarjetaCabecera>
              <TarjetaTitulo>Licencia de este servidor</TarjetaTitulo>
              {est && <Chip variante={est.variante}>{est.texto}</Chip>}
            </TarjetaCabecera>
            <TarjetaCuerpo className="space-y-4">
              {d.motivo && <p className="text-sm text-bad">{d.motivo}</p>}
              <dl className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
                {d.cliente && <Dato etiqueta="Cliente">{d.cliente}</Dato>}
                {d.plan && <Dato etiqueta="Plan">{d.plan}</Dato>}
                <Dato etiqueta="Puntos">
                  {d.puntos === undefined ? `${d.puntos_usados} en uso` : `${d.puntos_usados} de ${d.puntos}`}
                </Dato>
                {d.vence && <Dato etiqueta="Vence">{d.vence.split('-').reverse().join('/')}</Dato>}
              </dl>
              <div>
                <p className="text-xs text-ink-3">Código de instalación (envíalo a tu proveedor para pedir o renovar la licencia)</p>
                <code className="mt-1 inline-block select-all rounded-[8px] bg-surface-2 px-2.5 py-1.5 font-mono text-sm text-ink">
                  {d.instalacion}
                </code>
              </div>
            </TarjetaCuerpo>
          </Tarjeta>

          <Tarjeta>
            <TarjetaCabecera>
              <TarjetaTitulo>Agregar o renovar la licencia</TarjetaTitulo>
            </TarjetaCabecera>
            <TarjetaCuerpo>
              <form
                className="space-y-3"
                onSubmit={(e) => {
                  e.preventDefault()
                  guardar.mutate()
                }}
              >
                <label htmlFor="licencia" className="block text-xs font-semibold text-ink-2">
                  Licencia
                </label>
                <textarea
                  id="licencia"
                  rows={4}
                  value={licencia}
                  onChange={(e) => setLicencia(e.target.value)}
                  placeholder="IDSMAAT1.…"
                  spellCheck={false}
                  className="w-full rounded-[8px] border border-line bg-surface px-3 py-2 font-mono text-xs text-ink placeholder:text-ink-3 focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/25"
                />
                <Boton type="submit" disabled={!licencia.trim() || guardar.isPending}>
                  {guardar.isPending && <Loader2 className="size-4 animate-spin" aria-hidden="true" />}
                  Guardar licencia
                </Boton>
              </form>
            </TarjetaCuerpo>
          </Tarjeta>
        </>
      )}
      <Aviso
        abierto={aviso !== null}
        onCerrar={() => setAviso(null)}
        titulo={aviso?.titulo ?? ''}
        mensaje={aviso?.mensaje ?? ''}
        tono={aviso?.tono}
      />
    </div>
  )
}
