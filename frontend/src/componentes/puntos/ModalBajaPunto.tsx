import * as React from 'react'
import { useMutation } from '@tanstack/react-query'
import { ErrorApi } from '../../api/cliente'
import { borrarPunto } from '../../api/puntos'
import { Boton } from '../ui/Boton'
import { Modal } from '../ui/Modal'

export interface PropsModalBajaPunto {
  punto: { id: string; nombre: string } | null
  onCerrar: () => void
  onEncolada: (opId: string, nota: string) => void
}

/** Modal de baja destructiva: exige escribir el nombre exacto del punto y permite limpiar el router. */
export function ModalBajaPunto({ punto, onCerrar, onEncolada }: PropsModalBajaPunto) {
  const [confirmar, setConfirmar] = React.useState('')
  const [limpiarRouter, setLimpiarRouter] = React.useState(true)
  const [errorForm, setErrorForm] = React.useState<string | null>(null)

  React.useEffect(() => {
    if (punto) {
      setConfirmar('')
      setLimpiarRouter(true)
      setErrorForm(null)
    }
    // por id: la ficha pasa un objeto nuevo en cada render y borraría lo que se está escribiendo
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [punto?.id])

  const mutBorrar = useMutation({
    mutationFn: () => {
      if (!punto) throw new Error('Sin punto seleccionado')
      return borrarPunto(punto.id, confirmar.trim(), limpiarRouter)
    },
    onSuccess: (res) => {
      onEncolada(res.op_id, res.nota)
    },
    onError: (err) => {
      setErrorForm(err instanceof ErrorApi ? err.mensaje : 'No se pudo iniciar la baja del punto.')
    },
  })

  const coincide = Boolean(punto && confirmar.trim() === punto.nombre)

  const alEnviar = (e: React.FormEvent) => {
    e.preventDefault()
    if (!coincide) return
    setErrorForm(null)
    mutBorrar.mutate()
  }

  return (
    <Modal
      abierto={Boolean(punto)}
      onCerrar={onCerrar}
      titulo={punto ? `Eliminar el punto ${punto.nombre}` : 'Eliminar punto'}
      tamano="md"
      pie={
        <>
          <Boton variante="contorno" onClick={onCerrar} disabled={mutBorrar.isPending}>
            Cancelar
          </Boton>
          <Boton
            type="submit"
            form="form-baja-punto"
            variante="peligro"
            disabled={!coincide || mutBorrar.isPending}
          >
            {mutBorrar.isPending ? 'Iniciando baja…' : 'Eliminar'}
          </Boton>
        </>
      }
    >
      {punto && (
        <form id="form-baja-punto" onSubmit={alEnviar} className="space-y-4">
          <p className="text-sm text-ink">
            Quita del servidor su VPN, su Suricata y <strong>todos sus datos</strong>, y del panel sus salidas,
            su conexión y sus registros. Esta acción no se puede deshacer.
          </p>

          <p className="text-xs text-ink-2">
            Antes, mientras el túnel sigue arriba, el panel limpia el MikroTik: saca de sus address-lists las
            IPs que puso en cuarentena (tus reglas manuales no se tocan). Si el router no responde, no se
            elimina; si ese router ya no existe, desmarca la casilla.
          </p>

          <label className="flex cursor-pointer items-center gap-2.5 text-sm font-medium text-ink">
            <input
              type="checkbox"
              checked={limpiarRouter}
              onChange={(e) => setLimpiarRouter(e.target.checked)}
              className="size-4 accent-brand"
            />
            <span>Limpiar antes el MikroTik (cuarentena)</span>
          </label>

          <div className="space-y-1.5">
            <label htmlFor="baja-confirmar" className="block text-xs font-semibold text-ink">
              Para confirmar, escribe el nombre del punto:{' '}
              <strong className="font-mono text-bad">{punto.nombre}</strong>
            </label>
            <input
              id="baja-confirmar"
              name="confirmar"
              type="text"
              autoComplete="off"
              maxLength={31}
              value={confirmar}
              onChange={(e) => setConfirmar(e.target.value)}
              placeholder={punto.nombre}
              className="h-9 w-full rounded-[8px] border border-line bg-surface px-3 text-sm text-ink placeholder:text-ink-3 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-bad/50"
            />
          </div>

          {errorForm && (
            <div
              role="alert"
              className="rounded-[10px] border border-[#f3c4c4] bg-bad-soft px-3 py-2 text-xs font-medium text-bad dark:border-bad/30"
            >
              {errorForm}
            </div>
          )}
        </form>
      )}
    </Modal>
  )
}
