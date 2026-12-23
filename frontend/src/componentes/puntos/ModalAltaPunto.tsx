import * as React from 'react'
import { useMutation } from '@tanstack/react-query'
import { ErrorApi } from '../../api/cliente'
import { crearPunto, generarTokenOp, RE_NOMBRE_PUNTO } from '../../api/puntos'
import { Boton } from '../ui/Boton'
import { Modal } from '../ui/Modal'

export interface PropsModalAltaPunto {
  abierto: boolean
  capacidad?: Record<string, number>
  onCerrar: () => void
  onCreado: (opId: string, nombre: string) => void
}

/** Modal «Agregar punto» con todos los campos de form_nuevo (nombre, modo VPN/directo, IP LAN). */
export function ModalAltaPunto({ abierto, capacidad, onCerrar, onCreado }: PropsModalAltaPunto) {
  const [nombre, setNombre] = React.useState('')
  const [modo, setModo] = React.useState<'vpn' | 'directo'>('vpn')
  const [mkIp, setMkIp] = React.useState('')
  const [tokenOp, setTokenOp] = React.useState(() => generarTokenOp())
  const [errorForm, setErrorForm] = React.useState<string | null>(null)

  React.useEffect(() => {
    if (abierto) {
      setNombre('')
      setModo('vpn')
      setMkIp('')
      setTokenOp(generarTokenOp())
      setErrorForm(null)
    }
  }, [abierto])

  const mutCrear = useMutation({
    mutationFn: () =>
      crearPunto({
        nombre: nombre.trim(),
        modo,
        ...(modo === 'directo' ? { mk_ip: mkIp.trim() } : {}),
        op: tokenOp,
      }),
    onSuccess: (res) => {
      onCreado(res.op_id, nombre.trim())
    },
    onError: (err) => {
      setTokenOp(generarTokenOp())
      setErrorForm(err instanceof ErrorApi ? err.mensaje : 'No se pudo crear el punto.')
    },
  })

  const alEnviar = (e: React.FormEvent) => {
    e.preventDefault()
    const limpio = nombre.trim()
    if (!RE_NOMBRE_PUNTO.test(limpio)) {
      setErrorForm(
        'El nombre solo admite minúsculas, números y guiones, de 2 a 31 caracteres, empezando por letra o número (p. ej. norte).',
      )
      return
    }
    if (modo === 'directo' && !mkIp.trim()) {
      setErrorForm('Para la conexión directa escribe la IP del MikroTik en la red local (p. ej. 192.168.88.1).')
      return
    }
    setErrorForm(null)
    mutCrear.mutate()
  }

  const cabenReducido = typeof capacidad?.reducido === 'number' ? capacidad.reducido : null

  return (
    <Modal
      abierto={abierto}
      onCerrar={onCerrar}
      titulo="Agregar punto"
      descripcion="Crea un punto nuevo con su Suricata y su VPN (o directo por la red local)."
      tamano="md"
      pie={
        <>
          <Boton variante="contorno" onClick={onCerrar} disabled={mutCrear.isPending}>
            Cancelar
          </Boton>
          <Boton type="submit" form="form-alta-punto" disabled={mutCrear.isPending}>
            {mutCrear.isPending ? 'Creando…' : 'Crear punto'}
          </Boton>
        </>
      }
    >
      <form id="form-alta-punto" onSubmit={alEnviar} className="space-y-4">
        <div className="space-y-1.5">
          <label htmlFor="alta-nombre" className="block text-xs font-semibold text-ink">
            Nombre del punto{' '}
            <span className="font-normal text-ink-3">(minúsculas, números y guiones; p. ej. norte)</span>
          </label>
          <input
            id="alta-nombre"
            name="nombre"
            type="text"
            required
            maxLength={31}
            autoComplete="off"
            value={nombre}
            onChange={(e) => setNombre(e.target.value.toLowerCase())}
            placeholder="norte"
            className="h-9 w-full rounded-[8px] border border-line bg-surface px-3 text-sm text-ink placeholder:text-ink-3 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50"
          />
        </div>

        <fieldset className="space-y-2">
          <legend className="text-xs font-semibold text-ink">Conexión del MikroTik</legend>
          <label className="flex cursor-pointer items-start gap-2.5 rounded-[10px] border border-line bg-surface-2/60 p-2.5 text-sm">
            <input
              type="radio"
              name="modo"
              value="vpn"
              checked={modo === 'vpn'}
              onChange={() => setModo('vpn')}
              className="mt-0.5 accent-brand"
            />
            <span>
              <span className="font-medium text-ink">Por VPN</span>{' '}
              <span className="text-xs text-ink-2">
                (recomendado: el MikroTik puede estar en cualquier sitio)
              </span>
            </span>
          </label>
          <label className="flex cursor-pointer items-start gap-2.5 rounded-[10px] border border-line bg-surface-2/60 p-2.5 text-sm">
            <input
              type="radio"
              name="modo"
              value="directo"
              checked={modo === 'directo'}
              onChange={() => setModo('directo')}
              className="mt-0.5 accent-brand"
            />
            <span>
              <span className="font-medium text-ink">Directa, sin VPN</span>{' '}
              <span className="text-xs text-ink-2">
                (solo si el MikroTik está en la misma red local que este servidor)
              </span>
            </span>
          </label>
        </fieldset>

        {modo === 'directo' && (
          <div className="space-y-1.5">
            <label htmlFor="alta-mk-ip" className="block text-xs font-semibold text-ink">
              IP del MikroTik en la red local{' '}
              <span className="font-normal text-ink-3">(privada, p. ej. 192.168.88.1)</span>
            </label>
            <input
              id="alta-mk-ip"
              name="mk_ip"
              type="text"
              maxLength={15}
              autoComplete="off"
              inputMode="decimal"
              value={mkIp}
              onChange={(e) => setMkIp(e.target.value)}
              placeholder="192.168.88.1"
              className="h-9 w-full rounded-[8px] border border-line bg-surface px-3 font-mono text-sm text-ink placeholder:text-ink-3 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50"
            />
            <p className="text-xs text-ink-2">
              Sin VPN, el espejo va sin cifrar por la red local y solo se acepta desde esa IP.
            </p>
          </div>
        )}

        {errorForm && (
          <div
            role="alert"
            className="rounded-[10px] border border-[#f3c4c4] bg-bad-soft px-3 py-2 text-xs font-medium text-bad dark:border-bad/30"
          >
            {errorForm}
          </div>
        )}

        <div className="space-y-1 text-xs text-ink-2">
          {cabenReducido !== null && (
            <p>
              Caben ahora en el servidor:{' '}
              <span className="font-semibold text-ink">
                {cabenReducido} punto{cabenReducido === 1 ? '' : 's'} más
              </span>
              .
            </p>
          )}
          <p>
            Los prefijos de abonados se ponen solos (todas las redes privadas y el CGNAT); si hace falta, se
            cambian luego en la ficha del punto.
          </p>
        </div>
      </form>
    </Modal>
  )
}
