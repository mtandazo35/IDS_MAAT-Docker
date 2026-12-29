import * as React from 'react'
import {
  useCrearExclusion,
  useEditarExclusion,
  type ExclusionRegla,
} from '../../api/proteccion'
import { useSesion } from '../../contexto/SesionContexto'
import { Boton } from '../ui/Boton'
import { Modal } from '../ui/Modal'

export interface PropsExclusionModal {
  abierto: boolean
  regla: ExclusionRegla | null
  onCerrar: () => void
  onResultado: (ok: boolean, mensaje: string) => void
}

/** Modal para agregar o editar una exclusión de Suricata. */
export function ExclusionModal({
  abierto,
  regla,
  onCerrar,
  onResultado,
}: PropsExclusionModal) {
  const { sesion } = useSesion()
  const crearMut = useCrearExclusion()
  const editarMut = useEditarExclusion()

  const esEdicion = Boolean(regla?.id)
  const [tipo, setTipo] = React.useState<'dst' | 'src'>('dst')
  const [ip, setIp] = React.useState('')
  const [nodo, setNodo] = React.useState('')
  const [puertosTxt, setPuertosTxt] = React.useState('')
  const [sid, setSid] = React.useState('')
  const [vigencia, setVigencia] = React.useState('0')
  const [motivo, setMotivo] = React.useState('')
  const [errorLocal, setErrorLocal] = React.useState('')

  React.useEffect(() => {
    if (!abierto) return
    setErrorLocal('')
    if (regla) {
      setTipo(regla.tipo === 'src' ? 'src' : 'dst')
      setIp(regla.ip || '')
      setNodo(regla.nodo || '')
      setPuertosTxt((regla.puertos || []).join(', '))
      setSid(regla.sid || '')
      setVigencia(regla.hasta ? 'keep' : '0')
      setMotivo(regla.motivo || '')
    } else {
      setTipo('dst')
      setIp('')
      setNodo('')
      setPuertosTxt('')
      setSid('')
      setVigencia('0')
      setMotivo('')
    }
  }, [abierto, regla])

  const restantesH =
    regla?.hasta && regla.hasta > 0
      ? Math.max(1, Math.floor((regla.hasta - Date.now() / 1000) / 3600))
      : 0

  const ocupado = crearMut.isPending || editarMut.isPending

  const guardar = async (e: React.FormEvent) => {
    e.preventDefault()
    setErrorLocal('')
    const ipLimpia = ip.trim()
    if (!ipLimpia) {
      setErrorLocal('Indica una IP válida.')
      return
    }
    const puertos: number[] = []
    for (const parte of puertosTxt.replace(/;/g, ',').split(',')) {
      const p = parte.trim()
      if (!p) continue
      const num = Number(p)
      if (!Number.isInteger(num) || num <= 0 || num >= 65536) {
        setErrorLocal(`Puerto inválido: ${p}`)
        return
      }
      puertos.push(num)
    }

    const cuerpo = {
      tipo,
      ip: ipLimpia,
      nodo,
      puertos,
      sid: sid.trim(),
      vigencia,
      motivo: motivo.trim(),
    }

    try {
      const res =
        esEdicion && regla?.id
          ? await editarMut.mutateAsync({ id: regla.id, cuerpo })
          : await crearMut.mutateAsync(cuerpo)
      onCerrar()
      onResultado(true, res.mensaje)
    } catch (err) {
      setErrorLocal(err instanceof Error ? err.message : 'No se pudo guardar la exclusión.')
    }
  }

  return (
    <Modal
      abierto={abierto}
      onCerrar={onCerrar}
      titulo={esEdicion ? 'Editar exclusión' : 'Agregar exclusión'}
      descripcion="Una exclusión silencia lo que elijas en el panel y en los reportes."
      tamano="md"
      pie={
        <>
          <Boton variante="contorno" onClick={onCerrar} disabled={ocupado}>
            Cancelar
          </Boton>
          <Boton type="submit" form="form-exclusion" disabled={ocupado}>
            {ocupado ? 'Guardando…' : esEdicion ? 'Guardar cambios' : 'Agregar'}
          </Boton>
        </>
      }
    >
      <form id="form-exclusion" onSubmit={guardar} className="space-y-3 text-sm">
        {errorLocal && (
          <p role="alert" className="rounded-[8px] border border-[#f3c4c4] bg-bad-soft px-3 py-2 text-xs text-bad dark:border-bad/30">
            {errorLocal}
          </p>
        )}

        <label className="block space-y-1">
          <span className="font-medium text-ink-2">Tipo</span>
          <select
            value={tipo}
            onChange={(e) => setTipo(e.target.value as 'dst' | 'src')}
            className="h-9 w-full rounded-[8px] border border-line bg-surface px-3 text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50"
          >
            <option value="dst">Destino (a dónde va)</option>
            <option value="src">Origen (de donde sale)</option>
          </select>
        </label>

        <label className="block space-y-1">
          <span className="font-medium text-ink-2">IP</span>
          <input
            type="text"
            value={ip}
            onChange={(e) => setIp(e.target.value)}
            placeholder="192.0.2.10"
            required
            className="h-9 w-full rounded-[8px] border border-line bg-surface px-3 font-mono text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50"
          />
        </label>

        <label className="block space-y-1">
          <span className="font-medium text-ink-2">Punto</span>
          <select
            value={nodo}
            onChange={(e) => setNodo(e.target.value)}
            className="h-9 w-full rounded-[8px] border border-line bg-surface px-3 text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50"
          >
            <option value="">Todos los puntos</option>
            {(sesion?.puntos ?? []).map((pt) => (
              <option key={pt.id} value={pt.id}>
                {pt.nombre} ({pt.id})
              </option>
            ))}
          </select>
        </label>

        <label className="block space-y-1">
          <span className="font-medium text-ink-2">Puertos</span>
          <input
            type="text"
            value={puertosTxt}
            onChange={(e) => setPuertosTxt(e.target.value)}
            placeholder="53, 161 (vacío = todos)"
            className="h-9 w-full rounded-[8px] border border-line bg-surface px-3 font-mono text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50"
          />
        </label>

        <label className="block space-y-1">
          <span className="font-medium text-ink-2">Firma (SID)</span>
          <input
            type="text"
            value={sid}
            onChange={(e) => setSid(e.target.value)}
            placeholder="p.ej. 2027865 (vacío = cualquiera)"
            className="h-9 w-full rounded-[8px] border border-line bg-surface px-3 font-mono text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50"
          />
        </label>

        <label className="block space-y-1">
          <span className="font-medium text-ink-2">Vigencia</span>
          <select
            value={vigencia}
            onChange={(e) => setVigencia(e.target.value)}
            className="h-9 w-full rounded-[8px] border border-line bg-surface px-3 text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50"
          >
            {esEdicion && regla?.hasta ? (
              <option value="keep">Mantener (~{restantesH} h restantes)</option>
            ) : null}
            <option value="0">Permanente</option>
            <option value="24">24 horas</option>
            <option value="168">7 días</option>
            <option value="720">30 días</option>
          </select>
        </label>

        <label className="block space-y-1">
          <span className="font-medium text-ink-2">Motivo</span>
          <input
            type="text"
            value={motivo}
            onChange={(e) => setMotivo(e.target.value)}
            placeholder="Falso positivo / DNS interno / monitoreo SNMP"
            className="h-9 w-full rounded-[8px] border border-line bg-surface px-3 text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50"
          />
        </label>
      </form>
    </Modal>
  )
}
