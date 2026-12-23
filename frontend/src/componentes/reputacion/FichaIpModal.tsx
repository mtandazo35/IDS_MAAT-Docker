import * as React from 'react'
import { Flag } from 'lucide-react'
import {
  useDenunciarIp,
  useReputacionFicha,
  type DatosIpReputacion,
} from '../../api/proteccion'
import { useSesion } from '../../contexto/SesionContexto'
import { Boton } from '../ui/Boton'
import { Chip } from '../ui/Chip'
import { Copiar } from '../ui/Copiar'
import { Modal } from '../ui/Modal'

export const AIDB_CATS: Record<number, string> = {
  1: 'DNS comprometido',
  2: 'Envenenamiento de DNS',
  3: 'Pedidos fraudulentos',
  4: 'Ataque DDoS',
  5: 'Fuerza bruta FTP',
  6: 'Ping de la muerte',
  7: 'Phishing',
  8: 'Fraude VoIP',
  9: 'Proxy abierto o Tor',
  10: 'Spam web',
  11: 'Spam de correo',
  12: 'Spam en blogs',
  13: 'IP de VPN',
  14: 'Escaneo de puertos',
  15: 'Hackeo',
  16: 'Inyección SQL',
  17: 'Suplantación de remitente',
  18: 'Fuerza bruta',
  19: 'Bot web abusivo',
  20: 'Host comprometido',
  21: 'Ataque a aplicación web',
  22: 'SSH',
  23: 'Dirigido a IoT',
}

const AIDB_REMEDIO: Record<number, string> = {
  4: 'Equipo dentro participando en una botnet: buscar el CPE y ponerlo en cuarentena.',
  5: 'Hay un FTP expuesto a internet. Cerrarlo o limitarlo por origen.',
  7: 'Alojamiento de phishing: revisar hosting/servidor propio en esa IP.',
  9: 'Proxy abierto: revisar NAT y puertos redirigidos sin querer.',
  11: 'Salida de spam: bloquear 25/tcp saliente salvo tu servidor de correo.',
  14: 'Alguien detrás de esa IP escanea internet: casi siempre un equipo infectado.',
  16: 'Aplicación web expuesta siendo usada para atacar: revisar el servidor.',
  18: 'Fuerza bruta de credenciales: cerrar el acceso remoto o limitarlo por origen.',
  20: 'Equipo comprometido: aislarlo y limpiarlo, no solo bloquearlo.',
  21: 'Servicio web expuesto (router, cámara, panel) usado para atacar.',
  22: 'SSH abierto a internet: cerrarlo desde la WAN o mover/limitar el puerto.',
  23: 'Cámara, DVR o IoT expuesto: firmware y credenciales por defecto.',
}

export function varianteScore(score: number): 'ok' | 'warn' | 'bad' {
  if (score === 0) return 'ok'
  if (score < 75) return 'warn'
  return 'bad'
}

export function formatearFechaEc(iso?: string): string {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toLocaleString('es-EC', {
    dateStyle: 'short',
    timeStyle: 'short',
    timeZone: 'America/Guayaquil',
  })
}

export function FichaIpContenido({
  datos,
  ipFallback,
  onDenunciar,
}: {
  datos: DatosIpReputacion
  ipFallback?: string
  onDenunciar?: (ip: string) => void
}) {
  const { puede } = useSesion()
  const ip = datos.ip || ipFallback || ''
  const cats = datos.cats ?? []
  const remedios = React.useMemo(() => {
    const out: string[] = []
    for (const [c] of cats) {
      const r = AIDB_REMEDIO[Number(c)]
      if (r && !out.includes(r)) out.push(r)
    }
    return out.slice(0, 5)
  }, [cats])

  const meta = [datos.isp || 'operador desconocido', datos.pais, datos.uso, datos.dominio]
    .filter(Boolean)
    .join(' · ')

  const cuando = datos.ts
    ? new Date(datos.ts * 1000).toLocaleString('es-EC', {
        day: '2-digit',
        month: '2-digit',
        hour: '2-digit',
        minute: '2-digit',
        hour12: false,
        timeZone: 'America/Guayaquil',
      })
    : '—'

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <Copiar texto={ip} className="text-base font-bold text-ink" />
        <Chip variante={varianteScore(datos.score)}>
          Confianza de abuso {datos.score}%
        </Chip>
        {datos.tor && <Chip variante="warn">Nodo Tor</Chip>}
        {datos.blanca && <Chip variante="ok">Lista blanca</Chip>}
        <span className="ml-auto text-xs text-ink-3">última verificación: {cuando}</span>
      </div>

      <p className="text-sm text-ink-2">{meta}</p>

      <div className="flex flex-wrap items-center justify-between gap-2 text-sm text-ink">
        <div>
          <strong>{datos.reportes.toLocaleString('es-EC')}</strong> denuncias de{' '}
          <strong>{datos.denunciantes.toLocaleString('es-EC')}</strong> denunciantes distintos
          {datos.ultimo ? ` · última ${formatearFechaEc(datos.ultimo)}` : ''}
        </div>
        {puede('reputacion.denunciar') && onDenunciar && (
          <Boton variante="contorno" tamano="sm" onClick={() => onDenunciar(ip)}>
            <Flag className="size-3.5" />
            Denunciar a AbuseIPDB
          </Boton>
        )}
      </div>

      <div className="flex flex-wrap gap-1.5">
        {cats.length === 0 ? (
          <span className="text-xs text-ink-3">Sin denuncias en 90 días</span>
        ) : (
          cats.map(([c, n]) => (
            <Chip key={c} variante="muted">
              {AIDB_CATS[Number(c)] || `categoría ${c}`} <strong>{n}</strong>
            </Chip>
          ))
        )}
      </div>

      {remedios.length > 0 && (
        <div className="rounded-[10px] border border-line bg-surface-2 p-3 text-sm">
          <div className="font-semibold text-ink">Qué suele haber detrás</div>
          <ul className="mt-1 list-disc space-y-0.5 pl-5 text-xs text-ink-2">
            {remedios.map((r) => (
              <li key={r}>{r}</li>
            ))}
          </ul>
        </div>
      )}

      {datos.ejemplos && datos.ejemplos.length > 0 && (
        <details className="rounded-[10px] border border-line p-3 text-xs">
          <summary className="cursor-pointer font-semibold text-ink">
            Texto de las denuncias ({datos.ejemplos.length})
          </summary>
          <ul className="mt-2 list-disc space-y-1 pl-5 font-mono text-ink-2">
            {datos.ejemplos.map((e, i) => (
              <li key={i}>{e}</li>
            ))}
          </ul>
        </details>
      )}
    </div>
  )
}

export function FichaIpModal({
  ip,
  onCerrar,
  onDenunciar,
}: {
  ip: string | null
  onCerrar: () => void
  onDenunciar: (ip: string) => void
}) {
  const { nodoActivo } = useSesion()
  const { data, isLoading, error } = useReputacionFicha(ip, nodoActivo)

  return (
    <Modal
      abierto={Boolean(ip)}
      onCerrar={onCerrar}
      titulo={`Detalle de IP ${ip || ''}`}
      tamano="lg"
    >
      {isLoading && <p className="text-sm text-ink-2">Consultando en AbuseIPDB…</p>}
      {error && (
        <p className="text-sm text-bad">
          {error instanceof Error ? error.message : 'No se pudo consultar la IP.'}
        </p>
      )}
      {data && <FichaIpContenido datos={data.datos} ipFallback={data.ip} onDenunciar={onDenunciar} />}
    </Modal>
  )
}

export function DenunciarIpModal({
  ip,
  onCerrar,
  onResultado,
}: {
  ip: string | null
  onCerrar: () => void
  onResultado: (ok: boolean, mensaje: string) => void
}) {
  const denunciarMut = useDenunciarIp()
  const [firma, setFirma] = React.useState('')
  const [dport, setDport] = React.useState('')
  const [proto, setProto] = React.useState('tcp')
  const [n, setN] = React.useState('1')

  const enviar = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!ip) return
    try {
      const res = await denunciarMut.mutateAsync({ ip, firma, dport, proto, n })
      onCerrar()
      onResultado(true, res.mensaje)
    } catch (err) {
      onCerrar()
      onResultado(false, err instanceof Error ? err.message : 'No se pudo enviar la denuncia.')
    }
  }

  return (
    <Modal
      abierto={Boolean(ip)}
      onCerrar={onCerrar}
      titulo={`Denunciar ${ip || ''} a AbuseIPDB`}
      tamano="sm"
      pie={
        <>
          <Boton variante="contorno" onClick={onCerrar} disabled={denunciarMut.isPending}>
            Cancelar
          </Boton>
          <Boton
            type="submit"
            form="form-denunciar-ip"
            variante="peligro"
            disabled={denunciarMut.isPending}
          >
            {denunciarMut.isPending ? 'Enviando…' : 'Denunciar'}
          </Boton>
        </>
      }
    >
      <form id="form-denunciar-ip" onSubmit={enviar} className="space-y-3 text-sm">
        <label className="block space-y-1">
          <span className="font-medium text-ink-2">Firma o motivo</span>
          <input
            type="text"
            value={firma}
            onChange={(e) => setFirma(e.target.value)}
            placeholder="ET SCAN Potential SSH Scan"
            className="h-9 w-full rounded-[8px] border border-line bg-surface px-3 text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50"
          />
        </label>
        <div className="grid grid-cols-3 gap-2">
          <label className="block space-y-1">
            <span className="font-medium text-ink-2">Puerto</span>
            <input
              type="text"
              value={dport}
              onChange={(e) => setDport(e.target.value)}
              placeholder="22"
              className="h-9 w-full rounded-[8px] border border-line bg-surface px-3 font-mono text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50"
            />
          </label>
          <label className="block space-y-1">
            <span className="font-medium text-ink-2">Proto</span>
            <input
              type="text"
              value={proto}
              onChange={(e) => setProto(e.target.value)}
              className="h-9 w-full rounded-[8px] border border-line bg-surface px-3 font-mono text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50"
            />
          </label>
          <label className="block space-y-1">
            <span className="font-medium text-ink-2">Alertas</span>
            <input
              type="number"
              min={0}
              value={n}
              onChange={(e) => setN(e.target.value)}
              className="h-9 w-full rounded-[8px] border border-line bg-surface px-3 font-mono text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50"
            />
          </label>
        </div>
      </form>
    </Modal>
  )
}
