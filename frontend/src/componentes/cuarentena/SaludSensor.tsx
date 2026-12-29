import type { SaludSensor as DatosSalud } from '../../api/proteccion'
import { statsCallado, textoEdad, textoPct, varianteDescarte } from '../../lib/descarte'
import { formatearFecha } from '../../lib/fechas'
import { Chip, type VarianteChip } from '../ui/Chip'
import { Punto, type TonoPunto } from '../ui/Punto'
import { Tarjeta } from '../ui/Tarjeta'

export interface PropsSaludSensor {
  sensor: DatosSalud | null | undefined
  /** Cada cuánto se regenera el reporte (s): pasado el doble, «Reporte: hace N min» sale en ámbar. */
  refrescoS?: number
}

const TONO: Record<string, TonoPunto> = { ok: 'ok', warn: 'warn', down: 'bad' }

/** Tarjeta «Salud del sensor» de Cuarentena: si está VIENDO tráfico, con pérdidas, si el reporte
 * está fresco y si los servicios están vivos (se mide cada ~60 s). */
export function SaludSensor({ sensor, refrescoS = 300 }: PropsSaludSensor) {
  if (!sensor) {
    return (
      <Tarjeta className="px-4 py-3" data-prueba="salud-sensor">
        <Punto tono="muted">
          <b className="text-ink">Salud del sensor</b>
          <span className="text-ink-2">— aún sin medición (vuelve en ~1 min)</span>
        </Punto>
      </Tarjeta>
    )
  }

  const chips: { texto: string; variante: VarianteChip }[] = []
  chips.push(
    sensor.suricata
      ? { texto: 'Suricata activo', variante: 'muted' }
      : { texto: 'Suricata DETENIDO', variante: 'bad' },
  )
  if (sensor.tzsp_mode) {
    chips.push(
      sensor.tzsp
        ? { texto: 'Receptor TZSP activo', variante: 'muted' }
        : { texto: 'Receptor TZSP CAÍDO', variante: 'bad' },
    )
  }
  if (sensor.ifaces && sensor.ifaces.length > 0) {
    chips.push({ texto: `Captura: ${sensor.ifaces.join(', ')}`, variante: 'muted' })
  }
  if (typeof sensor.pps === 'number') {
    chips.push({
      texto: `Tráfico: ${Math.round(sensor.pps).toLocaleString('es-EC')} pkts/s`,
      variante: sensor.pps >= 1 ? 'muted' : 'warn',
    })
  }
  // issue #12: el descarte real (diferencias entre stats); sin dato fiable, «N/D», nunca 0 %
  const pct =
    sensor.descarte?.pct ?? (typeof sensor.drop_ratio === 'number' ? sensor.drop_ratio * 100 : null)
  chips.push({
    texto: `Pérdidas: ${textoPct(pct)}`,
    variante: varianteDescarte(sensor.descarte?.nivel),
  })
  // lo que se pierde antes de la captura (receptor TZSP): solo si el panel ya lo mide
  if (sensor.descarte_tzsp) {
    chips.push({
      texto: `Antes de la captura: ${textoPct(sensor.descarte_tzsp.pct)}`,
      variante: varianteDescarte(sensor.descarte_tzsp.nivel),
    })
  }
  if (sensor.stats_edad !== undefined) {
    chips.push({
      texto: `Estadísticas: ${textoEdad(sensor.stats_edad)}`,
      variante: statsCallado(sensor.stats_edad) ? 'warn' : 'muted',
    })
  }
  if (typeof sensor.reglas_ts === 'number' && sensor.reglas_ts > 0) {
    chips.push({
      texto: `Reglas del ${formatearFecha(sensor.reglas_ts)}`,
      // se actualizan solas cada día: más de 3 días sin hacerlo es que algo falla
      variante: (sensor.reglas_edad ?? 0) > 3 * 86400 ? 'warn' : 'muted',
    })
  }
  if (typeof sensor.reporte_edad === 'number') {
    chips.push({
      texto: `Reporte: hace ${Math.floor(sensor.reporte_edad / 60)} min`,
      variante: sensor.reporte_edad > 2 * refrescoS ? 'warn' : 'muted',
    })
  }
  const hace = sensor.ts ? Math.max(0, Math.floor(Date.now() / 1000 - sensor.ts)) : null

  return (
    <Tarjeta className="space-y-2.5 px-4 py-3" data-prueba="salud-sensor">
      <Punto tono={TONO[sensor.nivel ?? ''] ?? 'warn'} late={sensor.nivel !== 'ok'} className="flex-wrap whitespace-normal">
        <b className="text-ink">{sensor.titulo || 'Salud del sensor'}</b>
        {hace !== null && <span className="text-ink-2">— medido hace {hace} s</span>}
      </Punto>
      <div className="flex flex-wrap gap-2">
        {chips.map((c) => (
          <Chip key={c.texto} variante={c.variante}>
            {c.texto}
          </Chip>
        ))}
      </div>
    </Tarjeta>
  )
}
