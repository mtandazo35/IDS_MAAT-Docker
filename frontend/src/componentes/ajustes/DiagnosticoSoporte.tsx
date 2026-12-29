import { useMutation } from '@tanstack/react-query'
import { FileDown } from 'lucide-react'
import { consultarApi } from '../../api/cliente'
import { useSesion } from '../../contexto/SesionContexto'
import { descargarArchivo } from '../../lib/descargar'
import { armarDiagnostico } from '../../lib/diagnostico'
import { esTactil } from '../../lib/equipo'
import { Boton } from '../ui/Boton'
import { Tarjeta, TarjetaCuerpo, TarjetaTitulo } from '../ui/Tarjeta'

/** Un archivo con el estado del sistema para enviarlo a soporte, sin claves ni datos de abonados. */
export function DiagnosticoSoporte() {
  const { sesion, puede } = useSesion()
  const crear = useMutation({
    mutationFn: async () => {
      // si una parte no responde, el resto del diagnóstico sigue valiendo: es justo cuando más falta hace
      const pedir = (ruta: `/api/v1/${string}`, permitido: boolean) =>
        permitido ? consultarApi<unknown>(ruta).catch(() => null) : Promise.resolve(null)
      const [puntos, actualizacion, suscripcion] = await Promise.all([
        pedir('/api/v1/puntos', puede('puntos.ver')),
        pedir('/api/v1/actualizacion', true),
        pedir('/api/v1/ajustes/suscripcion', true),
      ])
      const ahora = new Date()
      const datos = armarDiagnostico({
        version: sesion?.version ?? '',
        ahora,
        puntos,
        actualizacion,
        suscripcion,
        navegador: {
          agente: navigator.userAgent,
          idioma: navigator.language,
          pantalla: `${window.innerWidth}x${window.innerHeight}`,
          tactil: esTactil(),
        },
      })
      descargarArchivo(
        new Blob([JSON.stringify(datos, null, 2)], { type: 'application/json' }),
        `diagnostico-ids-maat-${ahora.toISOString().slice(0, 10)}.json`,
      )
    },
  })
  return (
    <Tarjeta>
      <TarjetaCuerpo className="flex flex-wrap items-center justify-between gap-3">
        <div className="min-w-0 flex-1 basis-64">
          <TarjetaTitulo>Diagnóstico para soporte</TarjetaTitulo>
          <p className="mt-0.5 text-xs text-ink-2">
            Descarga un archivo con el estado de los puntos y las versiones. No lleva claves, nombres ni direcciones de
            tus abonados.
          </p>
        </div>
        <Boton variante="contorno" disabled={crear.isPending} onClick={() => crear.mutate()}>
          <FileDown aria-hidden="true" />
          {crear.isPending ? 'Preparando…' : 'Descargar diagnóstico'}
        </Boton>
      </TarjetaCuerpo>
    </Tarjeta>
  )
}
