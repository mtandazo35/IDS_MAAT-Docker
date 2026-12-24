import * as React from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { ErrorApi } from '../../api/cliente'
import type { AtacantesPunto } from '../../api/ajustes'
import { accionAtacantesPunto, generarTokenOp } from '../../api/puntos'
import { Aviso, type TonoAviso } from '../ui/Aviso'
import { Boton } from '../ui/Boton'
import { Chip } from '../ui/Chip'
import { Confirmar } from '../ui/Confirmar'
import { Tabla, Td, Th } from '../ui/Tabla'
import { Tarjeta, TarjetaCabecera, TarjetaCuerpo, TarjetaTitulo } from '../ui/Tarjeta'

const MODOS: { valor: AtacantesPunto['modo']; texto: string }[] = [
  { valor: '', texto: 'Apagado' },
  { valor: 'auto', texto: 'Automático (cada 15 min)' },
  { valor: 'manual', texto: 'Solo a mano' },
]

/** «Atacantes de internet por punto» (Ajustes → MikroTik): el modo de cada punto y «Enviar ahora» sin
 * ir a su ficha. Cada fila usa la misma orden y el mismo permiso que la ficha (PUT …/atacantes). */
export function TablaAtacantesPuntos({ filas, lista }: { filas: AtacantesPunto[]; lista: string }) {
  const queryClient = useQueryClient()
  const [modos, setModos] = React.useState<Record<string, AtacantesPunto['modo']>>({})
  const [ocupado, setOcupado] = React.useState<string | null>(null)
  const [apagar, setApagar] = React.useState<AtacantesPunto | null>(null)
  const [aviso, setAviso] = React.useState<{ titulo: string; mensaje: string; tono: TonoAviso } | null>(null)

  const modoDe = (f: AtacantesPunto) => modos[f.id] ?? f.modo

  const ejecutar = async (f: AtacantesPunto, accion: 'guardar' | 'enviar') => {
    setOcupado(f.id)
    try {
      const res = await accionAtacantesPunto(f.id, {
        accion,
        ...(accion === 'guardar' ? { modo: modoDe(f) } : {}),
        op: generarTokenOp(),
      })
      setAviso({
        titulo: accion === 'enviar' ? 'Enviado al MikroTik' : 'Guardado',
        mensaje: res.mensaje,
        tono: 'ok',
      })
      setModos((prev) => {
        const sig = { ...prev }
        delete sig[f.id]
        return sig
      })
      void queryClient.invalidateQueries({ queryKey: ['ajustes-mikrotik'] })
      void queryClient.invalidateQueries({ queryKey: ['punto-ficha', f.id] })
    } catch (err) {
      setAviso({
        titulo: 'No se pudo',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'No se pudo completar la acción.',
        tono: 'bad',
      })
    } finally {
      setOcupado(null)
    }
  }

  const guardar = (f: AtacantesPunto) => {
    if (f.modo && !modoDe(f)) {
      setApagar(f)
      return
    }
    void ejecutar(f, 'guardar')
  }

  return (
    <Tarjeta>
      <TarjetaCabecera>
        <div>
          <TarjetaTitulo>Atacantes de internet por punto</TarjetaTitulo>
          <p className="mt-0.5 text-xs text-ink-2">
            Qué punto manda a su MikroTik la lista <code className="font-mono">{lista}</code>.{' '}
            <b>Automático</b>: el panel manda sus atacantes cada 15 min; <b>Solo a mano</b>: cuando pulsas
            «Enviar ahora» (aquí o en Histórico). Activarlo manda ya el primer envío y pone las reglas de arriba
            (salvo con «Nada (solo la lista)»); <b>Apagado</b> quita del router lo que puso el panel. Hace falta
            la API del punto con «Enviar: sí».
          </p>
        </div>
      </TarjetaCabecera>
      <TarjetaCuerpo className="p-0">
        <Tabla pareja id="ajustes-atacantes-puntos">
          <thead>
            <tr>
              <Th peso={1.8}>Punto</Th>
              <Th peso={1.2}>API</Th>
              <Th peso={2.8} sinOrden>Modo</Th>
              <Th peso={1.1}>En el router</Th>
              <Th peso={0.8} sinOrden>Ficha</Th>
            </tr>
          </thead>
          <tbody>
            {filas.map((f) => {
              const modo = modoDe(f)
              return (
                <tr key={f.id}>
                  <Td valor={f.nombre}>
                    <b className="text-ink">{f.nombre}</b> <span className="text-xs text-ink-3">{f.id}</span>
                  </Td>
                  <Td valor={f.api}>
                    {f.api === 'lista' ? (
                      <Chip variante="ok">lista</Chip>
                    ) : f.api === 'falta_clave' ? (
                      <Chip variante="warn">falta usuario o clave</Chip>
                    ) : (
                      <Chip variante="warn">Enviar: no</Chip>
                    )}
                  </Td>
                  <Td>
                    <div className="flex flex-wrap items-center gap-2">
                      <select
                        aria-label={`Modo de ${f.nombre}`}
                        value={modo}
                        onChange={(e) =>
                          setModos((prev) => ({ ...prev, [f.id]: e.target.value as AtacantesPunto['modo'] }))
                        }
                        className="h-8 cursor-pointer rounded-[8px] border border-line bg-surface px-2 text-xs text-ink focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/25"
                      >
                        {MODOS.map((m) => (
                          <option key={m.valor || 'apagado'} value={m.valor}>
                            {m.texto}
                          </option>
                        ))}
                      </select>
                      <Boton
                        tamano="sm"
                        variante="contorno"
                        disabled={ocupado === f.id}
                        onClick={() => guardar(f)}
                      >
                        Guardar
                      </Boton>
                      {f.modo && (
                        <Boton
                          tamano="sm"
                          variante="contorno"
                          disabled={ocupado === f.id}
                          onClick={() => void ejecutar(f, 'enviar')}
                        >
                          Enviar ahora
                        </Boton>
                      )}
                    </div>
                  </Td>
                  <Td valor={f.en_router} className="tabular-nums">
                    {f.en_router ? `${f.en_router} IP(s)` : '—'}
                  </Td>
                  <Td>
                    <Link to={`/puntos/${f.id}#atacantes`} className="text-xs font-semibold text-brand hover:underline">
                      Ficha →
                    </Link>
                  </Td>
                </tr>
              )
            })}
          </tbody>
        </Tabla>
      </TarjetaCuerpo>

      <Confirmar
        abierto={Boolean(apagar)}
        onCerrar={() => setApagar(null)}
        onConfirmar={async () => {
          const f = apagar
          setApagar(null)
          if (f) await ejecutar(f, 'guardar')
        }}
        titulo="Apagar «Cortar atacantes»"
        mensaje="Se quitan del MikroTik de este punto las dos reglas y las IPs que puso el panel. Si el router ya no existe o no tiene API, apágalo desde la ficha del punto con «Apagar sin limpiar el router»."
        textoConfirmar="Apagar"
        peligro
      />
      <Aviso
        abierto={Boolean(aviso)}
        onCerrar={() => setAviso(null)}
        titulo={aviso?.titulo ?? ''}
        mensaje={aviso?.mensaje ?? ''}
        tono={aviso?.tono ?? 'info'}
      />
    </Tarjeta>
  )
}
