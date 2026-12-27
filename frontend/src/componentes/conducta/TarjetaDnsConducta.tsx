import type { ConductaDns } from '../../api/lectura'
import { Chip, type VarianteChip } from '../ui/Chip'
import { Copiar } from '../ui/Copiar'
import { EstadoVacio, Tabla, Td, Th } from '../ui/Tabla'
import { Tarjeta, TarjetaCabecera, TarjetaCuerpo, TarjetaTitulo } from '../ui/Tarjeta'

/** «2026-12-24» → «24/12/2026»; sin día, «—». */
function formatearDia(dia: string | null | undefined): string {
  if (!dia) return '—'
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(dia)
  return m ? `${m[3]}/${m[2]}/${m[1]}` : dia
}

function varianteFuente(fuente: string): VarianteChip {
  if (fuente === 'phishing' || fuente === 'malware') return 'bad'
  if (fuente === 'ia') return 'warn'
  return 'default'
}

interface Props {
  dns?: ConductaDns
  dias?: number
  esTodos: boolean
  nombresPuntos: Map<string, string>
}

/** Sección DNS del reporte de conducta: consultas de los abonados a dominios que bloquea el DNS del IDS. */
export function TarjetaDnsConducta({ dns, dias, esTodos, nombresPuntos }: Props) {
  const conDatos = dns && dns.hay_datos ? dns : null
  const nombreFuente = new Map((conDatos?.por_fuente ?? []).map((f) => [f.fuente, f.nombre]))
  return (
    <Tarjeta id="conducta-dns" className="overflow-hidden">
      <TarjetaCabecera>
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <TarjetaTitulo>DNS: consultas a dominios bloqueados</TarjetaTitulo>
            <Chip variante={conDatos ? 'warn' : 'muted'}>
              {(conDatos?.total ?? 0).toLocaleString('es-EC')}
            </Chip>
          </div>
          <p className="text-xs text-ink-2">
            Lo que los abonados preguntaron al DNS{dias ? ` en los últimos ${dias} días` : ''} y que está en lo
            que bloquea el DNS del IDS (IA, feeds de malware y C2, phishing y tus listas). Sale de las consultas
            que ve Suricata en el espejo: el DNS no guarda consultas por cliente. Si el abonado usa otro DNS, la
            consulta aparece igual, pero no se bloqueó.
          </p>
        </div>
      </TarjetaCabecera>

      {!conDatos ? (
        <TarjetaCuerpo>
          <EstadoVacio titulo="Sin datos de DNS para este periodo" />
        </TarjetaCuerpo>
      ) : (
        <>
          <TarjetaCuerpo className="flex flex-wrap items-center gap-2 py-3">
            <span className="text-xs text-ink-2">
              {conDatos.abonados_n.toLocaleString('es-EC')}{' '}
              {conDatos.abonados_n === 1 ? 'abonado' : 'abonados'} · por fuente:
            </span>
            {conDatos.por_fuente.map((f) => (
              <Chip key={f.fuente} variante={varianteFuente(f.fuente)} data-prueba="dns-fuente">
                {f.nombre}: {f.consultas.toLocaleString('es-EC')}
              </Chip>
            ))}
          </TarjetaCuerpo>

          <Tabla pareja id="conducta-dns-dominios" aria-label="Dominios bloqueados más consultados">
            <thead>
              <tr>
                <Th peso={2.4}>Dominio bloqueado</Th>
                <Th peso={1.5}>Fuente</Th>
                <Th peso={0.9}>Consultas</Th>
                <Th peso={0.9}>Abonados</Th>
                <Th peso={1}>Primera vez</Th>
                <Th peso={1}>Última vez</Th>
              </tr>
            </thead>
            <tbody>
              {conDatos.top.map((d) => (
                <tr key={`${d.fuente}-${d.dominio}`}>
                  <Td encoge valor={d.dominio} title={d.dominio}>
                    <span className="font-mono text-xs">{d.dominio}</span>
                  </Td>
                  <Td valor={d.nombre}>
                    <Chip variante={varianteFuente(d.fuente)}>{d.nombre}</Chip>
                  </Td>
                  <Td className="font-mono font-semibold" valor={d.consultas}>
                    {d.consultas.toLocaleString('es-EC')}
                  </Td>
                  <Td className="font-mono" valor={d.abonados}>
                    {d.abonados.toLocaleString('es-EC')}
                  </Td>
                  <Td className="font-mono text-xs text-ink-2" valor={d.primera}>
                    {formatearDia(d.primera)}
                  </Td>
                  <Td className="font-mono text-xs text-ink-2" valor={d.ultima}>
                    {formatearDia(d.ultima)}
                  </Td>
                </tr>
              ))}
            </tbody>
          </Tabla>

          <Tabla pareja id="conducta-dns-abonados" aria-label="Abonados que consultaron dominios bloqueados">
            <thead>
              <tr>
                <Th peso={1.2}>Abonado</Th>
                {esTodos && <Th peso={1.3}>Punto</Th>}
                <Th peso={0.9}>Consultas</Th>
                <Th peso={1.6} sinOrden>
                  Fuentes
                </Th>
                <Th peso={2.2}>Dominio más consultado</Th>
                <Th peso={1}>Última vez</Th>
              </tr>
            </thead>
            <tbody>
              {conDatos.abonados.map((a, idx) => (
                <tr key={`${a.ip}-${a.nodo ?? ''}-${idx}`}>
                  <Td valor={a.ip}>
                    <Copiar texto={a.ip} flotante />
                  </Td>
                  {esTodos && (
                    <Td valor={a.nodo ?? ''}>
                      {a.nodo ? <Chip variante="nodo">{nombresPuntos.get(a.nodo) ?? a.nodo}</Chip> : '—'}
                    </Td>
                  )}
                  <Td className="font-mono font-semibold" valor={a.consultas}>
                    {a.consultas.toLocaleString('es-EC')}
                  </Td>
                  <Td encoge title={a.fuentes.map((f) => nombreFuente.get(f) ?? f).join(', ')}>
                    <span className="inline-flex max-w-full items-center gap-1">
                      {a.fuentes.slice(0, 2).map((f) => (
                        <Chip key={f} variante={varianteFuente(f)}>
                          {nombreFuente.get(f) ?? f}
                        </Chip>
                      ))}
                      {a.fuentes.length > 2 && <Chip variante="muted">+{a.fuentes.length - 2}</Chip>}
                    </span>
                  </Td>
                  <Td encoge valor={a.dominio} title={a.dominio}>
                    <span className="font-mono text-xs">{a.dominio || '—'}</span>
                  </Td>
                  <Td className="font-mono text-xs text-ink-2" valor={a.ultima ?? ''}>
                    {formatearDia(a.ultima)}
                  </Td>
                </tr>
              ))}
            </tbody>
          </Tabla>
        </>
      )}
    </Tarjeta>
  )
}
