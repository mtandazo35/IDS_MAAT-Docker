import * as React from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Loader2, LockOpen, Plus, ShieldCheck, Trash2 } from 'lucide-react'
import {
  agregarConfianza,
  desbloquearIp,
  quitarConfianza,
  useConfianza,
  type RedConfianza,
} from '../../api/ajustes'
import { ErrorApi } from '../../api/cliente'
import { useSesion } from '../../contexto/SesionContexto'
import { gruposIpv6, ipv4ANumero } from '../../lib/ip'
import { AccionesFila } from '../ui/AccionesFila'
import { Aviso, type TonoAviso } from '../ui/Aviso'
import { Boton } from '../ui/Boton'
import { Chip } from '../ui/Chip'
import { Confirmar } from '../ui/Confirmar'
import { Copiar } from '../ui/Copiar'
import { Punto } from '../ui/Punto'
import { EstadoVacio, Tabla, Td, Th } from '../ui/Tabla'
import { Tarjeta, TarjetaCabecera, TarjetaCuerpo, TarjetaTitulo } from '../ui/Tarjeta'
import { CabeceraAjuste, SinPermisoAjuste } from './CabeceraAjuste'

const COMANDOS_RESCATE = `ids-orq panel confianza agregar <tu-IP-nueva> --nota Casa
ids-orq panel confianza vaciar
ids-orq panel confianza ver`

/** ¿La IP cae en esa entrada (IP suelta o rango CIDR, IPv4 o IPv6)? */
export function ipEnRed(ip: string, red: string): boolean {
  const [base, mascaraTxt] = red.split('/')
  if (mascaraTxt === undefined) return ip.toLowerCase() === base.toLowerCase()
  const g = gruposIpv6(ip)
  const gBase = gruposIpv6(base)
  if (g && gBase) {
    const bits = Number(mascaraTxt)
    if (!Number.isInteger(bits) || bits < 0 || bits > 128) return ip.toLowerCase() === base.toLowerCase()
    return g.every((valor, i) => {
      const resto = 16 - Math.min(16, Math.max(0, bits - i * 16))
      return valor >> resto === gBase[i] >> resto
    })
  }
  const nIp = ipv4ANumero(ip)
  const nBase = ipv4ANumero(base)
  const mascara = Number(mascaraTxt)
  if (nIp === null || nBase === null || !Number.isInteger(mascara) || mascara < 0 || mascara > 32) {
    return ip.toLowerCase() === base.toLowerCase()
  }
  const bloque = 2 ** (32 - mascara)
  return Math.floor(nIp / bloque) === Math.floor(nBase / bloque)
}

/** Sub-ruta `/ajustes/confianza`: lista de IPs/CIDR de confianza para entrar al panel e IPs bloqueadas por fallos. */
export function AjusteConfianza() {
  const { puede, sesion } = useSesion()
  const queryClient = useQueryClient()
  const permitido = puede('ajustes.confianza')

  const consulta = useConfianza(permitido)

  const [ipNueva, setIpNueva] = React.useState('')
  const [notaNueva, setNotaNueva] = React.useState('')
  const [confirmarRestringir, setConfirmarRestringir] = React.useState(false)
  const [redQuitar, setRedQuitar] = React.useState<RedConfianza | null>(null)
  const [aviso, setAviso] = React.useState<{
    titulo: string
    mensaje: string
    tono: TonoAviso
  } | null>(null)

  React.useEffect(() => {
    if (consulta.error) {
      setAviso({
        titulo: 'No se pudieron cargar las IPs de confianza',
        mensaje:
          consulta.error instanceof ErrorApi
            ? consulta.error.mensaje
            : 'Error al consultar las IPs de confianza.',
        tono: 'bad',
      })
    }
  }, [consulta.error])

  const recargar = () => {
    void queryClient.invalidateQueries({ queryKey: ['ajustes-confianza'] })
  }

  const mutAgregar = useMutation({
    mutationFn: () => agregarConfianza(ipNueva.trim(), notaNueva.trim()),
    onSuccess: (res) => {
      setConfirmarRestringir(false)
      setIpNueva('')
      setNotaNueva('')
      recargar()
      setAviso({
        titulo: 'IP agregada a confianza',
        mensaje: res.mensaje || 'Entrada agregada a la lista de confianza.',
        tono: 'ok',
      })
    },
    onError: (err) => {
      setConfirmarRestringir(false)
      setAviso({
        titulo: 'No se pudo agregar',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al agregar la IP o rango.',
        tono: 'bad',
      })
    },
  })

  const mutQuitar = useMutation({
    mutationFn: (red: string) => quitarConfianza(red),
    onSuccess: (res) => {
      setRedQuitar(null)
      recargar()
      setAviso({
        titulo: 'IP quitada de confianza',
        mensaje: res.mensaje || 'Entrada eliminada de la lista de confianza.',
        tono: 'ok',
      })
    },
    onError: (err) => {
      setRedQuitar(null)
      setAviso({
        titulo: 'No se pudo quitar la IP',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al quitar la IP de confianza.',
        tono: 'bad',
      })
    },
  })

  const mutDesbloquear = useMutation({
    mutationFn: (ip: string) => desbloquearIp(ip),
    onSuccess: (res) => {
      recargar()
      setAviso({
        titulo: 'IP desbloqueada',
        mensaje: res.mensaje || 'La IP fue desbloqueada.',
        tono: 'ok',
      })
    },
    onError: (err) => {
      setAviso({
        titulo: 'No se pudo desbloquear',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'Error al desbloquear la IP.',
        tono: 'bad',
      })
    },
  })

  if (!permitido) {
    return <SinPermisoAjuste permiso="ajustes.confianza" />
  }

  const redes = consulta.data?.redes ?? []
  const bloqueos = consulta.data?.bloqueos ?? []
  const restringido = redes.length > 0
  const esUltimaRed = redes.length === 1
  // la IP desde la que entras (la que ve el panel) y la entrada de la lista que la deja pasar
  const miIp = sesion?.ip || ''
  const redMia = miIp ? redes.find((e) => ipEnRed(miIp, e.red))?.red : undefined

  const alEnviarAlta = (e: React.FormEvent) => {
    e.preventDefault()
    if (!ipNueva.trim()) return
    if (!restringido) {
      setConfirmarRestringir(true)
      return
    }
    mutAgregar.mutate()
  }

  return (
    <div className="space-y-5">
      <CabeceraAjuste
        titulo="IPs de confianza y bloqueos"
        icono={ShieldCheck}
        descripcion="Controla desde qué direcciones IP o rangos CIDR se puede abrir el panel, y libera IPs bloqueadas temporalmente por fallar la contraseña."
      />

      {consulta.isLoading ? (
        <Tarjeta>
          <TarjetaCuerpo className="flex items-center justify-center gap-2 py-12 text-sm text-ink-2">
            <Loader2 className="size-4 animate-spin" aria-hidden="true" />
            Cargando IPs de confianza…
          </TarjetaCuerpo>
        </Tarjeta>
      ) : (
        <>
          <Tarjeta>
            <TarjetaCabecera>
              <TarjetaTitulo>Lista de acceso al panel</TarjetaTitulo>
            </TarjetaCabecera>
            <TarjetaCuerpo className="space-y-4">
              <div
                className={
                  restringido
                    ? 'rounded-[10px] border border-ok/30 bg-ok-soft p-3.5 text-xs leading-relaxed text-ink'
                    : 'rounded-[10px] border border-warn/30 bg-warn-soft p-3.5 text-xs leading-relaxed text-ink'
                }
              >
                <Punto tono={restringido ? 'ok' : 'warn'} className="font-bold">
                  {restringido ? 'Restringido' : 'Abierto'}
                </Punto>
                <span className="ml-1.5">
                  {restringido
                    ? `Solo se puede entrar desde ${redes.length === 1 ? 'la IP o rango' : `las ${redes.length} IPs o rangos`} de la lista; desde cualquier otra el panel responde «Acceso restringido». Además, una IP queda bloqueada 10 min tras 8 claves mal puestas.`
                    : 'Cualquiera puede intentar entrar; una IP queda bloqueada 10 min tras 8 claves mal puestas. Si agregas IPs aquí, solo esas podrán entrar.'}
                </span>
              </div>

              {redes.length > 0 && (
                <div className="overflow-hidden rounded-[10px] border border-line">
                  <Tabla pareja id="ajustes-confianza">
                    <thead>
                      <tr>
                        <Th peso={1.6}>IP o rango</Th>
                        <Th peso={2.4}>Nota</Th>
                        <Th peso={0.9} sinOrden>
                          Acciones
                        </Th>
                      </tr>
                    </thead>
                    <tbody>
                      {redes.map((e) => (
                        <tr key={e.red}>
                          <Td valor={e.red}>
                            <Copiar texto={e.red} flotante className="text-xs font-semibold" />
                            {e.red === redMia && (
                              <Chip variante="default" className="ml-2">
                                tu IP
                              </Chip>
                            )}
                          </Td>
                          <Td valor={e.nota} className="text-xs text-ink-2">
                            {e.nota || <span className="text-ink-3">—</span>}
                          </Td>
                          <Td>
                            <AccionesFila
                              sujeto={e.red}
                              acciones={[
                                {
                                  texto: 'Quitar',
                                  icono: Trash2,
                                  peligro: true,
                                  onSelect: () => setRedQuitar(e),
                                },
                              ]}
                            />
                          </Td>
                        </tr>
                      ))}
                    </tbody>
                  </Tabla>
                </div>
              )}

              {miIp && (
                <p className="flex flex-wrap items-center gap-2 text-xs text-ink-2" data-prueba="mi-ip">
                  <span>
                    Tu IP ahora: <b className="font-mono text-ink">{miIp}</b>
                  </span>
                  {redMia ? (
                    <span className="font-semibold text-ok">entra por {redMia}</span>
                  ) : redes.length > 0 ? (
                    <span className="font-semibold text-warn">no está en la lista</span>
                  ) : null}
                  {!redMia && (
                    <Boton
                      type="button"
                      tamano="sm"
                      variante="contorno"
                      onClick={() => {
                        setIpNueva(miIp)
                        setNotaNueva(`Equipo de ${sesion?.nombre || sesion?.usuario || ''}`.slice(0, 60))
                      }}
                    >
                      Usar mi IP
                    </Boton>
                  )}
                </p>
              )}

              <form onSubmit={alEnviarAlta} className="grid gap-2.5 sm:grid-cols-[1.3fr_1fr_auto]">
                <input
                  type="text"
                  maxLength={49}
                  required
                  value={ipNueva}
                  onChange={(e) => setIpNueva(e.target.value)}
                  placeholder="IP o rango, ej. 203.0.113.10 o 192.0.2.0/24"
                  aria-label="IP o rango de confianza"
                  className="h-9 rounded-[8px] border border-line bg-surface px-3 font-mono text-sm text-ink placeholder:font-sans placeholder:text-ink-3 focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/25"
                />
                <input
                  type="text"
                  maxLength={60}
                  value={notaNueva}
                  onChange={(e) => setNotaNueva(e.target.value)}
                  placeholder="Nota (opcional), ej. Oficina"
                  aria-label="Nota de la IP de confianza"
                  className="h-9 rounded-[8px] border border-line bg-surface px-3 text-sm text-ink placeholder:text-ink-3 focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/25"
                />
                <Boton type="submit" disabled={mutAgregar.isPending}>
                  <Plus className="size-4" aria-hidden="true" />
                  {mutAgregar.isPending ? 'Agregando…' : 'Agregar'}
                </Boton>
              </form>
            </TarjetaCuerpo>
          </Tarjeta>

          <Tarjeta>
            <TarjetaCabecera>
              <TarjetaTitulo>IPs bloqueadas por fallos</TarjetaTitulo>
            </TarjetaCabecera>
            {bloqueos.length === 0 ? (
              <TarjetaCuerpo>
                <EstadoVacio
                  titulo="Ninguna ahora mismo"
                  descripcion="Aquí aparecen las IPs bloqueadas temporalmente tras superar el límite de intentos fallidos."
                />
              </TarjetaCuerpo>
            ) : (
              <Tabla pareja id="ajustes-bloqueos">
                <thead>
                  <tr>
                    <Th peso={1.3}>IP</Th>
                    <Th>Motivo</Th>
                    <Th>Se libera en</Th>
                    <Th peso={1.2} sinOrden>
                      Acciones
                    </Th>
                  </tr>
                </thead>
                <tbody>
                  {bloqueos.map((b) => (
                    <tr key={b.ip}>
                      <Td valor={b.ip}>
                        <Copiar texto={b.ip} flotante className="text-xs font-semibold" />
                      </Td>
                      <Td valor={b.intentos} className="text-xs text-bad font-medium">
                        {b.intentos} fallos
                      </Td>
                      <Td valor={b.segundos} className="font-mono text-xs text-ink-2">
                        {Math.floor(b.segundos / 60) + 1} min
                      </Td>
                      <Td>
                        <Boton
                          type="button"
                          variante="contorno"
                          tamano="sm"
                          disabled={mutDesbloquear.isPending}
                          onClick={() => mutDesbloquear.mutate(b.ip)}
                        >
                          <LockOpen className="size-3.5" aria-hidden="true" />
                          Desbloquear
                        </Boton>
                      </Td>
                    </tr>
                  ))}
                </tbody>
              </Tabla>
            )}
          </Tarjeta>

          <Tarjeta>
            <TarjetaCuerpo>
              <details className="group text-xs text-ink-2">
                <summary className="cursor-pointer font-semibold text-ink select-none">
                  Si te quedas fuera (rescate por consola en el servidor)
                </summary>
                <div className="mt-3 space-y-2 leading-relaxed">
                  <p>
                    Por ejemplo, si cambia tu IP pública. En el servidor, por SSH y como{' '}
                    <code className="rounded bg-surface-2 px-1 py-0.5 font-mono">root</code>:
                  </p>
                  <Copiar texto={COMANDOS_RESCATE} bloque />
                  <p>
                    <strong className="text-ink">agregar</strong> deja entrar tu IP nueva sin abrir el
                    panel a nadie más; <strong className="text-ink">vaciar</strong> lo deja abierto
                    (con bloqueo por fallos) guardando copia de la lista. Surte efecto al instante.
                  </p>
                </div>
              </details>
            </TarjetaCuerpo>
          </Tarjeta>
        </>
      )}

      <Confirmar
        abierto={confirmarRestringir}
        onCerrar={() => setConfirmarRestringir(false)}
        onConfirmar={() => mutAgregar.mutate()}
        titulo="Restringir el acceso"
        mensaje="Desde ahora solo las IPs de la lista podrán entrar al panel; desde cualquier otra saldrá «Acceso restringido». El servidor comprobará que tu IP actual quede incluida."
        textoConfirmar="Restringir"
        peligro
        ocupado={mutAgregar.isPending}
      />

      <Confirmar
        abierto={redQuitar !== null}
        onCerrar={() => setRedQuitar(null)}
        onConfirmar={() => {
          if (redQuitar) mutQuitar.mutate(redQuitar.red)
        }}
        titulo={esUltimaRed ? 'Abrir el panel' : 'Quitar IP de confianza'}
        mensaje={
          redQuitar
            ? esUltimaRed
              ? 'Es la última IP de la lista: el panel quedará abierto a cualquiera (con bloqueo tras 8 fallos).'
              : `Desde ${redQuitar.red} ya no se podrá entrar al panel.`
            : ''
        }
        textoConfirmar={esUltimaRed ? 'Quitar y abrir' : 'Quitar'}
        peligro
        ocupado={mutQuitar.isPending}
      />

      <Aviso
        abierto={aviso !== null}
        onCerrar={() => setAviso(null)}
        titulo={aviso?.titulo ?? ''}
        mensaje={aviso?.mensaje ?? ''}
        tono={aviso?.tono ?? 'info'}
      />
    </div>
  )
}
