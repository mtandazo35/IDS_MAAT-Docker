import * as React from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { CheckCircle2, Loader2, RefreshCw, ShieldAlert, ShieldCheck, XCircle } from 'lucide-react'
import { ErrorApi } from '../../api/cliente'
import {
  accionApiPunto,
  generarTokenOp,
  obtenerHuellaPunto,
  RE_HUELLA_SHA256,
  type DatosPruebaApi,
  type FichaPunto,
} from '../../api/puntos'
import { Aviso, type TonoAviso } from '../ui/Aviso'
import { Boton } from '../ui/Boton'
import { Chip } from '../ui/Chip'
import { Confirmar } from '../ui/Confirmar'
import { Copiar } from '../ui/Copiar'
import { Modal } from '../ui/Modal'
import { Tarjeta, TarjetaCabecera, TarjetaCuerpo, TarjetaTitulo } from '../ui/Tarjeta'
import { formatearFechaHora } from '../../lib/fechas'

const CMD_SERVICIO_API = '/ip service print detail where name=api-ssl'
const CMD_HUELLA_ROUTER = '/certificate print detail where name=<certificado>'

function formatearHuellaBloques(fp: string): [string, string] {
  const limpio = fp.trim().toLowerCase()
  const bloques: string[] = []
  for (let i = 0; i < limpio.length; i += 4) {
    bloques.push(limpio.slice(i, i + 4))
  }
  return [bloques.slice(0, 8).join(' '), bloques.slice(8).join(' ')]
}

export interface PropsSeccionApi {
  punto: FichaPunto
  puedeEditar: boolean
}

/** Sección «API del MikroTik» de la ficha: credenciales, puerto, TLS, prueba de conexión y huella SSL. */
export function SeccionApi({ punto, puedeEditar }: PropsSeccionApi) {
  const queryClient = useQueryClient()
  const [usuario, setUsuario] = React.useState(punto.api.usuario || '')
  const [clave, setClave] = React.useState('')
  const [puerto, setPuerto] = React.useState(String(punto.api.puerto || 8729))
  const [tls, setTls] = React.useState(punto.api.tls ?? (punto.api.puerto !== 8728))
  const [enviar, setEnviar] = React.useState(Boolean(punto.api.enviar))

  const [aviso, setAviso] = React.useState<{ titulo: string; mensaje: string; tono: TonoAviso } | null>(null)
  const [modalPrueba, setModalPrueba] = React.useState<{
    titulo: string
    mensaje: string
    prueba?: DatosPruebaApi
  } | null>(null)
  const [confirmarHuella, setConfirmarHuella] = React.useState<string | null>(null)
  const [confirmarOlvidar, setConfirmarOlvidar] = React.useState(false)

  React.useEffect(() => {
    setUsuario(punto.api.usuario || '')
    setClave('')
    setPuerto(String(punto.api.puerto || 8729))
    setTls(punto.api.tls ?? (punto.api.puerto !== 8728))
    setEnviar(Boolean(punto.api.enviar))
  }, [punto.id, punto.api.usuario, punto.api.puerto, punto.api.tls, punto.api.enviar])

  const vpnConectada = punto.vpn.situacion.clave === 'conectada'
  const consultaHuella = useQuery({
    queryKey: ['punto-huella', punto.id],
    queryFn: () => obtenerHuellaPunto(punto.id),
    enabled: puedeEditar && tls && vpnConectada,
  })

  const mutGuardar = useMutation({
    mutationFn: () => {
      const pNum = Number(puerto)
      return accionApiPunto(punto.id, {
        accion: 'guardar',
        user: usuario.trim(),
        ...(clave ? { pass: clave } : {}),
        api_puerto: Number.isInteger(pNum) ? pNum : punto.api.puerto || 8729,
        tls,
        enabled: enviar,
        op: generarTokenOp(),
      })
    },
    onSuccess: (res) => {
      setClave('')
      void queryClient.invalidateQueries({ queryKey: ['punto-ficha', punto.id] })
      setAviso({ titulo: 'API del MikroTik', mensaje: res.mensaje, tono: 'ok' })
    },
    onError: (err) => {
      setAviso({
        titulo: 'No se pudo guardar la API',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'No se pudo guardar la configuración de la API.',
        tono: 'bad',
      })
    },
  })

  const mutProbar = useMutation({
    mutationFn: () => {
      const pNum = Number(puerto)
      return accionApiPunto(punto.id, {
        accion: 'probar',
        user: usuario.trim(),
        ...(clave ? { pass: clave } : {}),
        api_puerto: Number.isInteger(pNum) ? pNum : punto.api.puerto || 8729,
        tls,
        enabled: enviar,
        op: generarTokenOp(),
      })
    },
    onSuccess: (res) => {
      setClave('')
      void queryClient.invalidateQueries({ queryKey: ['punto-ficha', punto.id] })
      void queryClient.invalidateQueries({ queryKey: ['punto-huella', punto.id] })
      setModalPrueba({
        titulo: res.prueba?.titulo || 'Conexión correcta',
        mensaje: res.mensaje,
        prueba: res.prueba,
      })
    },
    onError: (err) => {
      void queryClient.invalidateQueries({ queryKey: ['punto-huella', punto.id] })
      setModalPrueba({
        titulo: 'No se pudo conectar',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'No se pudo probar la conexión con el MikroTik.',
      })
    },
  })

  const mutConfirmarHuella = useMutation({
    mutationFn: (huella: string) =>
      accionApiPunto(punto.id, {
        accion: 'confirmar',
        huella,
        op: generarTokenOp(),
      }),
    onSuccess: (res) => {
      setConfirmarHuella(null)
      void queryClient.invalidateQueries({ queryKey: ['punto-ficha', punto.id] })
      void queryClient.invalidateQueries({ queryKey: ['punto-huella', punto.id] })
      setAviso({ titulo: 'Huella confirmada', mensaje: res.mensaje, tono: 'ok' })
    },
    onError: (err) => {
      setConfirmarHuella(null)
      setAviso({
        titulo: 'No se confirmó la huella',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'No se pudo confirmar la huella.',
        tono: 'bad',
      })
    },
  })

  const mutOlvidarHuella = useMutation({
    mutationFn: () =>
      accionApiPunto(punto.id, {
        accion: 'olvidar',
        op: generarTokenOp(),
      }),
    onSuccess: (res) => {
      setConfirmarOlvidar(false)
      void queryClient.invalidateQueries({ queryKey: ['punto-ficha', punto.id] })
      void queryClient.invalidateQueries({ queryKey: ['punto-huella', punto.id] })
      setAviso({ titulo: 'Huella olvidada', mensaje: res.mensaje, tono: 'ok' })
    },
    onError: (err) => {
      setConfirmarOlvidar(false)
      setAviso({
        titulo: 'No se pudo olvidar la huella',
        mensaje: err instanceof ErrorApi ? err.mensaje : 'No se pudo olvidar la huella.',
        tono: 'bad',
      })
    },
  })

  const ocupado = mutGuardar.isPending || mutProbar.isPending
  const textoHuella = consultaHuella.data?.texto ?? ''
  const esSha256 = RE_HUELLA_SHA256.test(textoHuella)
  const huella = punto.api.huella

  const alCambiarTls = (marcado: boolean) => {
    setTls(marcado)
    if (marcado && puerto === '8728') setPuerto('8729')
    if (!marcado && puerto === '8729') setPuerto('8728')
  }

  return (
    <Tarjeta id="api">
      <TarjetaCabecera>
        <TarjetaTitulo>API del MikroTik</TarjetaTitulo>
        {puedeEditar && (
          <div className="flex flex-wrap items-center gap-1.5">
            {punto.api.clave_guardada && <Chip variante="ok">Clave guardada</Chip>}
            {punto.api.huella_fijada && <Chip variante="default">Huella fijada</Chip>}
          </div>
        )}
      </TarjetaCabecera>
      <TarjetaCuerpo className="space-y-4">
        {!puedeEditar ? (
          <div className="space-y-1 text-sm text-ink-2">
            <p>
              Usuario: <strong className="font-mono text-ink">{punto.api.usuario || '—'}</strong> · Puerto:{' '}
              <strong className="font-mono text-ink">{punto.api.puerto || 8729}</strong>
            </p>
            <p className="text-xs">Tu usuario no tiene permiso para cambiar ni probar la API.</p>
          </div>
        ) : (
          <>
            <form
              onSubmit={(e) => {
                e.preventDefault()
                mutGuardar.mutate()
              }}
              className="space-y-4"
            >
              <div className="grid gap-4 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <label htmlFor="api-user" className="block text-xs font-semibold text-ink">
                    Usuario de la API
                  </label>
                  <input
                    id="api-user"
                    name="user"
                    type="text"
                    maxLength={64}
                    autoComplete="off"
                    value={usuario}
                    onChange={(e) => setUsuario(e.target.value)}
                    placeholder="ids-api"
                    className="h-9 w-full rounded-[8px] border border-line bg-surface px-3 font-mono text-sm text-ink placeholder:text-ink-3 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50"
                  />
                </div>
                <div className="space-y-1.5">
                  <label htmlFor="api-pass" className="block text-xs font-semibold text-ink">
                    Clave de la API {punto.api.clave_guardada ? '(guardada)' : ''}
                  </label>
                  <input
                    id="api-pass"
                    name="pass"
                    type="password"
                    autoComplete="new-password"
                    value={clave}
                    onChange={(e) => setClave(e.target.value)}
                    placeholder={
                      punto.api.clave_guardada
                        ? 'Dejar vacío para conservar'
                        : 'Clave del usuario ids-api'
                    }
                    className="h-9 w-full rounded-[8px] border border-line bg-surface px-3 text-sm text-ink placeholder:text-ink-3 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50"
                  />
                </div>
              </div>

              <div className="grid gap-4 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <label htmlFor="api-puerto" className="block text-xs font-semibold text-ink">
                    Puerto de la API en el MikroTik
                  </label>
                  <input
                    id="api-puerto"
                    name="api_puerto"
                    type="number"
                    min={1}
                    max={65535}
                    value={puerto}
                    onChange={(e) => setPuerto(e.target.value)}
                    className="h-9 w-full rounded-[8px] border border-line bg-surface px-3 font-mono text-sm text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50"
                  />
                </div>
                <div className="flex flex-col justify-end space-y-2 pb-1">
                  <label className="flex cursor-pointer items-center gap-2 text-sm text-ink">
                    <input
                      type="checkbox"
                      checked={tls}
                      onChange={(e) => alCambiarTls(e.target.checked)}
                      className="size-4 accent-brand"
                    />
                    <span>Con certificado (API-SSL)</span>
                  </label>
                  <label className="flex cursor-pointer items-center gap-2 text-sm text-ink">
                    <input
                      type="checkbox"
                      checked={enviar}
                      onChange={(e) => setEnviar(e.target.checked)}
                      className="size-4 accent-brand"
                    />
                    <span>Permitir enviar IPs a este MikroTik (cuarentena)</span>
                  </label>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <Boton type="submit" disabled={ocupado}>
                  {mutGuardar.isPending ? 'Guardando…' : 'Guardar'}
                </Boton>
                <Boton
                  type="button"
                  variante="contorno"
                  disabled={ocupado}
                  onClick={() => mutProbar.mutate()}
                >
                  {mutProbar.isPending && <Loader2 className="size-4 animate-spin" aria-hidden="true" />}
                  {mutProbar.isPending ? 'Probando…' : 'Probar la conexión'}
                </Boton>
              </div>
            </form>

            <div className="space-y-1 text-xs text-ink-2">
              <p>
                La conexión va por{' '}
                {punto.vpn.directo
                  ? `la red local directa a ${punto.vpn.mk_ip || '?'}`
                  : 'el relé del túnel del punto'}
                . La clave se guarda cifrada con la clave maestra y nunca se vuelve a mostrar. Cambiar el
                puerto recrea los contenedores del punto.
              </p>
              <p>
                «Probar la conexión» con <strong>Con certificado</strong> confirma la conexión y el
                certificado del router (si no tiene, intenta crearlo); sin certificado solo confirma la
                conexión por la API normal.
              </p>
            </div>

            <div className="space-y-3 border-t border-line-2 pt-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-sm font-bold text-ink">Huella del certificado API-SSL</h3>
                {tls && (
                  <Boton
                    variante="contorno"
                    tamano="sm"
                    onClick={() => void consultaHuella.refetch()}
                    disabled={consultaHuella.isFetching}
                  >
                    <RefreshCw
                      className={consultaHuella.isFetching ? 'size-3.5 animate-spin' : 'size-3.5'}
                      aria-hidden="true"
                    />
                    Comprobar huella
                  </Boton>
                )}
              </div>

              {!tls ? (
                <p className="text-xs text-ink-2">
                  Este punto usa la API sin TLS (puerto <span className="font-mono">{puerto || 8728}</span>):
                  no hay certificado ni huella que fijar, y la clave viaja sin cifrar por la red del punto.
                </p>
              ) : (
                <div className="space-y-3">
                  {punto.api.huella_fijada &&
                  huella?.fijada &&
                  esSha256 &&
                  textoHuella.toLowerCase() !== huella.fijada.toLowerCase() ? (
                    <div
                      role="alert"
                      className="space-y-1.5 rounded-[10px] border border-[#f3c4c4] bg-bad-soft p-3 text-xs text-bad dark:border-bad/30"
                    >
                      <p>
                        <b>El MikroTik presenta un certificado distinto del confirmado.</b> Puede ser una
                        suplantación (alguien en medio) o que se cambió el certificado del router. El panel{' '}
                        <b>no le manda la clave</b> de <code className="font-mono">ids-api</code> hasta que lo revises.
                      </p>
                      <p className="font-mono break-all text-ink">
                        Confirmada: {formatearHuellaBloques(huella.fijada).join(' ')}
                      </p>
                    </div>
                  ) : punto.api.huella_fijada && huella?.estado === 'automatica' ? (
                    <div className="space-y-2 rounded-[10px] border border-[#f2d3ad] bg-warn-soft p-3 text-xs text-warn dark:border-warn/30">
                      <p>
                        <b>Fijada automáticamente</b> en la primera conexión, antes de que el panel pidiera
                        confirmarla. Se sigue exigiendo; conviene revisarla.
                      </p>
                      <div className="font-mono break-all text-ink">
                        <div>{formatearHuellaBloques(huella.fijada)[0]}</div>
                        <div>{formatearHuellaBloques(huella.fijada)[1]}</div>
                      </div>
                      <details>
                        <summary className="cursor-pointer font-semibold">Revisar la huella</summary>
                        <div className="mt-2 space-y-2 text-ink-2">
                          <p>
                            Compárala en el router: <Copiar texto={CMD_SERVICIO_API} className="text-xs" /> dice qué
                            certificado usa la API-SSL y <Copiar texto={CMD_HUELLA_ROUTER} className="text-xs" /> da
                            su <code className="font-mono">fingerprint</code> (la misma huella, seguida).
                          </p>
                          {puedeEditar && (
                            <Boton tamano="sm" onClick={() => setConfirmarHuella(huella.fijada)}>
                              La huella coincide: confirmar
                            </Boton>
                          )}
                        </div>
                      </details>
                    </div>
                  ) : punto.api.huella_fijada ? (
                    <div className="flex items-start gap-2 rounded-[10px] border border-[#b7e0c2] bg-ok-soft p-3 text-xs text-ok dark:border-ok/30">
                      <ShieldCheck className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
                      <span>
                        Huella fijada
                        {huella?.quien
                          ? `: confirmada por ${huella.quien}${huella.cuando ? ` el ${formatearFechaHora(huella.cuando)}` : ''}`
                          : ''}
                        . El panel solo enviará la clave de la API si el MikroTik presenta el certificado
                        confirmado.
                      </span>
                    </div>
                  ) : (
                    <div className="flex items-start gap-2 rounded-[10px] border border-brand/25 bg-brand-soft p-3 text-xs text-brand-ink">
                      <ShieldAlert className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
                      <span>
                        Sin huella fijada: el panel conecta con la API-SSL tal como la tenga el router. Si
                        presenta un certificado, puedes comparar su huella abajo y confirmarla.
                      </span>
                    </div>
                  )}

                  {consultaHuella.isFetching ? (
                    <p className="flex items-center gap-2 text-xs text-ink-2">
                      <Loader2 className="size-3.5 animate-spin text-brand" aria-hidden="true" />
                      Leyendo la huella que presenta el router…
                    </p>
                  ) : consultaHuella.isError ? (
                    <p className="text-xs text-warn">
                      {consultaHuella.error instanceof ErrorApi
                        ? consultaHuella.error.mensaje
                        : 'No se pudo leer la huella del router.'}
                    </p>
                  ) : esSha256 ? (
                    <div className="min-w-0 space-y-2 rounded-[10px] border border-line bg-surface-2 p-3">
                      <div className="flex min-w-0 flex-wrap items-center justify-between gap-2">
                        <span className="text-xs font-semibold text-ink">
                          Huella que presenta el router:
                        </span>
                        <Copiar truncar texto={textoHuella} className="text-xs text-brand-ink" />
                      </div>
                      <div className="font-mono text-xs leading-relaxed break-all text-ink">
                        <div>{formatearHuellaBloques(textoHuella)[0]}</div>
                        <div>{formatearHuellaBloques(textoHuella)[1]}</div>
                      </div>
                      <p className="text-xs text-ink-2">
                        Compárala en el router con <Copiar truncar texto={CMD_SERVICIO_API} className="text-xs" /> y{' '}
                        <Copiar truncar texto={CMD_HUELLA_ROUTER} className="text-xs" />.
                      </p>
                      <div className="flex flex-wrap gap-2 pt-1">
                        <Boton tamano="sm" onClick={() => setConfirmarHuella(textoHuella)}>
                          {punto.api.huella_fijada
                            ? 'Volver a confirmar huella'
                            : 'La huella coincide: confirmar'}
                        </Boton>
                        {punto.api.huella_fijada && (
                          <Boton
                            tamano="sm"
                            variante="contorno"
                            onClick={() => setConfirmarOlvidar(true)}
                          >
                            Olvidar la huella
                          </Boton>
                        )}
                      </div>
                    </div>
                  ) : (
                    <div className="space-y-2">
                      <p className="text-xs text-ink-2">
                        Huella presentada:{' '}
                        <span className="font-mono break-all text-ink">
                          {textoHuella ||
                            (vpnConectada
                              ? 'Pulsa «Comprobar huella» para leerla.'
                              : 'Se comprobará cuando el MikroTik conecte.')}
                        </span>
                      </p>
                      {punto.api.huella_fijada && (
                        <Boton
                          tamano="sm"
                          variante="contorno"
                          onClick={() => setConfirmarOlvidar(true)}
                        >
                          Olvidar la huella
                        </Boton>
                      )}
                    </div>
                  )}
                </div>
              )}
            </div>
          </>
        )}
      </TarjetaCuerpo>

      <Modal
        abierto={Boolean(modalPrueba)}
        onCerrar={() => setModalPrueba(null)}
        titulo={modalPrueba?.titulo || 'Prueba de conexión'}
        tamano="lg"
        pie={
          <Boton variante="primario" onClick={() => setModalPrueba(null)}>
            Entendido
          </Boton>
        }
      >
        {modalPrueba &&
          (modalPrueba.prueba ? (
            modalPrueba.prueba.ok ? (
              <div className="space-y-3 text-sm">
                <div className="flex items-center gap-2 text-ok">
                  <CheckCircle2 className="size-5 shrink-0" aria-hidden="true" />
                  <span className="font-semibold">Conexión verificada correctamente</span>
                </div>
                <dl className="grid grid-cols-1 gap-y-2 rounded-[10px] border border-line bg-surface-2 p-3 text-xs sm:grid-cols-[150px_1fr]">
                  {(modalPrueba.prueba.router || modalPrueba.prueba.modelo || modalPrueba.prueba.version) && (
                    <>
                      <dt className="font-semibold text-ink-2">Router</dt>
                      <dd className="text-ink">
                        {[
                          modalPrueba.prueba.router,
                          modalPrueba.prueba.modelo,
                          modalPrueba.prueba.version ? `RouterOS ${modalPrueba.prueba.version}` : '',
                        ]
                          .filter(Boolean)
                          .join(' · ')}
                      </dd>
                    </>
                  )}
                  <dt className="font-semibold text-ink-2">Conexión</dt>
                  <dd className="font-mono text-ink">
                    {modalPrueba.prueba.conexion}, puerto {modalPrueba.prueba.puerto}
                  </dd>
                  <dt className="font-semibold text-ink-2">Por dónde</dt>
                  <dd className="text-ink">{modalPrueba.prueba.via}</dd>
                  {modalPrueba.prueba.ssl && modalPrueba.prueba.certificado && (
                    <>
                      <dt className="font-semibold text-ink-2">Certificado</dt>
                      <dd className="text-ink">{modalPrueba.prueba.certificado.texto}</dd>
                    </>
                  )}
                  <dt className="font-semibold text-ink-2">Usuario de la API</dt>
                  <dd className="font-mono text-ink">{modalPrueba.prueba.usuario || '—'}</dd>
                  <dt className="font-semibold text-ink-2">Enviar a cuarentena</dt>
                  <dd className="text-ink">
                    {modalPrueba.prueba.enviar
                      ? 'Permitido'
                      : 'No: marca «Permitir enviar IPs a este MikroTik» y pulsa «Guardar»'}
                  </dd>
                </dl>
                {!modalPrueba.prueba.ssl && (
                  <p className="text-xs text-ink-2">
                    Sin SSL, la clave de la API viaja sin cifrar por la red del punto.
                  </p>
                )}
              </div>
            ) : (
              <div className="space-y-3 text-sm">
                <div className="flex items-start gap-2 text-bad">
                  <XCircle className="mt-0.5 size-5 shrink-0" aria-hidden="true" />
                  <p>
                    <strong>Qué hacer:</strong> {modalPrueba.prueba.que_hacer || modalPrueba.mensaje}
                  </p>
                </div>
                {modalPrueba.prueba.ordenes && (
                  <div className="space-y-1.5">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-semibold text-ink-2">
                        Para pegar en el terminal del MikroTik:
                      </span>
                      <Copiar texto={modalPrueba.prueba.ordenes} className="text-xs text-brand-ink" />
                    </div>
                    <pre className="overflow-x-auto rounded-[8px] border border-transparent bg-[#0f1720] p-3 dark:border-line font-mono text-xs text-[#e6edf3]">
                      {modalPrueba.prueba.ordenes}
                    </pre>
                  </div>
                )}
                {modalPrueba.prueba.detalle && (
                  <details className="rounded-[8px] border border-line bg-surface-2 px-3 py-2 text-xs">
                    <summary className="cursor-pointer font-semibold text-ink">Detalle técnico</summary>
                    <p className="mt-2 break-words font-mono text-ink-2">{modalPrueba.prueba.detalle}</p>
                  </details>
                )}
              </div>
            )
          ) : (
            <p className="text-sm text-ink-2">{modalPrueba.mensaje}</p>
          ))}
      </Modal>

      <Confirmar
        abierto={Boolean(confirmarHuella)}
        onCerrar={() => setConfirmarHuella(null)}
        onConfirmar={() => {
          if (confirmarHuella) mutConfirmarHuella.mutate(confirmarHuella)
        }}
        titulo={punto.api.huella_fijada ? 'Volver a confirmar la huella' : 'Confirmar la huella'}
        mensaje="Confirmas que comparaste esta huella con la del MikroTik y es la misma. Desde ahora el panel solo le enviará la clave de la API si presenta este certificado."
        textoConfirmar="Confirmar"
        peligro={Boolean(punto.api.huella_fijada)}
        ocupado={mutConfirmarHuella.isPending}
      />

      <Confirmar
        abierto={confirmarOlvidar}
        onCerrar={() => setConfirmarOlvidar(false)}
        onConfirmar={() => mutOlvidarHuella.mutate()}
        titulo="Olvidar la huella"
        mensaje="El panel dejará de exigir este certificado y conectará con la API-SSL tal como la tenga el router. Hazlo si le quitaste o cambiaste el certificado."
        textoConfirmar="Olvidar"
        peligro
        ocupado={mutOlvidarHuella.isPending}
      />

      <Aviso
        abierto={Boolean(aviso)}
        onCerrar={() => setAviso(null)}
        titulo={aviso?.titulo || ''}
        mensaje={aviso?.mensaje || ''}
        tono={aviso?.tono}
      />
    </Tarjeta>
  )
}
