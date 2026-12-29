import * as React from 'react'
import { AlertTriangle, Loader2, Search, ShieldAlert } from 'lucide-react'
import { useSearchParams } from 'react-router-dom'
import { ErrorApi } from '../api/cliente'
import {
  useRegistro,
  type FilaRegistro,
  type FiltroCategoriaRegistro,
  type OrigenRegistro,
} from '../api/registro'
import { Aviso } from '../componentes/ui/Aviso'
import { Boton } from '../componentes/ui/Boton'
import { Chip, type VarianteChip } from '../componentes/ui/Chip'
import { Copiar } from '../componentes/ui/Copiar'
import { AvisoSinActualizar } from '../componentes/ui/AvisoSinActualizar'
import { EstadoVacio, Tabla, Td, Th } from '../componentes/ui/Tabla'
import { Tarjeta, TarjetaCabecera, TarjetaCuerpo } from '../componentes/ui/Tarjeta'
import { useSesion } from '../contexto/SesionContexto'
import { cn } from '../lib/utils'
import { formatearFechaHora } from '../lib/fechas'

const ORIGENES_REGISTRO: { valor: OrigenRegistro; etiqueta: string; descripcion: string }[] = [
  { valor: 'log', etiqueta: 'Todo junto', descripcion: 'Accesos y auditoría mezclados por fecha' },
  { valor: 'accesos', etiqueta: 'Accesos', descripcion: 'Entradas al panel, claves fallidas y bloqueos' },
  { valor: 'auditoria', etiqueta: 'Auditoría', descripcion: 'Cambios y acciones dentro del panel' },
]

const FILTROS_CATEGORIA: { valor: FiltroCategoriaRegistro; etiqueta: string }[] = [
  { valor: '', etiqueta: 'Todo' },
  { valor: 'accesos', etiqueta: 'Accesos' },
  { valor: 'cuarentena', etiqueta: 'Cuarentena' },
  { valor: 'configuracion', etiqueta: 'Configuración' },
  { valor: 'usuarios', etiqueta: 'Usuarios' },
  { valor: 'sistema', etiqueta: 'Sistema' },
  { valor: 'fallos', etiqueta: 'Fallos' },
]

const LIMITES_PAGINA = [20, 50, 100] as const

const NOMBRE_CATEGORIA: Record<string, string> = {
  accesos: 'Acceso',
  cuarentena: 'Cuarentena',
  usuarios: 'Usuarios',
  configuracion: 'Configuración',
  sistema: 'Sistema',
}

const VARIANTE_CATEGORIA: Record<string, VarianteChip> = {
  accesos: 'ok',
  cuarentena: 'bad',
  usuarios: 'nodo',
  configuracion: 'default',
  sistema: 'muted',
}

function formatearFechaEcuador(fila: FilaRegistro): string {
  return formatearFechaHora(fila.fecha, { segundos: true, vacio: fila.ts || '—' })
}

function leerOrigenInicial(paramTipo: string | null): OrigenRegistro {
  if (paramTipo === 'accesos' || paramTipo === 'auditoria' || paramTipo === 'log') {
    return paramTipo
  }
  return 'log'
}

function leerCategoriaInicial(paramTipo: string | null, paramCat: string | null): FiltroCategoriaRegistro {
  const candidato = paramCat || paramTipo || ''
  if (
    candidato === 'cuarentena' ||
    candidato === 'configuracion' ||
    candidato === 'usuarios' ||
    candidato === 'sistema' ||
    candidato === 'fallos'
  ) {
    return candidato
  }
  return ''
}

/** Pantalla «Registro» (`/registro`): accesos, auditoría y todo junto, paginación por cursor y filtros. */
export function Registro() {
  const { puede } = useSesion()
  const [searchParams, setSearchParams] = useSearchParams()
  const tienePermiso = puede('ajustes.bitacora')

  const [origen, setOrigen] = React.useState<OrigenRegistro>(() =>
    leerOrigenInicial(searchParams.get('tipo')),
  )
  const [categoria, setCategoria] = React.useState<FiltroCategoriaRegistro>(() =>
    leerCategoriaInicial(searchParams.get('tipo'), searchParams.get('cat')),
  )
  const [busqueda, setBusqueda] = React.useState('')
  const [limite, setLimite] = React.useState<number>(50)
  const [pilaCursores, setPilaCursores] = React.useState<string[]>([''])
  const [avisoError, setAvisoError] = React.useState<string | null>(null)

  const cursorActual = pilaCursores[pilaCursores.length - 1] ?? ''
  const paginaActual = pilaCursores.length

  const consulta = useRegistro(
    { tipo: origen, cursor: cursorActual || undefined, limite },
    tienePermiso,
  )

  React.useEffect(() => {
    if (consulta.error) {
      setAvisoError(
        consulta.error instanceof ErrorApi
          ? consulta.error.mensaje
          : 'No se pudo consultar el registro.',
      )
    }
  }, [consulta.error])

  const sincronizarUrl = React.useCallback(
    (nuevoOrigen: OrigenRegistro, nuevaCat: FiltroCategoriaRegistro) => {
      const siguientes = new URLSearchParams(searchParams)
      if (nuevoOrigen !== 'log') siguientes.set('tipo', nuevoOrigen)
      else siguientes.delete('tipo')
      if (nuevaCat) siguientes.set('cat', nuevaCat)
      else siguientes.delete('cat')
      setSearchParams(siguientes, { replace: true })
    },
    [searchParams, setSearchParams],
  )

  const cambiarOrigen = (nuevoOrigen: OrigenRegistro) => {
    setOrigen(nuevoOrigen)
    setPilaCursores([''])
    sincronizarUrl(nuevoOrigen, categoria)
  }

  const cambiarCategoria = (nuevaCat: FiltroCategoriaRegistro) => {
    setCategoria(nuevaCat)
    sincronizarUrl(origen, nuevaCat)
  }

  const cambiarLimite = (nuevoLimite: number) => {
    setLimite(nuevoLimite)
    setPilaCursores([''])
  }

  const irPrimera = () => {
    setPilaCursores([''])
  }

  const irAnterior = () => {
    setPilaCursores((prev) => (prev.length > 1 ? prev.slice(0, -1) : prev))
  }

  const irSiguiente = () => {
    const sig = consulta.data?.siguiente
    if (!sig) return
    setPilaCursores((prev) => [...prev, sig])
  }

  const filas = consulta.data?.filas ?? []
  const siguiente = consulta.data?.siguiente ?? null

  const filasFiltradas = React.useMemo(() => {
    const q = busqueda.trim().toLowerCase()
    return filas.filter((f) => {
      if (categoria === 'fallos') {
        if (!f.fallo) return false
      } else if (categoria && f.tipo !== categoria) {
        return false
      }
      if (!q) return true
      const texto = `${f.ts} ${f.usuario} ${f.ip} ${f.que} ${f.detalle}`.toLowerCase()
      return texto.includes(q)
    })
  }, [filas, categoria, busqueda])

  const totalFallosPagina = React.useMemo(
    () => filasFiltradas.filter((f) => f.fallo).length,
    [filasFiltradas],
  )

  if (!tienePermiso) {
    return (
      <Tarjeta>
        <TarjetaCuerpo>
          <EstadoVacio
            icono={ShieldAlert}
            titulo="Sin permiso para ver el registro"
            descripcion="Tu cuenta no tiene el permiso «Bitácora y registro» (ajustes.bitacora)."
          />
        </TarjetaCuerpo>
      </Tarjeta>
    )
  }

  return (
    <div className="space-y-5">
      <div>
        <h2 className="text-[22px] font-extrabold tracking-tight text-ink">Registro</h2>
        <p className="mt-0.5 max-w-4xl text-xs leading-relaxed text-ink-2">
          Todo en un sitio: <strong className="font-semibold text-ink">quién intentó entrar</strong> al
          panel (también los intentos fallidos y las IPs bloqueadas) y{' '}
          <strong className="font-semibold text-ink">qué se hizo dentro</strong> (cuarentenas,
          configuración, usuarios y acciones automáticas), con quién, cuándo y desde qué IP. Lo de más de
          15 días se borra solo.
        </p>
      </div>

      <Tarjeta>
        <TarjetaCabecera className="flex-col items-stretch gap-3 py-3.5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div
              role="group"
              aria-label="Fuente del registro"
              className="inline-flex flex-wrap items-center gap-1 rounded-[10px] border border-line bg-surface-2 p-1"
            >
              {ORIGENES_REGISTRO.map((op) => {
                const activo = origen === op.valor
                return (
                  <button
                    key={op.valor}
                    type="button"
                    aria-pressed={activo}
                    title={op.descripcion}
                    onClick={() => cambiarOrigen(op.valor)}
                    className={cn(
                      'cursor-pointer rounded-[7px] px-3 py-1.5 text-xs font-semibold transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50',
                      activo
                        ? 'bg-brand text-white shadow-xs'
                        : 'text-ink-2 hover:bg-surface hover:text-ink',
                    )}
                  >
                    {op.etiqueta}
                  </button>
                )
              })}
            </div>

            <div className="relative w-full sm:w-72">
              <Search
                aria-hidden="true"
                className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-ink-3"
              />
              <input
                type="search"
                value={busqueda}
                onChange={(e) => setBusqueda(e.target.value)}
                placeholder="Buscar usuario, IP, acción…"
                aria-label="Buscar en el registro"
                className="h-9 w-full rounded-[8px] border border-line bg-surface pl-9 pr-3 text-sm text-ink placeholder:text-ink-3 focus:border-brand focus:outline-none focus:ring-2 focus:ring-brand/25"
              />
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2">
            <div role="group" aria-label="Filtrar por categoría" className="flex flex-wrap gap-1.5">
              {FILTROS_CATEGORIA.map((f) => {
                const activo = categoria === f.valor
                const esFallos = f.valor === 'fallos'
                return (
                  <button
                    key={f.valor || 'todo'}
                    type="button"
                    aria-pressed={activo}
                    onClick={() => cambiarCategoria(f.valor)}
                    className={cn(
                      'inline-flex cursor-pointer items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-semibold transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50',
                      activo
                        ? esFallos
                          ? 'border-bad bg-bad text-white'
                          : 'border-brand-ink bg-brand-ink text-white'
                        : esFallos
                          ? 'border-bad/30 bg-bad-soft/50 text-bad hover:bg-bad-soft'
                          : 'border-line bg-surface text-ink-2 hover:border-brand/40 hover:bg-brand-soft/50 hover:text-ink',
                    )}
                  >
                    {esFallos && <AlertTriangle className="size-3" aria-hidden="true" />}
                    {f.etiqueta}
                  </button>
                )
              })}
            </div>

            {totalFallosPagina > 0 && (
              <Chip variante="bad">
                {totalFallosPagina} {totalFallosPagina === 1 ? 'fallo' : 'fallos'} en vista
              </Chip>
            )}
          </div>
        </TarjetaCabecera>

        {consulta.isError && consulta.data && <AvisoSinActualizar error={consulta.error} />}

        {consulta.isLoading ? (
          <TarjetaCuerpo className="flex items-center justify-center gap-2 py-12 text-sm text-ink-2">
            <Loader2 className="size-4 animate-spin" aria-hidden="true" />
            Cargando registro…
          </TarjetaCuerpo>
        ) : consulta.isError && !consulta.data ? (
          <TarjetaCuerpo>
            <EstadoVacio
              titulo="No se pudo consultar el registro"
              descripcion={
                consulta.error instanceof ErrorApi
                  ? consulta.error.mensaje
                  : 'Error al consultar la API.'
              }
            />
          </TarjetaCuerpo>
        ) : filasFiltradas.length === 0 ? (
          <TarjetaCuerpo>
            <EstadoVacio
              titulo={
                filas.length === 0
                  ? 'Todavía no hay nada registrado'
                  : 'Ninguna entrada coincide con el filtro'
              }
              descripcion={
                filas.length === 0
                  ? 'Los accesos y cambios del panel aparecerán aquí automáticamente.'
                  : 'Prueba a cambiar la categoría, limpiar la búsqueda o avanzar a la página siguiente.'
              }
            />
          </TarjetaCuerpo>
        ) : (
          <Tabla id="registro">
            <thead>
              <tr>
                <Th>Fecha (Ecuador)</Th>
                <Th>Tipo</Th>
                <Th>Usuario</Th>
                <Th>IP</Th>
                <Th>Qué pasó</Th>
                <Th>Detalle</Th>
              </tr>
            </thead>
            <tbody>
              {filasFiltradas.map((fila, idx) => (
                <tr
                  key={`${fila.ts}-${fila.usuario}-${fila.ip}-${fila.que}-${idx}`}
                  data-fallo={fila.fallo ? '1' : undefined}
                  className={cn(
                    fila.fallo &&
                      'bg-bad-soft/30 [&_td:first-child]:shadow-[inset_3.5px_0_0_var(--ids-bad)]',
                  )}
                >
                  <Td valor={fila.fecha ?? fila.ts} className="font-mono text-xs text-ink-2">
                    {formatearFechaEcuador(fila)}
                  </Td>
                  <Td valor={NOMBRE_CATEGORIA[fila.tipo] ?? fila.tipo}>
                    <Chip variante={VARIANTE_CATEGORIA[fila.tipo] ?? 'muted'}>
                      {NOMBRE_CATEGORIA[fila.tipo] ?? fila.tipo}
                    </Chip>
                  </Td>
                  <Td valor={fila.usuario || ''}>
                    {fila.usuario ? (
                      <span className="font-medium text-ink">{fila.usuario}</span>
                    ) : (
                      <span className="text-ink-3">—</span>
                    )}
                  </Td>
                  <Td valor={fila.ip || ''}>
                    {fila.ip ? <Copiar texto={fila.ip} flotante className="text-xs" /> : <span className="text-ink-3">—</span>}
                  </Td>
                  <Td valor={fila.que}>
                    <Chip variante={fila.fallo ? 'bad' : 'muted'}>{fila.que}</Chip>
                  </Td>
                  <Td encoge valor={fila.detalle} className="text-xs text-ink-2" title={fila.detalle || undefined}>
                    {fila.detalle || <span className="text-ink-3">—</span>}
                  </Td>
                </tr>
              ))}
            </tbody>
          </Tabla>
        )}

        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-line-2 px-4 py-3 text-sm">
          <span className="text-xs text-ink-2" aria-live="polite">
            {filasFiltradas.length} {filasFiltradas.length === 1 ? 'registro mostrado' : 'registros mostrados'}
            {filasFiltradas.length !== filas.length ? ` (de ${filas.length} en esta página)` : ''}
          </span>

          <div className="flex flex-wrap items-center gap-2">
            <label className="flex items-center gap-2 text-xs text-ink-2">
              Por página
              <select
                aria-label="Registros por página"
                value={limite}
                onChange={(e) => cambiarLimite(Number(e.target.value))}
                className="h-8 rounded-[8px] border border-line bg-surface px-2.5 text-sm text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50"
              >
                {LIMITES_PAGINA.map((tam) => (
                  <option key={tam} value={tam}>
                    {tam}
                  </option>
                ))}
              </select>
            </label>
            <Boton
              tamano="sm"
              variante="contorno"
              disabled={paginaActual <= 1 || consulta.isFetching}
              onClick={irPrimera}
            >
              Primera
            </Boton>
            <Boton
              tamano="sm"
              variante="contorno"
              disabled={paginaActual <= 1 || consulta.isFetching}
              onClick={irAnterior}
            >
              Anterior
            </Boton>
            <span className="whitespace-nowrap px-1 text-xs font-semibold text-ink-2">
              Página {paginaActual}
            </span>
            <Boton
              tamano="sm"
              variante="contorno"
              disabled={!siguiente || consulta.isFetching}
              onClick={irSiguiente}
            >
              Siguiente
            </Boton>
          </div>
        </div>
      </Tarjeta>

      <Aviso
        abierto={avisoError !== null}
        onCerrar={() => setAvisoError(null)}
        titulo="No se pudo cargar el registro"
        mensaje={avisoError}
        tono="bad"
      />
    </div>
  )
}
