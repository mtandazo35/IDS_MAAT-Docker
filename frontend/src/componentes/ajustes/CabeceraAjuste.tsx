import * as React from 'react'
import { ArrowLeft, ShieldAlert, type LucideIcon } from 'lucide-react'
import { Link } from 'react-router-dom'
import { EstadoVacio } from '../ui/Tabla'
import { Tarjeta, TarjetaCuerpo } from '../ui/Tarjeta'

export interface PropsCabeceraAjuste {
  titulo: string
  descripcion?: React.ReactNode
  icono?: LucideIcon
  acciones?: React.ReactNode
}

/** Cabecera común de cada sub-ruta de Ajustes con enlace de vuelta al índice. */
export function CabeceraAjuste({ titulo, descripcion, icono: Icono, acciones }: PropsCabeceraAjuste) {
  return (
    <div className="space-y-2">
      <Link
        to="/ajustes"
        className="inline-flex items-center gap-1.5 text-xs font-semibold text-brand hover:text-brand-ink hover:underline"
      >
        <ArrowLeft className="size-3.5" aria-hidden="true" />
        Volver a Ajustes
      </Link>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="flex items-center gap-2.5">
            {Icono && (
              <span className="grid size-9 shrink-0 place-items-center rounded-[10px] bg-brand-soft text-brand">
                <Icono className="size-5" aria-hidden="true" />
              </span>
            )}
            <h2 className="text-[22px] font-extrabold tracking-tight text-ink">{titulo}</h2>
          </div>
          {descripcion && (
            <p className="mt-1 max-w-4xl text-xs leading-relaxed text-ink-2">{descripcion}</p>
          )}
        </div>
        {acciones && <div className="flex flex-wrap items-center gap-2">{acciones}</div>}
      </div>
    </div>
  )
}

export function SinPermisoAjuste({ permiso }: { permiso: string }) {
  return (
    <div className="space-y-4">
      <Link
        to="/ajustes"
        className="inline-flex items-center gap-1.5 text-xs font-semibold text-brand hover:text-brand-ink hover:underline"
      >
        <ArrowLeft className="size-3.5" aria-hidden="true" />
        Volver a Ajustes
      </Link>
      <Tarjeta>
        <TarjetaCuerpo>
          <EstadoVacio
            icono={ShieldAlert}
            titulo="Sin permiso para este apartado"
            descripcion={`Tu cuenta no tiene el permiso necesario (${permiso}) para abrir esta tarjeta.`}
          />
        </TarjetaCuerpo>
      </Tarjeta>
    </div>
  )
}

const ALFABETO_CLAVE = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789'

/** Genera una contraseña aleatoria de 14 caracteres sin glifos ambiguos (0/O/1/l/I). */
export function generarClaveSegura(longitud = 14): string {
  const bytes = new Uint32Array(longitud)
  crypto.getRandomValues(bytes)
  let salida = ''
  for (let i = 0; i < longitud; i += 1) {
    salida += ALFABETO_CLAVE[bytes[i] % ALFABETO_CLAVE.length]
  }
  return salida
}

/** Lee un archivo de imagen y lo redimensiona como PNG data URL de hasta `maxPx` (con respaldo directo en entornos de prueba). */
export function leerImagenRedimensionada(archivo: File, maxPx = 160): Promise<string> {
  return new Promise((resolve, reject) => {
    const lector = new FileReader()
    lector.onerror = () => reject(new Error('No se pudo leer la imagen.'))
    lector.onload = () => {
      const resultado = typeof lector.result === 'string' ? lector.result : ''
      if (!resultado.startsWith('data:image/')) {
        reject(new Error('El archivo elegido no es una imagen válida.'))
        return
      }
      const canvas = document.createElement('canvas')
      let ctx: CanvasRenderingContext2D | null = null
      try {
        ctx = canvas.getContext('2d')
      } catch {
        ctx = null
      }
      if (!ctx) {
        resolve(resultado)
        return
      }
      const img = new Image()
      img.onerror = () => resolve(resultado)
      img.onload = () => {
        let w = img.width || maxPx
        let h = img.height || maxPx
        if (w > h) {
          if (w > maxPx) {
            h = Math.round((h * maxPx) / w)
            w = maxPx
          }
        } else if (h > maxPx) {
          w = Math.round((w * maxPx) / h)
          h = maxPx
        }
        canvas.width = Math.max(1, w)
        canvas.height = Math.max(1, h)
        ctx.drawImage(img, 0, 0, canvas.width, canvas.height)
        try {
          resolve(canvas.toDataURL('image/png'))
        } catch {
          resolve(resultado)
        }
      }
      img.src = resultado
    }
    lector.readAsDataURL(archivo)
  })
}

export function inicialesUsuario(nombre: string, usuario: string): string {
  const texto = (nombre.trim() || usuario.trim() || '?').split(/[\s._-]+/).filter(Boolean)
  if (texto.length > 1) return (texto[0][0] + texto[1][0]).toUpperCase()
  return (texto[0] || '?').slice(0, 2).toUpperCase()
}

export function formatearFechaAjuste(iso: string | null | undefined): string {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toLocaleString('es-EC', {
    dateStyle: 'short',
    timeStyle: 'short',
    timeZone: 'America/Guayaquil',
  })
}
