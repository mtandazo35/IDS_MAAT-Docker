import * as React from 'react'
import { equipoLento } from './equipo'

const CONSULTA = '(prefers-reduced-motion: no-preference)'
const CLAVE = 'ids-animaciones'
const oyentes = new Set<() => void>()

/** ¿Van puestas las animaciones? Manda lo que eligió el usuario; si no ha elegido, van salvo en equipos lentos. */
export function animacionesPuestas(): boolean {
  try {
    const elegido = localStorage.getItem(CLAVE)
    if (elegido) return elegido === '1'
  } catch {
    // Sin almacenamiento disponible: no hay nada elegido.
  }
  return !equipoLento()
}

/** Marca el documento para que los estilos quiten todo el movimiento de una vez. */
export function aplicarAnimaciones(): void {
  document.documentElement.toggleAttribute('data-quieto', !animacionesPuestas())
}

export function ponerAnimaciones(si: boolean): void {
  try {
    localStorage.setItem(CLAVE, si ? '1' : '0')
  } catch {
    // Sin almacenamiento disponible: no se puede recordar.
  }
  aplicarAnimaciones()
  oyentes.forEach((avisar) => avisar())
}

/** ¿Se puede animar? Falso si se quitaron en el panel o si el equipo pide reducir el movimiento. */
export function hayMovimiento(): boolean {
  return animacionesPuestas() && (window.matchMedia?.(CONSULTA)?.matches ?? false)
}

function suscribir(avisar: () => void) {
  const m = window.matchMedia?.(CONSULTA)
  m?.addEventListener?.('change', avisar)
  oyentes.add(avisar)
  return () => {
    m?.removeEventListener?.('change', avisar)
    oyentes.delete(avisar)
  }
}

export function useMovimiento(): boolean {
  return React.useSyncExternalStore(suscribir, hayMovimiento)
}

export function useAnimacionesPuestas(): boolean {
  return React.useSyncExternalStore(suscribir, animacionesPuestas)
}
