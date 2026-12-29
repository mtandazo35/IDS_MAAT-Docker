import * as React from 'react'

const CONSULTA = '(prefers-reduced-motion: no-preference)'

/** ¿Se puede animar? Falso si el equipo tiene las animaciones desactivadas. */
export function useMovimiento(): boolean {
  return React.useSyncExternalStore(
    (avisar) => {
      const m = window.matchMedia?.(CONSULTA)
      m?.addEventListener?.('change', avisar)
      return () => m?.removeEventListener?.('change', avisar)
    },
    () => window.matchMedia?.(CONSULTA)?.matches ?? false,
  )
}
