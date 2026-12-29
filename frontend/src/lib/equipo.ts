interface Conexion {
  saveData?: boolean
  effectiveType?: string
}

/**
 * ¿Es un equipo con poca fuerza o una conexión muy lenta? Se mira lo que el navegador dice de sí mismo (lo que no
 * dice no cuenta). En esos equipos el panel arranca sin animaciones; se pueden poner en el menú del usuario.
 */
export function equipoLento(): boolean {
  const n = navigator as Navigator & { deviceMemory?: number; connection?: Conexion }
  return (
    (n.hardwareConcurrency > 0 && n.hardwareConcurrency <= 2) ||
    (n.deviceMemory !== undefined && n.deviceMemory <= 2) ||
    n.connection?.saveData === true ||
    n.connection?.effectiveType === 'slow-2g' ||
    n.connection?.effectiveType === '2g'
  )
}

/** ¿Se maneja con el dedo? (teléfono o tableta) */
export function esTactil(): boolean {
  return window.matchMedia?.('(pointer: coarse)')?.matches ?? false
}
