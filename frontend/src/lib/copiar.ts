/** Copia al portapapeles y dice si se pudo. */
export async function copiarTexto(texto: string): Promise<boolean> {
  try {
    if (navigator.clipboard) {
      await navigator.clipboard.writeText(texto)
      return true
    }
  } catch {
    // Sin permiso: queda el respaldo.
  }
  // Servido por HTTP no hay navigator.clipboard. El área va dentro del diálogo abierto, si lo hay,
  // porque este retiene el foco y fuera de él no se podría seleccionar.
  const activo = document.activeElement as HTMLElement | null
  const destino = activo?.closest('[role="dialog"], [role="alertdialog"]') ?? document.body
  const area = document.createElement('textarea')
  area.value = texto
  area.readOnly = true
  area.style.cssText = 'position:fixed;top:0;left:0;opacity:0'
  destino.appendChild(area)
  try {
    area.focus()
    area.select()
    return document.execCommand('copy')
  } catch {
    return false
  } finally {
    area.remove()
    activo?.focus()
  }
}
