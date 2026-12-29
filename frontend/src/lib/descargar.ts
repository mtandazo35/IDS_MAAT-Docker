/** Guarda en el equipo un archivo que ya está en memoria. */
export function descargarArchivo(archivo: Blob, nombre: string): void {
  const url = URL.createObjectURL(archivo)
  const enlace = document.createElement('a')
  enlace.href = url
  enlace.download = nombre
  document.body.appendChild(enlace)
  enlace.click()
  enlace.remove()
  // el navegador aún está leyendo la URL justo después del clic
  window.setTimeout(() => URL.revokeObjectURL(url), 60_000)
}
