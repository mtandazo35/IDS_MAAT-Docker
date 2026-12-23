export type Tema = 'light' | 'dark'

const CLAVE_TEMA = 'ids-theme'

/** Lee la preferencia de tema guardada o la del sistema. */
export function leerTema(): Tema {
  try {
    const guardado = localStorage.getItem(CLAVE_TEMA)
    if (guardado === 'dark' || guardado === 'light') return guardado
  } catch {
    // Sin acceso a localStorage.
  }
  if (typeof window !== 'undefined' && window.matchMedia?.('(prefers-color-scheme: dark)').matches) {
    return 'dark'
  }
  return 'light'
}

/** Aplica el tema al documento y lo persiste en localStorage. */
export function aplicarTema(tema: Tema): void {
  const esOscuro = tema === 'dark'
  document.documentElement.classList.toggle('dark', esOscuro)
  document.documentElement.setAttribute('data-theme', tema)
  try {
    localStorage.setItem(CLAVE_TEMA, tema)
  } catch {
    // Sin acceso a localStorage.
  }
}
