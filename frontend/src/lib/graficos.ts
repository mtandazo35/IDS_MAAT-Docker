/** Mediana de una lista (0 si está vacía). */
export function mediana(valores: number[]): number {
  if (valores.length === 0) return 0
  const v = [...valores].sort((a, b) => a - b)
  const m = Math.floor(v.length / 2)
  return v.length % 2 ? v[m] : (v[m - 1] + v[m]) / 2
}

/**
 * Desde cuánto un intervalo se sale de lo normal: vez y media la mediana de los que tuvieron algo. La mediana no
 * se mueve con un pico suelto (el promedio sí). Con menos de 4 intervalos no hay con qué comparar: null.
 */
export function umbralAnormal(valores: number[]): number | null {
  const conAlgo = valores.filter((v) => v > 0)
  if (conAlgo.length < 4) return null
  return Math.max(5, mediana(conAlgo) * 1.5)
}

const SERVICIOS: Record<string, string> = {
  '21': 'FTP',
  '22': 'SSH',
  '23': 'Telnet',
  '25': 'Correo (SMTP)',
  '53': 'DNS',
  '80': 'Web',
  '110': 'Correo (POP3)',
  '123': 'Hora (NTP)',
  '143': 'Correo (IMAP)',
  '161': 'SNMP',
  '389': 'LDAP',
  '443': 'Web segura',
  '445': 'Archivos de Windows (SMB)',
  '465': 'Correo (SMTPS)',
  '587': 'Correo (envío)',
  '1433': 'SQL Server',
  '1900': 'SSDP',
  '2323': 'Telnet alternativo',
  '3306': 'MySQL',
  '3389': 'Escritorio remoto',
  '5060': 'Telefonía (SIP)',
  '5555': 'Android (ADB)',
  '5900': 'VNC',
  '7547': 'Gestión de routers (TR-069)',
  '8080': 'Web alternativa',
  '8291': 'Winbox (MikroTik)',
}

/** Para qué se usa un puerto («22/TCP» → SSH); vacío si no es de los conocidos. */
export function servicioPuerto(puerto: string): string {
  return SERVICIOS[puerto.split('/')[0].trim()] ?? ''
}

/** Junta los días de siete en siete, contando hacia atrás desde el último. */
export function porSemanas<T>(dias: T[]): T[][] {
  const grupos: T[][] = []
  for (let fin = dias.length; fin > 0; fin -= 7) grupos.unshift(dias.slice(Math.max(0, fin - 7), fin))
  return grupos
}
