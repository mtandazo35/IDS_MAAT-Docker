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
