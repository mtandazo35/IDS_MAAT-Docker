export function ipv4ANumero(ip: string): number | null {
  const partes = ip.split('.')
  if (partes.length !== 4) return null
  let n = 0
  for (const p of partes) {
    if (!/^\d{1,3}$/.test(p) || Number(p) > 255) return null
    n = n * 256 + Number(p)
  }
  return n
}

/** Los ocho grupos de 16 bits de una IPv6 (admite `::` y la cola en IPv4), o null si no lo es. */
export function gruposIpv6(ip: string): number[] | null {
  let texto = ip.split('%')[0]
  if (!texto.includes(':')) return null
  const cola = /^(.*:)(\d+\.\d+\.\d+\.\d+)$/.exec(texto)
  if (cola) {
    const n = ipv4ANumero(cola[2])
    if (n === null) return null
    texto = `${cola[1]}${Math.floor(n / 65536).toString(16)}:${(n % 65536).toString(16)}`
  }
  const mitades = texto.split('::')
  if (mitades.length > 2) return null
  const [izq, der] = mitades.map((m) => (m ? m.split(':') : []))
  const faltan = 8 - izq.length - (der?.length ?? 0)
  if (der ? faltan < 1 : faltan !== 0) return null
  const grupos = der ? [...izq, ...Array<string>(faltan).fill('0'), ...der] : izq
  if (!grupos.every((g) => /^[0-9a-f]{1,4}$/i.test(g))) return null
  return grupos.map((g) => parseInt(g, 16))
}

/** Si es una dirección de internet (no de una red interna, reservada ni de grupo). */
export function esPublica(ip: string): boolean {
  const n = ipv4ANumero(ip)
  if (n === null) {
    const g = gruposIpv6(ip)
    return g !== null && g[0] >= 0x2000 && g[0] < 0x4000 && !(g[0] === 0x2001 && g[1] === 0x0db8)
  }
  const [a, b] = [Math.floor(n / 2 ** 24), Math.floor(n / 2 ** 16) % 256]
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false
  return !(
    (a === 100 && b >= 64 && b < 128) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b < 32) ||
    (a === 192 && b === 168)
  )
}
