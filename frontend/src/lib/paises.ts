let nombres: Intl.DisplayNames | null = null

/** «CN» → «China». Si no es un código conocido, se deja como viene. */
export function nombrePais(iso?: string | null): string {
  if (!iso) return ''
  try {
    nombres ??= new Intl.DisplayNames(['es'], { type: 'region' })
    return nombres.of(iso) ?? iso
  } catch {
    return iso
  }
}

/** «Quito, Pichincha, Ecuador» con lo que se sepa, sin repetir. */
export function lugar(u: { ciudad?: string; region?: string; pais?: string }): string {
  const partes = [u.ciudad, u.region, nombrePais(u.pais)].filter((p): p is string => Boolean(p))
  return partes.filter((p, i) => partes.indexOf(p) === i).join(', ')
}
