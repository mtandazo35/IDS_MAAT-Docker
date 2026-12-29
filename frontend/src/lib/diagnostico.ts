type Objeto = Record<string, unknown>

const objeto = (v: unknown): Objeto => (v && typeof v === 'object' && !Array.isArray(v) ? (v as Objeto) : {})
const lista = (v: unknown): Objeto[] => (Array.isArray(v) ? v.map(objeto) : [])

/** Copia solo los campos nombrados: lo que se añada mañana a la API no se cuela en el archivo. */
function solo(o: Objeto, campos: string[]): Objeto {
  return Object.fromEntries(campos.filter((c) => o[c] !== undefined).map((c) => [c, o[c]]))
}

export interface FuentesDiagnostico {
  version: string
  ahora: Date
  puntos: unknown
  actualizacion: unknown
  suscripcion: unknown
  navegador: { agente: string; idioma: string; pantalla: string; tactil: boolean }
}

/**
 * Lo que soporte necesita para ayudar. Se elige campo a campo: nunca claves, licencias, nombres de cliente,
 * nombres de puntos ni direcciones IP.
 */
export function armarDiagnostico(f: FuentesDiagnostico): Objeto {
  const p = objeto(f.puntos)
  const act = objeto(f.actualizacion)
  return {
    formato: 1,
    creado: f.ahora.toISOString(),
    version: f.version,
    puntos: lista(p.puntos).map((x) => ({
      ...solo(x, ['id', 'estado', 'espejo_pps', 'espejo_ultimo', 'suricata', 'alertas_24h']),
      vpn: objeto(x.vpn).clave,
      salud: objeto(x.salud).estado,
      etapas: Object.fromEntries(lista(objeto(x.salud).etapas).map((e) => [String(e.id), e.estado])),
      retencion: solo(objeto(x.retencion), ['dias', 'objetivo_dias', 'anticipado']),
      avisos: Array.isArray(x.avisos) ? x.avisos.length : 0,
    })),
    totales: solo(objeto(p.totales), ['puntos', 'operativos', 'vpn_conectadas', 'alertas_24h']),
    disco: solo(objeto(p.disco), ['total', 'usado', 'libre', 'srv_ids_libre_pct']),
    estado_actualizado: p.estado_actualizado ?? null,
    actualizacion: {
      ...solo(act, ['instalada']),
      busqueda: solo(objeto(act.busqueda), ['disponible', 'n', 'checked']),
      ultima: solo(objeto(act.avance), ['estado', 'desde', 'a', 'fin']),
    },
    suscripcion: solo(objeto(f.suscripcion), ['aplica', 'estado', 'plan', 'puntos', 'puntos_usados', 'vence', 'dias']),
    navegador: f.navegador,
  }
}
