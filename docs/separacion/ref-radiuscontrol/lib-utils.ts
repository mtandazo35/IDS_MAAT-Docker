import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

const formatoFecha = new Intl.DateTimeFormat("es-EC", {
  dateStyle: "short",
  timeStyle: "short",
  timeZone: "America/Guayaquil",
});

// Las fechas se muestran siempre en hora de Ecuador.
export function fecha(iso: string | null | undefined) {
  if (!iso) return "—";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? "—" : formatoFecha.format(d);
}

const formatoHora = new Intl.DateTimeFormat("es-EC", { timeStyle: "short", timeZone: "America/Guayaquil" });
const formatoDia = new Intl.DateTimeFormat("es-EC", { dateStyle: "short", timeZone: "America/Guayaquil" });

// Solo la hora, en hora de Ecuador.
export function hora(iso: string | null | undefined) {
  if (!iso) return "—";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? "—" : formatoHora.format(d);
}

// Si dos instantes caen el mismo día en Ecuador.
export function mismoDia(a: string | null | undefined, b: string | null | undefined) {
  if (!a || !b) return false;
  const da = new Date(a);
  const db = new Date(b);
  if (Number.isNaN(da.getTime()) || Number.isNaN(db.getTime())) return false;
  return formatoDia.format(da) === formatoDia.format(db);
}

// Tiempo entre dos instantes en palabras cortas: «45 s», «12 min», «3 h 05 min», «2 d 4 h».
export function duracion(desde: string, hasta: string) {
  const ms = new Date(hasta).getTime() - new Date(desde).getTime();
  if (!Number.isFinite(ms) || ms < 0) return "—";
  const s = Math.floor(ms / 1000);
  if (s < 60) return `${s} s`;
  const min = Math.floor(s / 60);
  if (min < 60) return `${min} min`;
  const h = Math.floor(min / 60);
  if (h < 24) return `${h} h ${String(min % 60).padStart(2, "0")} min`;
  return `${Math.floor(h / 24)} d ${h % 24} h`;
}

// Duración a partir de segundos, con el mismo formato que duracion().
export function duracionSegundos(s: number) {
  return duracion(new Date(0).toISOString(), new Date(s * 1000).toISOString());
}

// Por qué terminó una sesión en un router (Acct-Terminate-Cause del MikroTik,
// o lo que anota el panel). Lo que no está en la lista se enseña tal cual.
const motivosSalidaRouter: Record<string, string> = {
  "User-Request": "Cerró la sesión",
  "Lost-Carrier": "Conexión perdida",
  "Lost-Service": "Conexión perdida",
  "Idle-Timeout": "Por inactividad",
  "Session-Timeout": "Tiempo máximo alcanzado",
  "Admin-Reset": "La cerró un administrador",
  "Admin-Reboot": "Router reiniciado",
  "NAS-Reboot": "Router reiniciado",
  "NAS-Request": "La cerró el router",
  "NAS-Error": "Error del router",
  router_reiniciado: "Router reiniciado",
};

export function motivoSalidaRouter(m: string | undefined) {
  if (!m) return "";
  return motivosSalidaRouter[m] ?? m;
}

export function huellaCorta(sha: string | undefined) {
  return sha ? sha.slice(0, 12) : "—";
}

// FreeRADIUS explica los rechazos en su propio idioma; los más habituales se
// traducen a algo que se entienda sin conocerlo.
export function motivoLegible(motivo: string) {
  if (!motivo) return "Usuario desconocido o sin permiso";
  if (motivo.includes("No NT-Password") || motivo.includes("No Auth-Type found")) {
    return "El usuario no existe en RadiusControl o está suspendido";
  }
  if (motivo.includes("MS-CHAP2-Response is incorrect") || motivo.includes("password is incorrect") || motivo.includes("does not match")) {
    return "Contraseña incorrecta";
  }
  return motivo;
}
