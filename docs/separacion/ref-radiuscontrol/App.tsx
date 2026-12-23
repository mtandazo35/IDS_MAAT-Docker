import { Download, LayoutDashboard, ListChecks, Lock, Moon, RefreshCw, Router as IconoRouter, Settings2, ShieldCheck, Sun, Users } from "lucide-react";
import * as React from "react";
import { Navigate, NavLink, Route, Routes, useLocation } from "react-router-dom";
import { ProveedorActualizacion, useActualizacion, versionCorta } from "@/components/Actualizacion";
import { MenuUsuario } from "@/components/MenuUsuario";
import { Button } from "@/components/ui";
import { api } from "@/lib/api";
import { cn } from "@/lib/utils";
import { useApp } from "./contexto";
import { ProveedorFiltro, useFiltro } from "./filtro";
import Autenticaciones from "./pages/Autenticaciones";
import Actualizacion from "./pages/Actualizacion";
import Configuracion from "./pages/Configuracion";
import Inicio from "./pages/Inicio";
import Login from "./pages/Login";
import Routers from "./pages/Routers";
import Seguridad from "./pages/Seguridad";
import Usuarios from "./pages/Usuarios";
import { VERSION } from "./version";

// Menú agrupado: lo que se mira a diario, lo que se administra y el propio sistema.
const grupos = [
  {
    titulo: "Operación",
    secciones: [
      { ruta: "/inicio", texto: "Inicio", icono: LayoutDashboard },
      { ruta: "/autenticaciones", texto: "Autenticaciones", icono: ListChecks },
    ],
  },
  {
    titulo: "Gestión AAA",
    secciones: [
      { ruta: "/routers", texto: "Routers", icono: IconoRouter },
      { ruta: "/usuarios", texto: "Usuarios MikroTik", icono: Users },
    ],
  },
  {
    titulo: "Sistema",
    secciones: [
      { ruta: "/seguridad", texto: "Seguridad", icono: Lock },
      { ruta: "/configuracion", texto: "Configuración", icono: Settings2 },
      { ruta: "/actualizacion", texto: "Actualización", icono: Download, soloAdmin: true },
    ],
  },
];

// Estado del motor en una sola lectura: color y texto.
function useResumenEstado(): { tono: "ok" | "aviso" | "fallo" | "nada"; texto: string } {
  const { estado } = useApp();
  if (!estado) return { tono: "nada", texto: "Sin datos" };
  if (estado.cambios_pendientes && estado.ultimo_fallo) return { tono: "fallo", texto: "No se pudo aplicar" };
  if (estado.cambios_pendientes) return { tono: "aviso", texto: "Aplicando cambios…" };
  if (!estado.sincronizado) return { tono: "aviso", texto: "FreeRADIUS cargando…" };
  if (!estado.firewall_al_dia) return { tono: "aviso", texto: "Firewall actualizándose…" };
  return { tono: "ok", texto: "En vivo" };
}

// Barra lateral en escritorio: franja de iconos que se despliega al pasar el
// ratón o al moverse por ella con el teclado. Solo el foco de TECLADO
// (:focus-visible) la mantiene abierta: el foco que deja un clic no cuenta, o
// quedaría desplegada tras elegir una sección aunque el ratón ya no esté.
// Estas clases muestran lo que solo cabe desplegada (textos, títulos de grupo,
// el pie): al abrir entran después de que crezca el ancho, con un leve
// desplazamiento; al cerrar se apagan enseguida, antes de que se pliegue.
const soloDesplegada =
  "md:-translate-x-1 md:opacity-0 md:transition-[opacity,transform] md:duration-200 md:ease-out md:group-hover/barra:translate-x-0 md:group-hover/barra:opacity-100 md:group-hover/barra:delay-150 md:group-has-[:focus-visible]/barra:translate-x-0 md:group-has-[:focus-visible]/barra:opacity-100 motion-reduce:transition-none";
const soloPlegada = "hidden md:block md:group-hover/barra:hidden md:group-has-[:focus-visible]/barra:hidden";

const colorTono = { ok: "bg-success", aviso: "bg-warning", fallo: "bg-destructive", nada: "bg-muted-foreground" };
const textoTono = { ok: "text-success", aviso: "text-warning", fallo: "text-destructive", nada: "text-muted-foreground" };

function Punto({ tono, late }: { tono: keyof typeof colorTono; late?: boolean }) {
  return (
    <span className="relative flex size-2 shrink-0">
      {late && <span className={cn("absolute inline-flex size-full rounded-full opacity-60 motion-safe:animate-ping", colorTono[tono])} />}
      <span className={cn("relative inline-flex size-2 rounded-full", colorTono[tono])} />
    </span>
  );
}

// Indicador de la barra superior: late en verde mientras todo está aplicado.
function IndicadorEstado() {
  const { tono, texto } = useResumenEstado();
  return (
    <span aria-label={texto} role="status" className={cn("flex shrink-0 items-center gap-2 text-xs font-medium", textoTono[tono])}>
      <Punto tono={tono} late={tono === "ok"} />
      <span className="hidden sm:inline">{texto}</span>
    </span>
  );
}

// Los cambios se aplican solos a los pocos segundos de guardarlos. Este botón
// solo aparece si algo quedó sin aplicar, para reintentarlo y ver el motivo.
function BotonAplicar() {
  const { estado, refrescarEstado, avisar, avisarError } = useApp();
  const [ocupado, setOcupado] = React.useState(false);
  const [desde, setDesde] = React.useState<number | null>(null);
  const pendiente = estado?.cambios_pendientes ?? false;

  React.useEffect(() => {
    setDesde(pendiente ? Date.now() : null);
  }, [pendiente]);

  const [, refrescar] = React.useState(0);
  React.useEffect(() => {
    if (!pendiente) return;
    const t = window.setInterval(() => refrescar((n) => n + 1), 2000);
    return () => window.clearInterval(t);
  }, [pendiente]);

  // Se le da margen a la aplicación automática antes de ofrecer el botón.
  const atascado = pendiente && (Boolean(estado?.ultimo_fallo) || (desde !== null && Date.now() - desde > 15000));
  if (!atascado) return null;

  const aplicar = async () => {
    setOcupado(true);
    try {
      const r = await api<{ version: number }>("POST", "/aplicar");
      await refrescarEstado();
      avisar({ titulo: "Configuración aplicada", mensaje: `Versión ${r.version} activada. FreeRADIUS la carga en unos segundos.` });
    } catch (e) {
      avisarError(e);
    } finally {
      setOcupado(false);
    }
  };
  return (
    <Button size="sm" onClick={aplicar} disabled={ocupado}>
      {ocupado ? "Aplicando…" : "Reintentar aplicar"}
    </Button>
  );
}

// Estado del servicio, al fondo del menú: FreeRADIUS, su puerto y el firewall.
function EstadoServicio() {
  const { estado } = useApp();
  const fr = !estado?.freeradius ? "nada" : estado.sincronizado ? "ok" : "aviso";
  const fw = !estado?.firewall ? "nada" : !estado.firewall.ufw_activo ? "fallo" : estado.firewall_al_dia ? "ok" : "aviso";
  const redes = estado?.firewall?.redes.length ?? 0;
  const fila = "flex items-center justify-between gap-2";
  const textoFr = fr === "ok" ? "En marcha" : fr === "aviso" ? "Cargando" : "Sin datos";
  const textoFw = fw === "nada" ? "Sin datos" : fw === "fallo" ? "UFW inactivo" : `${redes} ${redes === 1 ? "red" : "redes"}`;
  return (
    <>
    {/* Plegada: solo los dos puntos de estado, centrados en la franja. */}
    <div className={cn(soloPlegada, "mx-auto w-fit space-y-2 py-3")} aria-hidden="true">
      <span className="flex justify-center" title={`FreeRADIUS: ${textoFr}`}><Punto tono={fr} /></span>
      <span className="flex justify-center" title={`Firewall: ${textoFw}`}><Punto tono={fw} /></span>
    </div>
    <div className="mx-3 hidden w-[216px] rounded-md border bg-background p-3 text-xs md:group-hover/barra:block md:group-has-[:focus-visible]/barra:block">
      <div className={fila}>
        <span className="flex items-center gap-2 font-medium">
          <Punto tono={fr} />
          FreeRADIUS
        </span>
        <span className={textoTono[fr]}>{textoFr}</span>
      </div>
      <div className={cn(fila, "mt-2 text-muted-foreground")}>
        <span>Autenticación</span>
        <span className="font-mono">UDP :1812</span>
      </div>
      <div className={cn(fila, "mt-2 border-t pt-2")}>
        <span className="flex items-center gap-2 font-medium">
          <Punto tono={fw} />
          Firewall
        </span>
        <span className={cn("text-muted-foreground", fw === "ok" || fw === "aviso" ? "font-mono" : "")}>{textoFw}</span>
      </div>
    </div>
    </>
  );
}

// Pie del menú lateral, al fondo y para todos los roles. El identificador de
// la versión instalada solo lo conocen los administradores: va como ayuda
// emergente de la línea de versión.
function PieMenu() {
  const act = useActualizacion();
  const instalado = act.datos?.busqueda?.instalado;
  return (
    <div className={cn("hidden w-[240px] space-y-0.5 px-4 py-3 text-xs text-muted-foreground md:block", soloDesplegada)}>
      <p title={instalado ? `Instalada: ${versionCorta(instalado)}` : undefined}>Versión {VERSION}</p>
      <p>Desarrollado por MAAT</p>
    </div>
  );
}

function SelectorRouter() {
  const { routers, routerId, setRouterId, recargarRouters } = useFiltro();
  return (
    <select
      aria-label="Filtrar por router"
      title="Filtra Inicio, Routers y Autenticaciones"
      className="h-9 max-w-[8rem] rounded-md border border-input bg-background px-2 text-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring sm:max-w-[16rem]"
      value={routerId ?? ""}
      onFocus={recargarRouters}
      onChange={(e) => setRouterId(e.target.value ? Number(e.target.value) : null)}
    >
      <option value="">Todos los routers</option>
      {routers.map((r) => (
        <option key={r.id} value={r.id}>
          {r.empresa ? `${r.nombre} (${r.empresa})` : r.nombre}
        </option>
      ))}
    </select>
  );
}

function Marco({ children }: { children: React.ReactNode }) {
  const [oscuro, setOscuro] = React.useState(document.documentElement.classList.contains("dark"));
  const { marca, sincronizando, sincronizar } = useFiltro();
  const { operador } = useApp();
  const esAdmin = operador?.rol === "administrador";
  const act = useActualizacion();
  const { pathname } = useLocation();
  const titulo = grupos.flatMap((g) => g.secciones).find((s) => pathname.startsWith(s.ruta))?.texto ?? "RadiusControl";
  const cambiarTema = () => {
    const nuevo = !oscuro;
    document.documentElement.classList.toggle("dark", nuevo);
    localStorage.setItem("rc-tema", nuevo ? "oscuro" : "claro");
    setOscuro(nuevo);
  };
  return (
    <div className="min-h-screen md:flex">
      {/* En escritorio el menú es una franja fija de iconos (64 px) que al pasar
          el ratón, o al moverse por ella con el teclado, se despliega a 240 px POR ENCIMA
          del contenido, sin moverlo. El hueco de la franja lo guarda este
          separador. En el teléfono sigue siendo la fila de arriba. */}
      <div className="hidden md:block md:w-16 md:shrink-0" aria-hidden="true" />
      {/* Fondo con un degradado diagonal hacia un tinte violeta (--menu-tinte) y
          opciones que se rellenan de azul y se levantan 1 px al pasar el ratón:
          detalles de la tarjeta «terrible-gecko-91» de Uiverse (Na3ar-17, MIT). */}
      <aside className="group/barra peer/barra border-b bg-card md:bg-[linear-gradient(139deg,hsl(var(--card))_0%,hsl(var(--card))_40%,hsl(var(--menu-tinte))_100%)] md:fixed md:inset-y-0 md:left-0 md:z-30 md:flex md:w-16 md:flex-col md:overflow-y-auto md:overflow-x-hidden md:border-b-0 md:border-r md:transition-[width,box-shadow] md:delay-100 md:duration-300 md:ease-[cubic-bezier(0.22,1,0.36,1)] md:hover:w-[240px] md:hover:delay-150 md:hover:border-foreground/10 md:hover:shadow-[12px_0_40px_-8px_rgb(0_0_0/0.5)] md:has-[:focus-visible]:w-[240px] md:has-[:focus-visible]:delay-0 md:has-[:focus-visible]:border-foreground/10 md:has-[:focus-visible]:shadow-[12px_0_40px_-8px_rgb(0_0_0/0.5)] motion-reduce:transition-none">
        <div className="flex items-center gap-2.5 px-4 md:h-[56px] md:shrink-0 md:border-b md:px-[22px] max-md:py-3">
          <ShieldCheck className="size-5 shrink-0 text-primary" aria-hidden="true" />
          <div className={cn("whitespace-nowrap leading-tight", soloDesplegada)}>
            <p className="font-semibold tracking-tight">RadiusControl</p>
            <p className="text-[11px] text-muted-foreground">FreeRADIUS • AAA</p>
          </div>
        </div>
        <nav className="flex gap-1 overflow-x-auto px-3 pb-2 scrollbar-none [mask-image:linear-gradient(to_right,black_85%,transparent_100%)] md:[mask-image:none] md:flex-col md:gap-0 md:overflow-visible md:px-3 md:py-3">
          {grupos.map((g) => (
            <div key={g.titulo} className="flex gap-1 md:mb-3 md:flex-col md:gap-1 md:border-t-[1.5px] md:pt-3 md:first:border-t-0 md:first:pt-0">
              <p className={cn("hidden whitespace-nowrap px-2 pb-1.5 text-[11px] font-semibold uppercase tracking-wider text-muted-foreground md:block", soloDesplegada)}>{g.titulo}</p>
              {g.secciones.filter((x) => !("soloAdmin" in x) || esAdmin).map(({ ruta, texto, icono: Icono }) => (
                <NavLink
                  key={ruta}
                  to={ruta}
                  className={({ isActive }) =>
                    cn(
                      "group relative flex items-center gap-2.5 whitespace-nowrap rounded-md px-2.5 py-2 text-sm font-semibold transition-all duration-300 ease-out",
                      "hover:-translate-y-px hover:translate-x-px hover:bg-primary hover:text-primary-foreground active:scale-[0.99] motion-reduce:transition-none motion-reduce:hover:transform-none",
                      isActive ? "bg-primary/15 text-primary" : "text-muted-foreground",
                    )
                  }
                >
                  <Icono className="size-4 shrink-0" aria-hidden="true" />
                  <span className={soloDesplegada}>{texto}</span>
                  {ruta === "/actualizacion" && act.pendientes > 0 && (
                    <span className={cn(soloPlegada, "absolute left-6 top-1.5 size-2 rounded-full bg-warning")} aria-hidden="true" />
                  )}
                  {ruta === "/actualizacion" && act.pendientes > 0 && (
                    <span className={cn("ml-auto rounded-full bg-warning/15 px-1.5 py-0.5 font-mono text-[11px] font-semibold text-warning group-hover:bg-white/20 group-hover:text-primary-foreground", soloDesplegada)} title="Cambios nuevos por instalar">
                      {act.pendientes}
                    </span>
                  )}
                </NavLink>
              ))}
            </div>
          ))}
        </nav>
        <div className="mt-auto">
          <EstadoServicio />
          <PieMenu />
        </div>
      </aside>
      {/* Velo sobre la página mientras el menú está desplegado: el contenido que
          queda tapado a medias pasa a segundo plano y se lee como un panel
          encima, no como texto cortado. No recibe clics: al llevar el ratón a
          la página el menú se pliega y el velo se va con él. */}
      <div
        aria-hidden="true"
        className="pointer-events-none fixed inset-0 z-[25] hidden bg-black/25 opacity-0 backdrop-blur-0 transition-[opacity,backdrop-filter] delay-100 duration-300 ease-[cubic-bezier(0.22,1,0.36,1)] dark:bg-black/45 md:block md:peer-hover/barra:opacity-100 md:peer-hover/barra:backdrop-blur-[2px] md:peer-hover/barra:delay-150 md:peer-has-[:focus-visible]/barra:opacity-100 md:peer-has-[:focus-visible]/barra:backdrop-blur-[2px] md:peer-has-[:focus-visible]/barra:delay-0 motion-reduce:transition-none"
      />
      <div className="min-w-0 flex-1">
        {/* Una sola fila también en el teléfono: el título se recorta antes de
            partir la barra, y el estado deja solo su punto. */}
        <header className="sticky top-0 z-20 flex min-h-[56px] items-center gap-2 border-b bg-card px-3 py-2 sm:gap-3 sm:px-4 md:px-6">
          <div className="flex min-w-0 items-center gap-2 sm:gap-3">
            <h1 className="truncate text-base font-semibold tracking-tight">{titulo}</h1>
            <IndicadorEstado />
            <BotonAplicar />
          </div>
          <div className="ml-auto flex shrink-0 items-center gap-1 sm:gap-2">
            <SelectorRouter />
            <Button variant="outline" size="icon" onClick={sincronizar} disabled={sincronizando} aria-label="Sincronizar ahora" title="Sincronizar ahora">
              <RefreshCw className={cn(sincronizando && "motion-safe:animate-spin")} />
            </Button>
            <Button variant="ghost" size="icon" onClick={cambiarTema} aria-label="Cambiar tema" title="Cambiar tema">
              {oscuro ? <Sun /> : <Moon />}
            </Button>
            <MenuUsuario />
          </div>
        </header>
        {/* El contenido usa todo el ancho disponible: las tablas con varias
            acciones no caben en una columna estrecha. El tope solo evita que
            las líneas se hagan ilegibles en pantallas muy anchas. */}
        <main key={marca} className="mx-auto w-full max-w-[1800px] p-4 md:p-6">
          {children}
        </main>
      </div>
    </div>
  );
}

export default function App() {
  const { operador } = useApp();
  if (!operador) return <Login />;
  return (
    <ProveedorActualizacion>
      <ProveedorFiltro>
      <Marco>
        <Routes>
          <Route path="/inicio" element={<Inicio />} />
          <Route path="/routers" element={<Routers />} />
          <Route path="/usuarios" element={<Usuarios />} />
          <Route path="/autenticaciones" element={<Autenticaciones />} />
          <Route path="/configuracion" element={<Configuracion />} />
          <Route path="/actualizacion" element={<Actualizacion />} />
          <Route path="/seguridad" element={<Seguridad />} />
          <Route path="*" element={<Navigate to="/inicio" replace />} />
        </Routes>
      </Marco>
      </ProveedorFiltro>
    </ProveedorActualizacion>
  );
}
