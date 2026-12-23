// Componentes base al estilo de shadcn/ui (Radix + Tailwind + variantes).
import * as DialogPrimitive from "@radix-ui/react-dialog";
import * as DropdownMenu from "@radix-ui/react-dropdown-menu";
import * as Popover from "@radix-ui/react-popover";
import * as TabsPrimitive from "@radix-ui/react-tabs";
import { cva, type VariantProps } from "class-variance-authority";
import { ArrowDown, ArrowUp, Check, ChevronsUpDown, CircleHelp, Columns3, Copy, GripVertical, Inbox, MoreHorizontal, X, type LucideIcon } from "lucide-react";
import * as React from "react";
import { cn } from "@/lib/utils";

const buttonVariants = cva(
  "inline-flex items-center justify-center gap-2 whitespace-nowrap rounded-md text-sm font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-background disabled:pointer-events-none disabled:opacity-50 [&_svg]:size-4 [&_svg]:shrink-0",
  {
    variants: {
      variant: {
        default: "bg-primary text-primary-foreground hover:bg-primary/90",
        destructive: "bg-destructive text-destructive-foreground hover:bg-destructive/90",
        outline: "border border-input bg-background hover:bg-accent hover:text-accent-foreground",
        secondary: "bg-secondary text-secondary-foreground hover:bg-secondary/80",
        ghost: "hover:bg-accent hover:text-accent-foreground",
      },
      size: {
        default: "h-9 px-4 py-2",
        sm: "h-8 rounded-md px-3 text-xs",
        icon: "h-9 w-9",
      },
    },
    defaultVariants: { variant: "default", size: "default" },
  },
);

export interface ButtonProps
  extends React.ButtonHTMLAttributes<HTMLButtonElement>,
    VariantProps<typeof buttonVariants> {}

export const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(
  ({ className, variant, size, type = "button", ...props }, ref) => (
    <button ref={ref} type={type} className={cn(buttonVariants({ variant, size }), className)} {...props} />
  ),
);
Button.displayName = "Button";

const campo =
  "flex w-full rounded-md border border-input bg-background px-3 py-2 text-sm placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-50";

export const Input = React.forwardRef<HTMLInputElement, React.InputHTMLAttributes<HTMLInputElement>>(
  ({ className, ...props }, ref) => <input ref={ref} className={cn(campo, "h-9", className)} {...props} />,
);
Input.displayName = "Input";

export const Textarea = React.forwardRef<
  HTMLTextAreaElement,
  React.TextareaHTMLAttributes<HTMLTextAreaElement>
>(({ className, ...props }, ref) => (
  <textarea ref={ref} className={cn(campo, "min-h-[84px] font-mono", className)} {...props} />
));
Textarea.displayName = "Textarea";

export function Label({ className, ...props }: React.LabelHTMLAttributes<HTMLLabelElement>) {
  return <label className={cn("text-sm font-medium leading-none", className)} {...props} />;
}

export function Card({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return <div className={cn("rounded-lg border bg-card text-card-foreground shadow-sm dark:shadow-none", className)} {...props} />;
}

// Píldora translúcida con un punto del color del estado.
const badgeVariants = cva(
  "inline-flex items-center gap-1.5 whitespace-nowrap rounded-full border px-2 py-0.5 text-[11px] font-semibold before:size-1.5 before:shrink-0 before:rounded-full before:bg-current before:content-['']",
  {
  variants: {
    variant: {
      default: "border-primary/20 bg-primary/10 text-primary",
      success: "border-success/20 bg-success/10 text-success",
      warning: "border-warning/30 bg-warning/15 text-warning font-semibold",
      destructive: "border-destructive/20 bg-destructive/10 text-destructive",
      muted: "border-border/80 bg-muted/80 text-foreground/80 font-medium",
    },
  },
  defaultVariants: { variant: "default" },
  },
);

export function Badge({
  className,
  variant,
  ...props
}: React.HTMLAttributes<HTMLSpanElement> & VariantProps<typeof badgeVariants>) {
  return <span className={cn(badgeVariants({ variant }), className)} {...props} />;
}

// ---------------------------------------------------------------- tablas
//
// Una tabla con `id` deja arrastrar sus columnas para cambiarlas de sitio,
// ajustar su ancho tirando del borde del encabezado y ordenar las filas
// pulsándolo. Todo se guarda en este navegador (localStorage): sigue igual al
// recargar, al cerrar la sesión y al volver a entrar.

const PREFIJO_TABLA = "rc-tabla:";

function leerSesion<T>(clave: string): T | null {
  try {
    const v = localStorage.getItem(PREFIJO_TABLA + clave);
    return v ? (JSON.parse(v) as T) : null;
  } catch {
    return null;
  }
}

function guardarSesion(clave: string, valor: unknown) {
  try {
    if (valor === null) localStorage.removeItem(PREFIJO_TABLA + clave);
    else localStorage.setItem(PREFIJO_TABLA + clave, JSON.stringify(valor));
  } catch {
    // Sin almacenamiento disponible: vale solo hasta recargar.
  }
}

// Al cerrar la sesión del panel. Las preferencias de las tablas ya no se
// olvidan (van en localStorage); solo se limpian las que versiones anteriores
// dejaron en sessionStorage.
export function olvidarTablas() {
  try {
    for (const k of Object.keys(sessionStorage)) {
      if (k.startsWith(PREFIJO_TABLA)) sessionStorage.removeItem(k);
    }
  } catch {
    // Nada que olvidar.
  }
}

// Columnas ocultas de una tabla. A diferencia del orden, es una preferencia de
// quien usa este navegador: se guarda en localStorage y sobrevive a recargar y a
// cerrar la sesión del panel. Guarda posiciones originales (las del thead).
const PREFIJO_OCULTAS = "rc-columnas-ocultas:";

export function useColumnasOcultas(id: string): [number[], (ocultas: number[]) => void] {
  const [ocultas, setOcultas] = React.useState<number[]>(() => {
    try {
      const v = JSON.parse(localStorage.getItem(PREFIJO_OCULTAS + id) ?? "[]");
      return Array.isArray(v) ? v.filter((x): x is number => Number.isInteger(x) && x >= 0) : [];
    } catch {
      return [];
    }
  });
  const cambiar = React.useCallback(
    (nuevas: number[]) => {
      const limpias = [...new Set(nuevas)].sort((a, b) => a - b);
      setOcultas(limpias);
      try {
        if (limpias.length === 0) localStorage.removeItem(PREFIJO_OCULTAS + id);
        else localStorage.setItem(PREFIJO_OCULTAS + id, JSON.stringify(limpias));
      } catch {
        // Sin almacenamiento: vale hasta recargar.
      }
    },
    [id],
  );
  return [ocultas, cambiar];
}

// Botón «Columnas» con una casilla por columna. Siempre queda una a la vista.
export function MenuColumnas({
  columnas,
  ocultas,
  onCambiar,
  compacto = false,
  className,
}: {
  columnas: string[];
  ocultas: number[];
  onCambiar: (ocultas: number[]) => void;
  // Solo el icono, para el rincón del encabezado de una tabla.
  compacto?: boolean;
  className?: string;
}) {
  const visibles = columnas.length - columnas.filter((_, i) => ocultas.includes(i)).length;
  return (
    <DropdownMenu.Root modal={false}>
      <DropdownMenu.Trigger asChild>
        <Button
          variant={compacto ? "ghost" : "outline"}
          size={compacto ? "icon" : "default"}
          aria-label="Columnas"
          className={cn(
            compacto ? "relative size-7 text-muted-foreground hover:text-foreground" : "gap-2 font-normal",
            compacto && visibles < columnas.length && "text-primary",
            className,
          )}
          title={visibles < columnas.length ? `Columnas: se ven ${visibles} de ${columnas.length}` : "Elegir qué columnas se ven"}
        >
          <Columns3 aria-hidden="true" />
          {!compacto && "Columnas"}
          {compacto && visibles < columnas.length && <span className="absolute right-0.5 top-0.5 size-1.5 rounded-full bg-primary" aria-hidden="true" />}
          {!compacto && visibles < columnas.length && (
            <span className="rounded bg-muted px-1.5 font-mono text-[11px] text-muted-foreground">
              {visibles}/{columnas.length}
            </span>
          )}
        </Button>
      </DropdownMenu.Trigger>
      <DropdownMenu.Portal>
        <DropdownMenu.Content align="end" sideOffset={4} className="z-[60] min-w-[13rem] rounded-md border bg-card p-1 text-sm shadow-lg">
          <DropdownMenu.Label className="px-2.5 pb-1 pt-1.5 text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
            Columnas visibles
          </DropdownMenu.Label>
          {columnas.map((nombre, i) => {
            const marcada = !ocultas.includes(i);
            const ultima = marcada && visibles === 1;
            return (
              <DropdownMenu.CheckboxItem
                key={i}
                checked={marcada}
                disabled={ultima}
                // Que el menú siga abierto para marcar varias seguidas.
                onSelect={(e) => e.preventDefault()}
                onCheckedChange={(v) => onCambiar(v ? ocultas.filter((x) => x !== i) : [...ocultas, i])}
                className="flex cursor-default select-none items-center gap-2 rounded-sm px-2.5 py-1.5 outline-none data-[highlighted]:bg-accent data-[disabled]:pointer-events-none data-[disabled]:opacity-50"
              >
                <span className={cn("flex size-4 items-center justify-center rounded border", marcada && "border-primary bg-primary text-primary-foreground")}>
                  <DropdownMenu.ItemIndicator>
                    <Check className="size-3" aria-hidden="true" />
                  </DropdownMenu.ItemIndicator>
                </span>
                {nombre}
              </DropdownMenu.CheckboxItem>
            );
          })}
          {ocultas.length > 0 && (
            <>
              <DropdownMenu.Separator className="my-1 h-px bg-border" />
              <DropdownMenu.Item
                onSelect={() => onCambiar([])}
                className="flex cursor-default select-none items-center rounded-sm px-2.5 py-1.5 text-muted-foreground outline-none data-[highlighted]:bg-accent data-[highlighted]:text-foreground"
              >
                Mostrar todas
              </DropdownMenu.Item>
            </>
          )}
        </DropdownMenu.Content>
      </DropdownMenu.Portal>
    </DropdownMenu.Root>
  );
}

function esPermutacion(o: unknown, n: number): o is number[] {
  return Array.isArray(o) && o.length === n && [...o].sort((a, b) => a - b).every((v, k) => v === k);
}

type Elemento = React.ReactElement<{ children?: React.ReactNode; className?: string; valor?: Valor; texto?: unknown; sinOrden?: boolean; title?: string }>;
type Valor = string | number | boolean | null | undefined;

const esElemento = (n: React.ReactNode): n is Elemento => React.isValidElement(n);
const esFila = (n: React.ReactNode): n is Elemento => esElemento(n) && n.type === "tr";

// Texto de una celda, para ordenar cuando no trae un valor explícito.
function textoDe(nodo: React.ReactNode): string {
  if (nodo === null || nodo === undefined || typeof nodo === "boolean") return "";
  if (typeof nodo === "string" || typeof nodo === "number") return String(nodo);
  if (Array.isArray(nodo)) return nodo.map(textoDe).join(" ");
  if (esElemento(nodo)) return typeof nodo.props.texto === "string" ? nodo.props.texto : textoDe(nodo.props.children);
  return "";
}

function valorDe(celda: React.ReactNode): string | number {
  if (!esElemento(celda)) return "";
  const v = celda.props.valor;
  if (typeof v === "number") return v;
  if (typeof v === "boolean") return v ? 1 : 0;
  if (typeof v === "string") return v;
  return textoDe(celda.props.children).trim();
}

function compararValores(a: string | number, b: string | number) {
  if (typeof a === "number" && typeof b === "number") return a - b;
  return comparar(String(a), String(b));
}

// Control de ordenación de un encabezado. Es un <span> con papel de botón y no
// un <button> para que arrastrar el encabezado funcione en todos los navegadores.
function BotonOrden({ activo, asc, onPulsar, children }: { activo: boolean; asc: boolean; onPulsar: () => void; children: React.ReactNode }) {
  const Icono = !activo ? ChevronsUpDown : asc ? ArrowUp : ArrowDown;
  return (
    <span
      role="button"
      tabIndex={0}
      onClick={onPulsar}
      onKeyDown={(e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          onPulsar();
        }
      }}
      title="Pulsa para ordenar; arrastra para mover la columna (o Alt + flechas)"
      className={cn(
        "-mx-1 inline-flex cursor-pointer items-center gap-1 rounded px-1 py-0.5 uppercase tracking-wider transition-colors hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
        activo && "text-foreground",
      )}
    >
      {children}
      <Icono className={cn("size-3", !activo && "opacity-50")} aria-hidden="true" />
    </span>
  );
}

interface PropsTabla extends React.TableHTMLAttributes<HTMLTableElement> {
  // Nombre de la tabla: activa mover columnas, ordenar y recordarlo en la sesión.
  id?: string;
  // false cuando las filas las ordena el servidor (tablas paginadas).
  ordenLocal?: boolean;
  // Paginación en el navegador: muestra solo las filas [desde, hasta) DESPUÉS
  // de ordenar, para que el orden abarque todas y no solo la página. Requiere id.
  tramo?: [number, number];
  // Columnas ocultas, por su posición original. Sin esta prop, una tabla con id
  // lleva su propio botón «Columnas» en el rincón del encabezado y guarda la
  // elección ella misma (useColumnasOcultas); con ella, la página pone el botón.
  ocultas?: number[];
}

export function Table({ id, ordenLocal = true, tramo, ocultas, className, children, ...props }: PropsTabla) {
  const [columnas, setColumnas] = React.useState<number[] | null>(() => (id ? leerSesion<number[]>(`${id}:columnas`) : null));
  const [orden, setOrden] = React.useState<{ col: number; asc: boolean } | null>(() =>
    id && ordenLocal ? leerSesion<{ col: number; asc: boolean }>(`${id}:orden`) : null,
  );
  // Posiciones visibles de la columna que se arrastra y de la que está debajo.
  const [arrastrada, setArrastrada] = React.useState<number | null>(null);
  const [sobre, setSobre] = React.useState<number | null>(null);
  const [ocultasPropias, setOcultasPropias] = useColumnasOcultas(id ?? "");
  // Botón propio solo si la página no lleva el suyo.
  const conBoton = Boolean(id) && ocultas === undefined;
  const ocultasEfectivas = ocultas ?? (id ? ocultasPropias : []);
  // Ancho del contenido de cada columna (sin el relleno), por su posición
  // original. Sin entrada, ancho automático.
  const [anchos, setAnchos] = React.useState<Record<number, number>>(() => (id ? (leerSesion<Record<number, number>>(`${id}:anchos`) ?? {}) : {}));
  const [redimensionando, setRedimensionando] = React.useState<number | null>(null);
  const tirando = React.useRef<{ col: number; x0: number; inicio: number } | null>(null);
  // Se guarda al soltar, no en cada píxel del arrastre.
  React.useEffect(() => {
    if (id && redimensionando === null) guardarSesion(`${id}:anchos`, Object.keys(anchos).length > 0 ? anchos : null);
  }, [id, anchos, redimensionando]);

  let contenido: React.ReactNode = children;
  let movidas = false;

  if (id) {
    const partes = React.Children.toArray(children);
    const cabeza = partes.find((x) => esElemento(x) && x.type === "thead") as Elemento | undefined;
    const filaCabeza = cabeza ? React.Children.toArray(cabeza.props.children).find(esFila) : undefined;
    const n = filaCabeza ? React.Children.toArray(filaCabeza.props.children).length : 0;
    const vista = esPermutacion(columnas, n) ? columnas : Array.from({ length: n }, (_, k) => k);
    movidas = vista.some((v, k) => v !== k);
    // Lo que se pinta: el orden elegido sin las columnas ocultas (nunca todas).
    const enPantalla = vista.filter((o) => !ocultasEfectivas.includes(o));
    const pintadas = enPantalla.length > 0 ? enPantalla : vista;

    // de y a son posiciones en pantalla; se traducen al orden completo para que
    // mover una columna no descoloque las ocultas.
    const mover = (de: number, a: number) => {
      if (de === a || a < 0 || a >= pintadas.length) return;
      const desde = vista.indexOf(pintadas[de]);
      const hasta = vista.indexOf(pintadas[a]);
      const nueva = [...vista];
      const [quitada] = nueva.splice(desde, 1);
      nueva.splice(hasta, 0, quitada);
      setColumnas(nueva);
      guardarSesion(`${id}:columnas`, nueva);
    };
    const soltar = () => {
      setArrastrada(null);
      setSobre(null);
    };
    const ordenarPor = (col: number) => {
      // Ascendente, descendente y, a la tercera, como venía.
      const nuevo = orden?.col !== col ? { col, asc: true } : orden.asc ? { col, asc: false } : null;
      setOrden(nuevo);
      guardarSesion(`${id}:orden`, nuevo);
    };

    const encabezado = (celda: React.ReactNode, original: number, pos: number) => {
      if (!esElemento(celda)) return celda;
      const ordenable = ordenLocal && celda.type === Th && !celda.props.sinOrden;
      const activo = orden?.col === original;
      const extra = {
        // Mientras se ajusta el ancho, el encabezado no se arrastra.
        draggable: redimensionando === null,
        ancho: anchos[original],
        onDragStart: (e: React.DragEvent) => {
          if (redimensionando !== null) {
            e.preventDefault();
            return;
          }
          setArrastrada(pos);
          e.dataTransfer.effectAllowed = "move";
          e.dataTransfer.setData("text/plain", String(pos));
        },
        onDragOver: (e: React.DragEvent) => {
          if (arrastrada === null) return;
          e.preventDefault();
          e.dataTransfer.dropEffect = "move";
          if (sobre !== pos) setSobre(pos);
        },
        onDrop: (e: React.DragEvent) => {
          e.preventDefault();
          if (arrastrada !== null) mover(arrastrada, pos);
          soltar();
        },
        onDragEnd: soltar,
        onKeyDown: (e: React.KeyboardEvent) => {
          if (!e.altKey || (e.key !== "ArrowLeft" && e.key !== "ArrowRight")) return;
          e.preventDefault();
          mover(pos, pos + (e.key === "ArrowLeft" ? -1 : 1));
        },
        title: celda.props.title ?? "Arrastra para mover la columna",
        className: cn(
          celda.props.className,
          "group/cabecera relative cursor-grab select-none active:cursor-grabbing",
          arrastrada === pos && "opacity-50",
          sobre === pos && arrastrada !== null && arrastrada !== pos && "bg-primary/15 shadow-[inset_2px_0_0_hsl(var(--primary))]",
        ),
        ...(ordenable ? { "aria-sort": activo ? (orden.asc ? "ascending" : "descending") : "none" } : {}),
      };
      const ajustarA = (w: number) => setAnchos((a) => ({ ...a, [original]: Math.max(ANCHO_MINIMO, Math.round(w)) }));
      const anchoActual = (el: HTMLElement) => {
        const th = el.closest("th");
        if (!th) return ANCHO_MINIMO;
        const cs = getComputedStyle(th);
        return th.getBoundingClientRect().width - parseFloat(cs.paddingLeft) - parseFloat(cs.paddingRight);
      };
      // El asa avisa de que la columna se arrastra; no ocupa sitio para no
      // descentrar el título.
      const asa = (
        <GripVertical
          key="rc-asa"
          aria-hidden="true"
          className="pointer-events-none absolute left-0.5 top-1/2 size-3 -translate-y-1/2 opacity-0 transition-opacity group-hover/cabecera:opacity-60"
        />
      );
      // Tirador del borde derecho: arrastrar cambia el ancho; doble clic lo
      // devuelve a automático; con el teclado, flechas izquierda y derecha.
      const tirador = (
        <span
          key="rc-tirador"
          role="separator"
          aria-orientation="vertical"
          aria-label="Ancho de la columna"
          tabIndex={0}
          title="Arrastra para cambiar el ancho; doble clic, ancho automático"
          draggable={false}
          onDragStart={(e) => {
            e.preventDefault();
            e.stopPropagation();
          }}
          onClick={(e) => e.stopPropagation()}
          onPointerDown={(e) => {
            e.preventDefault();
            e.stopPropagation();
            tirando.current = { col: original, x0: e.clientX, inicio: anchoActual(e.currentTarget) };
            setRedimensionando(original);
            e.currentTarget.setPointerCapture(e.pointerId);
          }}
          onPointerMove={(e) => {
            const t = tirando.current;
            if (t && t.col === original) ajustarA(t.inicio + e.clientX - t.x0);
          }}
          onPointerUp={() => {
            tirando.current = null;
            setRedimensionando(null);
          }}
          onPointerCancel={() => {
            tirando.current = null;
            setRedimensionando(null);
          }}
          onDoubleClick={(e) => {
            e.stopPropagation();
            setAnchos(({ [original]: _quitado, ...resto }) => resto);
          }}
          onKeyDown={(e) => {
            if (e.key !== "ArrowLeft" && e.key !== "ArrowRight") return;
            e.preventDefault();
            e.stopPropagation();
            ajustarA((anchos[original] ?? anchoActual(e.currentTarget)) + (e.key === "ArrowLeft" ? -16 : 16));
          }}
          className={cn(
            "absolute -right-1 top-0 z-10 h-full w-2 cursor-col-resize touch-none select-none focus-visible:outline-none",
            "after:absolute after:inset-y-2 after:left-1/2 after:w-px after:-translate-x-1/2 after:bg-border after:transition-colors",
            "hover:after:bg-primary focus-visible:after:bg-primary",
            redimensionando === original && "after:bg-primary",
          )}
        />
      );
      return React.cloneElement(
        celda as React.ReactElement<Record<string, unknown>>,
        extra,
        <>
          {asa}
          {ordenable ? (
            <BotonOrden activo={activo} asc={activo ? orden.asc : true} onPulsar={() => ordenarPor(original)}>
              {celda.props.children}
            </BotonOrden>
          ) : (
            celda.props.children
          )}
          {tirador}
        </>,
      );
    };

    // Nombres para el menú, sacados del propio encabezado.
    const nombres = filaCabeza
      ? React.Children.toArray(filaCabeza.props.children).map((c, k) => {
          const t = esElemento(c) ? textoDe(c.props.children).trim() : "";
          return t || (esElemento(c) && typeof c.props.title === "string" ? c.props.title : `Columna ${k + 1}`);
        })
      : [];
    // Las filas de una sola celda que abarcan toda la tabla (sin datos, títulos
    // de grupo) se ajustan a las columnas que se ven.
    const ancho = pintadas.length + (conBoton ? 1 : 0);
    const ajustarAncho = (fila: React.ReactNode) => {
      if (!esFila(fila)) return fila;
      const celdas = React.Children.toArray(fila.props.children);
      const unica = celdas.length === 1 ? celdas[0] : null;
      if (!esElemento(unica) || !(unica.props as { colSpan?: number }).colSpan) return fila;
      return React.cloneElement(fila, undefined, React.cloneElement(unica as React.ReactElement<Record<string, unknown>>, { colSpan: ancho }));
    };

    contenido = partes.map((parte) => {
      if (!esElemento(parte)) return parte;
      if (parte.type === "thead") {
        const filas = React.Children.toArray(parte.props.children).map((fila) => {
          if (!esFila(fila)) return fila;
          const celdas = React.Children.toArray(fila.props.children);
          if (celdas.length !== n) return fila;
          const cabeceras = pintadas.map((original, pos) => encabezado(celdas[original], original, pos));
          if (conBoton) {
            // Pegada a la derecha: en pantallas estrechas sigue a la vista aunque la tabla se desplace.
            cabeceras.push(
              <th key="rc-columnas" className="sticky right-0 h-9 w-9 bg-card px-1 text-right align-middle last:rounded-tr-lg">
                <div className="absolute inset-0 bg-muted/40" aria-hidden="true" />
                <MenuColumnas compacto columnas={nombres} ocultas={ocultasEfectivas} onCambiar={setOcultasPropias} className="relative" />
              </th>,
            );
          }
          return React.cloneElement(fila, undefined, cabeceras);
        });
        return React.cloneElement(parte, undefined, filas);
      }
      if (parte.type === "tbody") {
        // Las filas sueltas (título de grupo, «Ver más») guardan su sitio: las
        // que vienen antes de los datos van delante y las de después, detrás.
        const otras: React.ReactNode[] = [];
        const finales: React.ReactNode[] = [];
        const datos: { fila: Elemento; celdas: React.ReactNode[] }[] = [];
        for (const fila of React.Children.toArray(parte.props.children)) {
          const celdas = esFila(fila) ? React.Children.toArray(fila.props.children) : [];
          if (esFila(fila) && celdas.length === n) datos.push({ fila, celdas });
          else (datos.length > 0 ? finales : otras).push(fila);
        }
        if (orden && orden.col < n) {
          const sentido = orden.asc ? 1 : -1;
          datos.sort((x, y) => compararValores(valorDe(x.celdas[orden.col]), valorDe(y.celdas[orden.col])) * sentido);
        }
        const visibles = tramo ? datos.slice(tramo[0], tramo[1]) : datos;
        const relleno = conBoton ? [<td key="rc-columnas" className="border-t" />] : [];
        return React.cloneElement(parte, undefined, [
          ...otras.map(ajustarAncho),
          ...visibles.map(({ fila, celdas }) =>
            React.cloneElement(fila, undefined, [
              ...pintadas.map((original) =>
                anchos[original] !== undefined && esElemento(celdas[original])
                  ? React.cloneElement(celdas[original] as React.ReactElement<Record<string, unknown>>, { ancho: anchos[original] })
                  : celdas[original],
              ),
              ...relleno,
            ]),
          ),
          ...finales.map(ajustarAncho),
        ]);
      }
      return parte;
    });
  }

  const restablecer = () => {
    if (!id) return;
    setColumnas(null);
    setOrden(null);
    setAnchos({});
    guardarSesion(`${id}:columnas`, null);
    guardarSesion(`${id}:orden`, null);
    guardarSesion(`${id}:anchos`, null);
  };

  return (
    <>
      <div className="w-full overflow-x-auto">
        <table className={cn("w-full caption-bottom text-sm [&_tbody_tr:hover]:bg-muted/50 [&_tbody_tr]:transition-colors", className)} {...props}>
          {contenido}
        </table>
      </div>
      {id && (movidas || orden !== null || Object.keys(anchos).length > 0) && (
        <div className="flex justify-end border-t px-4 py-1.5">
          <button
            type="button"
            onClick={restablecer}
            className="rounded font-sans text-[11px] text-muted-foreground underline-offset-2 hover:text-foreground hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            Restablecer columnas, anchos y orden
          </button>
        </div>
      )}
    </>
  );
}

// sinOrden: la columna no se puede ordenar (por ejemplo, la de acciones).
// ancho: lo pone Table cuando se ajusta la columna (ver ConAncho).
// encoge: en escritorio la columna cede ancho para que la tabla quepa sin barra
// horizontal y su texto se corta con «…» (ver encogible).
export function Th({
  className,
  sinOrden: _sinOrden,
  ancho,
  encoge = false,
  children,
  style,
  ...props
}: React.ThHTMLAttributes<HTMLTableCellElement> & { sinOrden?: boolean; ancho?: number; encoge?: boolean }) {
  return (
    <th
      className={cn("h-9 whitespace-nowrap bg-muted/40 px-4 text-left align-middle text-[11px] font-semibold uppercase tracking-wider text-muted-foreground first:rounded-tl-lg last:rounded-tr-lg", encoge && ancho === undefined && encogible, className)}
      // Con ancho fijado, el th lo declara también (sin contar el relleno): si
      // no, la tabla reparte el espacio sobrante y la columna crece sola.
      style={ancho === undefined ? style : { ...style, width: ancho, boxSizing: "content-box" }}
      {...props}
    >
      <ConAncho ancho={ancho}>{children}</ConAncho>
    </th>
  );
}

// Columna que cede ancho: max-width 0 quita su mínimo en el reparto de la tabla
// y el porcentaje de ancho que le pone la página (lg:w-[..%]) decide cuánto le
// queda. Solo en escritorio: en el teléfono la tabla sigue desplazándose. Una
// columna ajustada a mano (ancho) conserva su ancho y no encoge.
const encogible = "lg:max-w-0 lg:overflow-hidden lg:text-ellipsis";

// Ancho mínimo de una columna ajustada a mano, en px.
const ANCHO_MINIMO = 40;

// En una tabla de ancho automático, el width de una celda no baja del ancho de
// su texto. Para que una columna ajustada a mano se pueda estrechar, su
// contenido va en un bloque de ese ancho exacto; lo que no cabe se corta con «…».
// Los elementos absolutos (asa, tirador) quedan fuera porque se posicionan
// respecto a la celda, no a este bloque.
// El bloque está siempre (display: contents si no hay ancho): si apareciera al
// fijar el ancho, React volvería a montar el contenido y el tirador perdería el
// arrastre a mitad.
function ConAncho({ ancho, children }: { ancho?: number; children: React.ReactNode }) {
  return (
    <div style={ancho === undefined ? undefined : { width: ancho }} className={ancho === undefined ? "contents" : "overflow-hidden text-ellipsis whitespace-nowrap"}>
      {children}
    </div>
  );
}

// valor: por lo que se ordena la celda cuando su texto no sirve (una fecha
// escrita «21/11/26» se ordena por su fecha real, un número por su número).
export function Td({
  className,
  valor: _valor,
  ancho,
  encoge = false,
  children,
  ...props
}: React.TdHTMLAttributes<HTMLTableCellElement> & { valor?: Valor; ancho?: number; encoge?: boolean }) {
  return (
    <td className={cn("border-t px-4 py-2.5 align-middle", encoge && ancho === undefined && encogible, className)} {...props}>
      <ConAncho ancho={ancho}>{children}</ConAncho>
    </td>
  );
}

// Dato técnico (IP, red) con un botón para copiarlo que aparece al pasar el
// ratón o al llegar con el teclado; en pantallas táctiles está siempre.
// flotante: el botón no ocupa sitio (queda a la derecha, fuera del flujo), para
// que un texto centrado quede de verdad en el centro de la celda.
export function Copiable({ texto, className, flotante = false }: { texto: string | null | undefined; className?: string; flotante?: boolean }) {
  const [hecho, setHecho] = React.useState(false);
  if (!texto) return <span className={className}>—</span>;
  const copiar = async () => {
    try {
      await navigator.clipboard.writeText(texto);
      setHecho(true);
      window.setTimeout(() => setHecho(false), 1500);
    } catch {
      // Sin permiso para el portapapeles: el texto sigue ahí para seleccionarlo.
    }
  };
  return (
    <span className={cn("group/copia inline-flex items-center gap-1 font-mono", flotante && "relative", className)}>
      <span className="whitespace-nowrap">{texto}</span>
      <button
        type="button"
        onClick={copiar}
        aria-label={hecho ? "Copiado" : `Copiar ${texto}`}
        title={hecho ? "Copiado" : "Copiar"}
        className={cn(
          "rounded p-0.5 text-muted-foreground opacity-0 transition-opacity hover:text-foreground focus-visible:opacity-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring group-hover/copia:opacity-100 [@media(hover:none)]:opacity-100",
          flotante && "absolute left-full top-1/2 ml-0.5 -translate-y-1/2 bg-card",
        )}
      >
        {hecho ? <Check className="size-3.5 text-success" /> : <Copy className="size-3.5" />}
      </button>
    </span>
  );
}

// Lo que se ve en una tabla sin filas: icono, motivo y, si hace falta, qué hacer.
export function EstadoVacio({
  titulo,
  descripcion,
  icono: Icono = Inbox,
}: {
  titulo: string;
  descripcion?: string;
  icono?: React.ComponentType<{ className?: string }>;
}) {
  return (
    <div className="flex flex-col items-center justify-center px-4 py-10 text-center">
      <div className="mb-3 flex size-10 items-center justify-center rounded-full bg-muted text-muted-foreground" aria-hidden="true">
        <Icono className="size-5" />
      </div>
      <p className="text-sm font-medium text-foreground">{titulo}</p>
      {descripcion && <p className="mt-1 max-w-sm text-xs text-muted-foreground">{descripcion}</p>}
    </div>
  );
}

export function Select({ className, ...props }: React.SelectHTMLAttributes<HTMLSelectElement>) {
  return (
    <select
      className={cn(
        "h-9 rounded-md border border-input bg-background px-2.5 text-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
        className,
      )}
      {...props}
    />
  );
}

// Orden de una tabla: qué columna y en qué sentido. Pulsar la misma columna
// invierte el sentido; pulsar otra empieza en ascendente.
export interface Orden<C extends string> {
  campo: C;
  asc: boolean;
}

// clave: nombre con el que el orden se recuerda durante la sesión.
export function useOrden<C extends string>(inicial: C, clave?: string, ascendente = true) {
  const [orden, setOrden] = React.useState<Orden<C>>(() => (clave ? leerSesion<Orden<C>>(`${clave}:orden`) : null) ?? { campo: inicial, asc: ascendente });
  const ordenarPor = React.useCallback(
    (campo: C) =>
      setOrden((o) => {
        const nuevo = { campo, asc: o.campo === campo ? !o.asc : true };
        if (clave) guardarSesion(`${clave}:orden`, nuevo);
        return nuevo;
      }),
    [clave],
  );
  return { orden, ordenarPor };
}

// Compara textos como se leen en español (sin distinguir mayúsculas ni tildes
// y con los números en su orden natural).
const comparador = new Intl.Collator("es", { sensitivity: "base", numeric: true });
export function comparar(a: string | number | boolean, b: string | number | boolean) {
  if (typeof a === "string" && typeof b === "string") return comparador.compare(a, b);
  return Number(a) - Number(b);
}

export function ThOrden<C extends string>({
  campo,
  orden,
  onOrden,
  children,
  ...resto
}: {
  campo: C;
  orden: Orden<C>;
  onOrden: (campo: C) => void;
  children: React.ReactNode;
  encoge?: boolean;
} & Omit<React.ThHTMLAttributes<HTMLTableCellElement>, "children">) {
  const activo = orden.campo === campo;
  return (
    <Th {...resto} aria-sort={activo ? (orden.asc ? "ascending" : "descending") : "none"}>
      <BotonOrden activo={activo} asc={orden.asc} onPulsar={() => onOrden(campo)}>
        {children}
      </BotonOrden>
    </Th>
  );
}

export const Dialog = DialogPrimitive.Root;

// Ancho de una ventana según lo que lleva: «sm» avisos, confirmaciones y formularios de uno o dos campos;
// «md» (por defecto) formularios normales; «lg» formularios a dos columnas.
const anchoDialogo = {
  sm: "max-w-[24rem]",
  md: "max-w-[28rem]",
  lg: "max-w-[36rem]",
  xl: "max-w-[50rem]",
} as const;

export function DialogContent({
  className,
  children,
  titulo,
  descripcion,
  tamano = "md",
  ...props
}: React.ComponentPropsWithoutRef<typeof DialogPrimitive.Content> & { titulo: string; descripcion?: string; tamano?: keyof typeof anchoDialogo }) {
  return (
    <DialogPrimitive.Portal>
      <DialogPrimitive.Overlay className="fixed inset-0 z-50 bg-black/60" />
      <DialogPrimitive.Content
        className={cn(
          "fixed left-1/2 top-1/2 z-50 grid max-h-[90vh] w-[calc(100vw-2rem)] -translate-x-1/2 -translate-y-1/2 gap-3 overflow-y-auto rounded-lg border bg-card p-5 shadow-lg",
          anchoDialogo[tamano],
          className,
        )}
        {...props}
      >
        <div className="space-y-1.5 pr-6">
          <DialogPrimitive.Title className="text-lg font-semibold leading-tight">{titulo}</DialogPrimitive.Title>
          {descripcion ? (
            <DialogPrimitive.Description className="text-sm text-muted-foreground">
              {descripcion}
            </DialogPrimitive.Description>
          ) : (
            <DialogPrimitive.Description className="sr-only">{titulo}</DialogPrimitive.Description>
          )}
        </div>
        {children}
        <DialogPrimitive.Close
          className="absolute right-4 top-4 rounded-sm opacity-70 hover:opacity-100 focus:outline-none focus:ring-2 focus:ring-ring"
          aria-label="Cerrar"
        >
          <X className="size-4" />
        </DialogPrimitive.Close>
      </DialogPrimitive.Content>
    </DialogPrimitive.Portal>
  );
}

export function DialogFooter({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return <div className={cn("flex flex-col-reverse gap-2 sm:flex-row sm:justify-end", className)} {...props} />;
}

export function Paginacion({
  pagina,
  paginas,
  total,
  tamano,
  onPagina,
  onTamano,
  tamanos = [25, 50, 100],
  unidad = "",
}: {
  unidad?: string; // qué se cuenta, si no son filas («grupos»)
  pagina: number;
  paginas: number;
  total: number;
  tamano: number; // 0 = todas las filas en una página
  onPagina: (p: number) => void;
  onTamano: (t: number) => void;
  tamanos?: number[]; // opciones de «Por página»; 0 = «Todos»
}) {
  const desde = total > 0 ? (tamano > 0 ? (pagina - 1) * tamano + 1 : 1) : 0;
  const hasta = tamano > 0 ? Math.min(pagina * tamano, total) : total;
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 border-t px-4 py-3 text-sm">
      <span className="text-muted-foreground" aria-live="polite">
        {total > 0 ? `${desde}–${hasta} de ${total}${unidad ? ` ${unidad}` : ""}` : "Sin resultados"}
      </span>
      <div className="flex flex-wrap items-center gap-2">
        <label className="flex items-center gap-2 text-muted-foreground">
          Por página
          <select
            className="h-9 w-20 rounded-md border border-input bg-background px-3 text-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            value={tamano}
            onChange={(e) => onTamano(Number(e.target.value))}
          >
            {tamanos.map((t) => (
              <option key={t} value={t}>
                {t > 0 ? t : "Todos"}
              </option>
            ))}
          </select>
        </label>
        <Button size="sm" variant="outline" disabled={pagina <= 1} onClick={() => onPagina(1)}>
          Primera
        </Button>
        <Button size="sm" variant="outline" disabled={pagina <= 1} onClick={() => onPagina(pagina - 1)}>
          Anterior
        </Button>
        <span className="whitespace-nowrap px-1">
          Página {pagina} de {paginas}
        </span>
        <Button size="sm" variant="outline" disabled={pagina >= paginas} onClick={() => onPagina(pagina + 1)}>
          Siguiente
        </Button>
        <Button size="sm" variant="outline" disabled={pagina >= paginas} onClick={() => onPagina(paginas)}>
          Última
        </Button>
      </div>
    </div>
  );
}

// Menú desplegable con acciones secundarias para filas de tablas o tarjetas.
export interface AccionMenu {
  texto: string;
  onSelect: () => void;
  peligro?: boolean; // en rojo (Eliminar)
  deshabilitada?: boolean;
  separadoAntes?: boolean; // línea divisoria encima de esta opción
}

export function MenuAcciones({ acciones, etiqueta = "Más acciones" }: { acciones: AccionMenu[]; etiqueta?: string }) {
  return (
    // modal={false}: una opción que abre una ventana (Eliminar → confirmar) no deja la página sin clics.
    <DropdownMenu.Root modal={false}>
      <DropdownMenu.Trigger asChild>
        <Button
          size="icon"
          variant="ghost"
          aria-label={etiqueta}
          title={etiqueta}
          className="size-8 text-muted-foreground hover:text-foreground"
        >
          <MoreHorizontal />
        </Button>
      </DropdownMenu.Trigger>
      <DropdownMenu.Portal>
        <DropdownMenu.Content
          align="end"
          sideOffset={4}
          className="z-[60] min-w-[11rem] rounded-md border bg-card p-1 text-sm shadow-lg"
        >
          {acciones.map((a, i) => (
            <React.Fragment key={i}>
              {a.separadoAntes && <DropdownMenu.Separator className="my-1 h-px bg-border" />}
              <DropdownMenu.Item
                disabled={a.deshabilitada}
                onSelect={a.onSelect}
                className={cn(
                  "flex cursor-default select-none items-center rounded-sm px-2.5 py-1.5 outline-none data-[highlighted]:bg-accent data-[disabled]:pointer-events-none data-[disabled]:opacity-50",
                  a.peligro && "text-destructive data-[highlighted]:bg-destructive/10",
                )}
              >
                {a.texto}
              </DropdownMenu.Item>
            </React.Fragment>
          ))}
        </DropdownMenu.Content>
      </DropdownMenu.Portal>
    </DropdownMenu.Root>
  );
}

// Acciones de una fila a la vista, sin menú: un botón principal con texto
// (Editar) y el resto como iconos con su nombre al pasar el ratón. Las
// peligrosas (Eliminar) van separadas y en rojo al pasar el ratón; la
// confirmación la pide quien recibe onSelect.
export interface AccionFila {
  texto: string;
  icono: LucideIcon;
  onSelect: () => void;
  peligro?: boolean;
  deshabilitada?: boolean;
  separadoAntes?: boolean; // raya divisoria antes de esta acción
}

export function AccionesFila({ principal, acciones, sujeto }: { principal?: React.ReactNode; acciones: AccionFila[]; sujeto: string }) {
  return (
    <div className="flex flex-nowrap items-center justify-center gap-0.5 whitespace-nowrap">
      {principal && <div className="mr-1.5">{principal}</div>}
      {acciones.map((a) => (
        <React.Fragment key={a.texto}>
          {a.separadoAntes && <span aria-hidden="true" className="mx-1 h-4 w-px bg-border" />}
          <Button
            type="button"
            size="icon"
            variant="ghost"
            title={a.texto}
            aria-label={`${a.texto}: ${sujeto}`}
            disabled={a.deshabilitada}
            onClick={a.onSelect}
            className={cn(
              "size-8 text-muted-foreground hover:text-foreground",
              a.peligro && "hover:bg-destructive/10 hover:text-destructive focus-visible:text-destructive",
            )}
          >
            <a.icono aria-hidden="true" />
          </Button>
        </React.Fragment>
      ))}
    </div>
  );
}

// Icono de ayuda contextual que despliega información al pulsar.
export function Ayuda({ children, etiqueta = "Más información" }: { children: React.ReactNode; etiqueta?: string }) {
  return (
    <Popover.Root>
      <Popover.Trigger asChild>
        <button
          type="button"
          aria-label={etiqueta}
          className="inline-flex size-5 items-center justify-center rounded-full align-middle text-muted-foreground hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
        >
          <CircleHelp className="size-4" />
        </button>
      </Popover.Trigger>
      <Popover.Portal>
        <Popover.Content
          side="bottom"
          align="start"
          sideOffset={6}
          className="z-[60] max-w-xs rounded-md border bg-card p-3 text-xs leading-relaxed text-muted-foreground shadow-lg"
        >
          {children}
          <Popover.Arrow className="fill-border" />
        </Popover.Content>
      </Popover.Portal>
    </Popover.Root>
  );
}

// Indicador visual de estado compacto con punto de color y texto.
export function Punto({
  tono = "muted",
  children,
  className,
  title,
}: {
  tono?: "success" | "warning" | "destructive" | "primary" | "muted";
  children: React.ReactNode;
  className?: string;
  title?: string;
}) {
  const color =
    tono === "success"
      ? "bg-success"
      : tono === "warning"
        ? "bg-warning"
        : tono === "destructive"
          ? "bg-destructive"
          : tono === "primary"
            ? "bg-primary"
            : "bg-muted-foreground/50";

  return (
    // items-baseline + punto self-center: la línea base del conjunto es la del
    // texto y no el borde inferior del punto, así queda a la par del resto de la fila.
    <span title={title} className={cn("inline-flex items-baseline gap-1.5 whitespace-nowrap text-sm", className)}>
      <span aria-hidden="true" className={cn("size-2 shrink-0 self-center rounded-full", color)} />
      {children}
    </span>
  );
}

// Raíz contenedora para el conjunto de pestañas.
export const Pestanas = TabsPrimitive.Root;

// Lista horizontal de selección de pestañas con soporte para desplazamiento.
export function ListaPestanas({ className, ...props }: React.ComponentPropsWithoutRef<typeof TabsPrimitive.List>) {
  return <TabsPrimitive.List className={cn("flex gap-1 overflow-x-auto border-b scrollbar-none", className)} {...props} />;
}

// Pestaña individual que activa su panel correspondiente.
export function Pestana({ className, ...props }: React.ComponentPropsWithoutRef<typeof TabsPrimitive.Trigger>) {
  return (
    <TabsPrimitive.Trigger
      className={cn(
        "-mb-px whitespace-nowrap border-b-2 border-transparent px-3 py-2 text-sm font-medium text-muted-foreground transition-colors hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring data-[state=active]:border-primary data-[state=active]:text-foreground",
        className,
      )}
      {...props}
    />
  );
}

// Panel contenedor del contenido para la pestaña activa.
export function PanelPestana({ className, ...props }: React.ComponentPropsWithoutRef<typeof TabsPrimitive.Content>) {
  return <TabsPrimitive.Content className={cn("mt-4 space-y-4 focus-visible:outline-none", className)} {...props} />;
}

