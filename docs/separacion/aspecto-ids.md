# Aspecto del panel IDS (2026-12-23)

Extraído de `dashboard.py` y `html_report.py` para la fase 3. Las pantallas nuevas usan el **estilo aprobado**
(menú lateral, tablas y modales de `ref-radiuscontrol/`) con **los colores, el logo, la tipografía y el login del
IDS** que recoge este documento (decisión del dueño, 2026-12-23). Las líneas son orientativas: buscar por nombre.

## Colores (tema claro, `_NAV_CSS` `:root`)

| Token | Valor | Uso |
|---|---|---|
| `--bg` | `#f6f7f9` | fondo de página (degradado `#e9eef6` → `--bg` en los primeros 360 px) |
| `--surface` | `#fff` | tarjetas, barras, modales |
| `--ink` / `--ink-2` / `--ink-3` | `#0f1720` / `#4b5563` / `#8a93a0` | texto principal / secundario / etiquetas |
| `--line` / `--line-2` | `#e5e8ec` / `#eef0f3` | bordes de tarjeta / separadores de fila |
| `--brand` / `--brand-ink` / `--brand-soft` | `#2a78d6` / `#1c5cab` / `#eaf2fd` | primario, hover, fondos azules suaves |
| `--ok` / `--warn` / `--bad` | `#1a7f37` / `#b45309` / `#c0392b` | éxito / aviso / peligro |
| radios | 8 / 12 / 16 px | `--r-sm/md/lg` (tarjetas 14 px) |
| sombras | `--sh-1` `0 1px 2px rgba(15,23,32,.06),0 1px 1px rgba(15,23,32,.04)`; `--sh-2` `0 4px 14px rgba(15,23,32,.08),0 1px 3px rgba(15,23,32,.06)` | |

- Barra superior actual: degradado `#0a1020 → #10213d → #0a1020`. En el menú lateral nuevo, la franja usa ese
  azul noche como base (en lugar del violeta de RadiusControl).
- Botón primario: degradado `#3a8af0 → #2a78d6`; peligro `#d4493a → #c0392b`; radio 9 px.
- Inputs: borde `#d3d8de`, radio 8 px, foco `--brand` + anillo `0 0 0 3px rgba(42,120,214,.18)`.
- Tablas: cabecera `#f8f9fb`, 11.5 px en mayúsculas con `letter-spacing .04em`; hover de fila `#f8fafd`.
- Chips de dueño (`obadge`): ok `#e6f4ea/#1a7f37/#b7e0c2`; unk `#fdf0e6/#a15c12/#f2d3ad`; none
  `#f1f1ef/#6b6a66/#e0dfda`; pend `#f6f7f9/#9a9a95` borde punteado `#d7d6d2`; bad `#fdecec/#b52a2a/#f3c4c4`.
- Severidad de alertas: INFECTADO `#e34948`, ATAQUE `#eb6834`, SOSPECHOSO `#eda100`, OTRO `#8a8a86`.
- Pastilla «EN VIVO»: `#fdecea` / texto `#c0392b` / borde `#f7c9c4`, punto `#e34948` que late.
- Chip de punto (`nodochip`): `#eef4fd` / `#184f95` / borde `#cfe0f6`.

**Modo oscuro.** Hoy es un filtro que invierte la página (`html[data-theme=dark]`), con la preferencia en
`localStorage['ids-theme']` (`dark`|`light`, si no hay, `prefers-color-scheme`). En el frontend nuevo: **tokens
oscuros explícitos** (sin `invert`), misma clave `ids-theme` para que se conserve la elección del usuario.

## Tipografía

- Base: `Inter, system-ui, …` 14 px / 1.5. Monoespaciada (IPs, puertos, firmas): `ui-monospace, SFMono-Regular,
  "Cascadia Mono", Consolas, monospace`. En el frontend, Inter y JetBrains Mono empaquetadas
  (`@fontsource-variable`), nunca desde un CDN.
- h1 21–25 px / 700–800 con `letter-spacing -.02em`; h2 16 px; KPI 26–32 px / 800.

## Login

Página propia: fondo `linear-gradient(140deg,#0a0f1a,#0d1a2e 55%,#0a0f1a)` con dos `radial-gradient` (azul
`rgba(42,120,214,.28)` arriba, verde `rgba(27,175,122,.20)` abajo a la derecha) y una trama de puntos
`rgba(255,255,255,.05)` cada 24 px. Columna de 360 px (máx. 94vw) centrada: logo del IDS (132 px), tarjeta blanca
(radio 18 px, padding 26×30, sombra `0 30px 70px rgba(0,0,0,.5)`), subtítulo «Panel de detección de ataques»,
campos «Usuario» y «Clave», botón «Entrar» a todo el ancho (degradado `#2a78d6 → #1f65bd`). Error en
`#fbeaea / #c0392b`. Si la página no va por HTTPS y no es localhost, aviso de conexión sin cifrar. Pie «Acceso
restringido».

## Barra y punto activo (lo que el menú lateral nuevo debe conservar)

- Secciones (orden actual): En vivo, Top orígenes, Detalle, Cuarentena, Consultar IP (Reputación), Histórico,
  Reporte (Conducta), Eventos, Exclusiones, Puntos, Registro, Ajustes, Documentación. Cada una solo si el usuario
  tiene su permiso (`NAV_PERMISO`).
- Selector de punto: «Todos los puntos (acumulado)» (o «Todos mis puntos» si es limitado) + cada punto como
  `nombre (pid) · salud`, con un punto de color con la salud del punto activo. Usuario con un solo punto: solo
  su nombre, sin selector. No aparece en Puntos ni en las pantallas sin punto.
- Logo y nombre de la empresa (de Ajustes › Empresa) visibles en la cabecera.
- Menú de usuario: foto o iniciales, nombre y rol, Mi cuenta, Cambiar contraseña, Cerrar sesión, y cuenta atrás de
  la sesión (12 h desde el login; al llegar a 0, al login). Admin: aviso de actualización disponible (punto
  naranja que late).
- Botón de tema claro/oscuro.

## En vivo

- Cabecera: título, subtítulo con la cobertura («últimas 24 horas»…), pastilla EN VIVO, selector de ventana
  (30 min, 1 h, 3 h, 6 h, 12 h, 24 h; solo con `ajustes.ventana`) y, mientras se genera otra ventana, la pastilla
  «generando… (mostrando X) · N de M».
- Bloques: tarjetas KPI (rejilla `minmax(178px,1fr)`, 2 columnas en el teléfono); línea de tiempo de barras
  (48 barras para 24 h, crecen al aparecer); barras horizontales de los top; mapa mundial de destinos (TopoJSON
  `countries-110m.json`, coropleta + arcos desde la red propia, detalle al pasar el ratón); Top 5 de orígenes con
  su desglose.
- Se refresca solo: cada 20 s mira la versión del resumen y solo si cambió vuelve a pedir los datos; sin
  sondear con la pestaña oculta.

## Otros

- Las tablas viejas ordenan (orden en `sessionStorage`); las nuevas siguen el estilo aprobado (mover, ancho,
  ocultar, paginación, todo en `localStorage`).
- Avisos de resultado: siempre en modal (`ask` / `aviso` hoy), nunca banners.
- Breakpoints usados hoy: 1240 (menú compacto), 820, 520, 420. Revisión obligatoria en escritorio y a 390 px.
