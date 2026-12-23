# Separación de backend y frontend del panel — auditoría y plan

Estado: **auditoría (fase 0)**. Ningún cambio de código ni de producción. Rama `separacion-front-back`.

## 1. Situación actual

El panel es un único programa Python (`images/panel/rootfs/usr/local/lib/ids-panel/`) que hace a la vez de
API, de lógica de negocio y de generador de la interfaz. Corre en el contenedor `ids-maat-panel`, en la red
`ids-core` (10.210.255.2), escuchando en `IDS_PUERTO` (5637) y publicado en el host por `core.yml.tmpl`
(`ports: PUERTO_PANEL:PUERTO_CONTENEDOR`). El TLS lo pone un proxy externo.

| Pieza | Tamaño | Qué tiene |
|---|---|---|
| `dashboard.py` | 24 223 líneas | lógica + ~9 000 líneas de HTML/CSS/JS (≈ 35 %) + servidor HTTP `class H` |
| `puntos_web.py` | 4 176 | pantalla Puntos (lógica + ~450 líneas de HTML) |
| `html_report.py` | 2 814 | informe y mapa (HTML propio) |
| `eventos_web.py` | 1 520 | pantalla Eventos (lógica + HTML) |
| resto (`nodos`, `dns_ids`, `idspanel/`…) | ~5 000 | lógica pura, sin interfaz |
| `share/ids-panel/` | ~120 KB | `tailwind.css`, mapa (topojson) |

## 2. Acoplamientos encontrados

1. **El backend genera el HTML.** 79 ramas `if path/ruta ==` en `_get` (l.21822) y `_post` (l.22240): casi todas
   devuelven páginas (`*_page`, `_card_*`, `wrap()`, `nav()`), no JSON. Las mayores: `documentacion_page`
   (1 999 líneas), `perfil_page`/Ajustes (1 207), `cuarentena_page` (656), `reputacion_page` (439),
   `_selector_nodo` (381), `historico_page` (362), `ficha_page` (346).
2. **Las acciones son formularios con redirección.** Los POST devuelven otra página o un `303` con aviso en la
   URL (`ajustes_aviso_url`), no un resultado JSON. Una SPA necesita la versión JSON de cada acción.
3. **CSS y JS embebidos como cadenas:** `_NAV_CSS`, `_CD_CSS`, `_SORT_JS`, `_POS_JS`, `_ASK`, `_JS_ENVIVO`,
   `_CD_JS`… (39 `<style>` y 32 `<script>` literales). Datos inyectados en la página con `json.dumps`
   (`PERM_JS` l.10368).
4. **El backend sirve estáticos:** `/vendor/tailwind.css` (l.21837), `/vendor/mapa/` (l.21858), `/logo.png` y
   `/favicon.ico` desde base64 en memoria (l.14929).
5. **Tailwind se compila leyendo los `.py`** (`images/panel/tailwind/tailwind.config.js` escanea
   `ids-panel/**/*.py`): el CSS depende del código del backend.
6. **Permisos por ruta de página** (`PERMISO_RUTA_GET`): mezclan «ver pantalla» y «llamar acción». La API necesita
   su propia tabla de permisos por endpoint (misma semántica).
7. **Sesión y CSRF** por cookie + comprobación de mismo origen (`_post_mismo_origen`). Es compatible con Nginx
   en el mismo origen; no hay que cambiar el modelo de sesión.
8. **Pruebas atadas al archivo:** 50 pruebas leen `dashboard.py` como texto o árbol `ast`; 19 ejecutan funciones
   sueltas por nombre (`_comun.piezas`); `tests/legado/extraer.py` saca JS y rutas por nombre
   (`cuarentena_page`, `_SORT_JS`, `/cuarentena/quitar-uno`…); ~153 aserciones comparan HTML. Mover una función de
   archivo rompe pruebas aunque el comportamiento no cambie.
9. **Salidas que no son HTML ni JSON** (se quedan en el backend tal cual): `/dns/ids-dominios.txt` (texto),
   CSV (l.22045), PDF (l.22080), texto plano de reglas RouterOS (l.22491…).
10. **Despliegue de una sola pieza:** la release y el botón «Actualizar» (`ids-actualizar.sh`) construyen una sola
    imagen de panel; no hay forma de actualizar o revertir la interfaz sin el backend.

## 3. Cómo encajan los requisitos en este proyecto

| Requisito | Aplicación aquí |
|---|---|
| Backend solo API JSON | `ids-maat-panel` pasa a servir solo `/api/…` (+ CSV, PDF, texto, `/dns/…`). |
| Escuchar en 127.0.0.1 | Equivalente en Docker: el panel deja de publicarse en el host; solo lo alcanza Nginx por la red `ids-core`. |
| Puerto por variable | Ya existe: `IDS_PUERTO`. |
| Servicio independiente con systemd | **Decisión D1.** Aquí los servicios son contenedores del núcleo (`core.yml`, orquestado por `ids-orq`, que sí es systemd). |
| Base de datos | No hay PostgreSQL: JSON y SQLite en `/srv/ids/`. Solo el backend los toca. |
| Frontend en `frontend/` → `frontend/dist/` | Nuevo directorio en la raíz del repo; nada de él entra en la imagen del panel. |
| Nginx sirve estáticos y hace de proxy de `/api/` | Nueva imagen `ids-maat-web` (Nginx + `dist/`), publicada en el puerto del panel en lugar de él. |
| HTTPS y certificados en Nginx | **Decisión D2.** Regla vigente: el TLS lo pone siempre un proxy externo. |
| WebSocket | Hoy no hay WebSocket («En vivo» es sondeo). Nginx quedará preparado; no se añade sin pedirlo. |
| Lenguajes | Se mantienen los actuales; no se cambia la tecnología de ninguna de las dos partes. |
| Releases y rollback por separado | Dos imágenes con versión propia en `imagenes.json` (`panel` y `web`); el rollback de cada una es volver a su referencia anterior. |
| Pruebas en laboratorio antes de producción | **Decisión D3.** Hoy no hay VPS de laboratorio (el .149 es producción). |

## 4. Plan por fases (migración gradual, sin perder funciones)

Cada fase se entrega, se prueba y se aprueba por separado. Mientras dure la migración conviven las pantallas
viejas (HTML del backend) y las nuevas (frontend): Nginx enruta cada pantalla migrada al frontend y el resto al
backend. Así no hay un «día del cambio» y no se pierde nada.

| Fase | Contenido | Resultado comprobable |
|---|---|---|
| F1 Infraestructura | Imagen `ids-maat-web` (Nginx): sirve `frontend/dist/`, hace de proxy de todo lo demás hacia el panel y muestra una página propia «Panel no disponible» si el backend no responde. El panel deja de publicarse. `frontend/` con su compilación y Tailwind propio. Scripts de despliegue. Orquestador, release e instalador con la 5.ª imagen. | Mismo panel que hoy, pero detrás de Nginx; apagar el panel deja ver el aviso. |
| F2 API | `/api/v1/…` JSON para sesión, permisos, puntos y cada pantalla, reutilizando las funciones de lógica actuales (sin duplicarlas). Tabla de permisos por endpoint. Pruebas de la API sin frontend. | El backend se prueba entero sin `frontend/`. |
| F3 Pantallas | Migración pantalla por pantalla al frontend (login → barra y selector de punto → Eventos → Puntos → Cuarentena → Reputación → Conducta → Histórico → Ficha → Exclusiones → Registro → Ajustes → Documentación). Cada pantalla: igualdad de funciones contra la vieja + capturas con Playwright. | Cada pantalla migrada sale del backend. |
| F4 Limpieza | Quitar del backend el HTML/CSS/JS y las rutas de páginas; reescribir las pruebas que leían `dashboard.py` como texto para que prueben la API o el frontend. | El backend no contiene interfaz. |

Pantallas a migrar: 13 grandes + tarjetas de Ajustes. F2 y F3 son la mayor parte del trabajo (semanas).

## 5. Scripts de despliegue

Se apoyan en el orquestador (`ids-orq`) y en `imagenes.json`, como el resto del sistema:

- `install.sh`: el instalador actual, con la imagen `web`.
- `deploy-backend.sh` / `deploy-frontend.sh`: construyen o bajan **solo** su imagen, comprueban la versión de API
  que declara el frontend frente a la que ofrece el backend, guardan la referencia anterior y recrean **solo** su
  contenedor.
- `deploy-all.sh`: backend primero, luego frontend.
- `rollback-backend.sh` / `rollback-frontend.sh`: vuelven a la referencia anterior de su imagen; se niegan si la
  versión de API resultante no es compatible con la otra parte, o si el backend trae un cambio de formato de datos
  sin vuelta atrás.
- `healthcheck.sh`: Nginx responde y sirve la interfaz; `/api/v1/salud` responde; versiones de API compatibles.

Compatibilidad: el backend expone `/api/v1/version` (versión de API y mínima admitida); el frontend declara la que
necesita en su `dist/`. Un cambio incompatible sube la versión mayor de la API.

## 6. Validaciones (cómo se comprueba cada una)

1. Backend sin `frontend/`: la imagen del panel no copia nada de `frontend/`; la suite del backend se corre con la
   carpeta borrada.
2. Frontend con el backend apagado: su compilación no hace llamadas de red.
3. Desplegar el frontend no reinicia el backend: comparar el `StartedAt` del contenedor del panel antes y después.
4. Desplegar el backend no recompila el frontend: el script no toca `ids-maat-web`.
5. Interfaz con el backend parado: `docker stop` del panel y captura con Playwright.
6. API no disponible: el frontend muestra el aviso (prueba con el panel parado).
7. Sin pérdida de funciones: lista de igualdad por pantalla (F3) y los datos de `/srv/ids/` no cambian de formato.
8. Tecnologías: sin cambios de lenguaje.
9. Laboratorio antes de producción: ver D3.

## 7. Decisiones pendientes del dueño

- **D1. systemd o contenedor.** Propuesta: backend y Nginx como contenedores independientes del núcleo (es la
  arquitectura del IDS; cada uno se reinicia y actualiza por separado). Una unidad systemd por servicio
  rompería el modelo de instalación y de actualización.
- **D2. TLS.** Propuesta: mantener la regla vigente (el TLS lo pone un proxy externo); Nginx solo HTTP dentro.
  Alternativa: Nginx con certificados propios, lo que contradice esa regla.
- **D3. Laboratorio.** Hace falta una VPS de pruebas con el IDS instalado y sin clientes (el .149 es producción),
  alcanzable por SSH desde maat-vps-ia.
- **D4. Ritmo.** Propuesta: F1 primero (sin cambios visibles) y revisión; después F2+F3 pantalla por pantalla.
