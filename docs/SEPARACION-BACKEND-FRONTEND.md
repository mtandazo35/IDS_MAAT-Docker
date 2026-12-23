# Separación de backend y frontend del panel — auditoría y plan

Estado: **fase 1 en curso** (decisiones en §7, contrato en §8). Rama `separacion-front-back`.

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

## 7. Decisiones del dueño (2026-12-22)

- **D1:** backend y Nginx como **contenedores** independientes del núcleo.
- **D2:** TLS en **los dos modos**: por defecto Nginx solo HTTP detrás del proxy externo (regla vigente); si hay
  certificado y clave en `/srv/ids/tls/`, Nginx termina HTTPS él mismo.
- **D3:** pruebas de módulos limitadas en el .149 (`systemd-run`, tope de memoria y CPU); la prueba real la hace
  el dueño con «Actualizar».
- **D4:** F1 a F4 seguidas, pantalla por pantalla, informando al terminar cada una.
- **D5:** frontend con **TypeScript, React, Vite, TanStack (Query y Table) y React Router**. Node solo para
  compilar (en el build de la imagen), nunca en producción. El backend sigue en Python.

## 8. Contrato de la fase 1

**Imagen `ids-maat-web`** (`images/web/`): build multi-etapa; etapa 1 Node 22 compila `frontend/` (`npm ci &&
npm run build`); etapa 2 `BASE_IMAGE` (`images/base.env`) + `nginx-light`, con `frontend/dist/` en
`/usr/share/ids-web/`. UID/GID fijos **10510**, `read_only`, tmpfs para los temporales de Nginx. El contexto de
build es la raíz del repo (`images/build.sh web` usa `-f images/web/Dockerfile .`).

**Contenedor `ids-core-web`** en la red `ids-core`, IP **10.210.255.3**, escucha en **8080** dentro. Entorno:
`IDS_WEB_UPSTREAM` (por defecto `http://10.210.255.2:5637`). El entrypoint genera la configuración de Nginx al
arrancar: si existen `/tls/cert.pem` y `/tls/key.pem` (montaje `ro` de `/srv/ids/tls`), escucha con `ssl`;
si no, HTTP.

**Rutas de Nginx:**

| Ruta | Destino |
|---|---|
| `/app/assets/` | archivos de `dist/assets/` (caché larga, inmutables) |
| `/app/` y sus subrutas | SPA: `dist/index.html` como respaldo de las rutas internas de React Router |
| `/api/` | proxy al panel; si no responde: `503` JSON `{"ok": false, "codigo": "SIN_SERVICIO"}` |
| todo lo demás | proxy al panel (pantallas viejas mientras dura la migración); si no responde: `no-disponible.html` estática con `503` |

Cabeceras hacia el panel: `Host` original, `X-Forwarded-For` (`$proxy_add_x_forwarded_for`),
`X-Forwarded-Proto`, `X-Forwarded-Host`. Cuerpo de subida hasta 20 MB. Preparado para WebSocket en `/api/`
(`Upgrade`/`Connection`), sin usarlo todavía.

**Orquestador:** si `imagenes.json` trae `web`, `core.yml` lleva el servicio `web` (publica
`PUERTO_PANEL:8080`) y el panel **deja de publicar puertos**; sin `web`, todo queda como hoy. La IP del `web`
entra en `IDS_PROXY` del panel (si no, todas las peticiones parecerían venir de 10.210.255.3: rompería la lista de
IPs de confianza y el bloqueo por intentos). Órdenes nuevas: `ids-orq web aplicar` (recrea solo `web`) y
`panel aplicar` deja de recrear `web` (`--no-deps`).

**Backend (F1):** `GET /api/v1/salud` → `{"ok": true, "version": "<ORQ>", "api": 1}` sin sesión;
`GET /api/v1/version` → `{"api": 1, "api_min": 1, "version": "<ORQ>"}` sin sesión; cualquier otra `/api/…`
→ `404` JSON. Respuestas `Content-Type: application/json; charset=utf-8` y `Cache-Control: no-store`.

**Frontend (F1):** Vite + React + TypeScript (`strict`) + TanStack Query + React Router, `base: "/app/"`.
Cliente de API único (`src/api/`) que llama a rutas relativas `/api/v1/...`; ante error de red, `502`, `503` o
`504` muestra un **modal** «API no disponible» y reintenta solo. Pantalla inicial que muestra la versión del
backend. `dist/ids-web.json` con `{"api_requerida": 1, "version": "<package.json>"}`. Scripts `build`,
`typecheck`, `lint`, `test` (Vitest). Sin secretos ni URLs absolutas.

**Release y actualización:** `web` es la 5.ª imagen, **opcional** como `dns` (una release sin `web` sigue
instalando). `ids-actualizar.sh` y `lab-actualizar.sh` construyen `web` del mismo commit.

**Scripts** (`scripts/despliegue/`, en el servidor, como root, sobre `ids-orq` e `imagenes.json`):
`deploy-backend.sh`, `deploy-frontend.sh`, `deploy-all.sh`, `rollback-backend.sh`, `rollback-frontend.sh`,
`healthcheck.sh`. Cada deploy guarda la referencia anterior de su imagen en
`/etc/ids-maat/imagenes.anterior.json`, comprueba compatibilidad (`api_requerida` del frontend entre `api_min` y
`api` del backend) y recrea solo su contenedor. `install.sh` es el instalador actual.

## 9. Pendiente

- Contrato de F2 (API por pantalla) y F3 (pantallas) al terminar F1.

## 10. Migración de los clientes instalados (decisión del dueño, 2026-12-23)

El plan es **llegar a lo nuevo conservando lo que cada cliente ya tiene**. Reglas para todas las fases:

1. **Un solo camino: «Actualizar».** Ningún cliente reinstala. Cada fase llega como una actualización normal
   (`ids-actualizar.sh`: respaldo verificado en `/root/backups`, construir, aplicar y vuelta atrás automática si
   algo falla). El salto debe funcionar desde la versión más vieja instalada en un cliente, no solo desde la
   anterior.
2. **Mismos datos, mismo formato.** Usuarios, sesiones, puntos, eventos, cuarentena, reputación, exclusiones,
   ajustes y registro de `/srv/ids/` y `/etc/ids-maat/` no se tocan. Si alguna fase necesitara cambiar un
   formato, lleva migración hacia delante, sube la etiqueta `ids-maat.datos` y el rollback se niega sin
   `--forzar` (ya implementado en F1).
3. **Misma dirección y mismo acceso.** Nginx publica el mismo puerto que hoy publica el panel; el proxy externo de
   cada cliente, sus enlaces y sus marcadores siguen valiendo. Las sesiones abiertas siguen vivas (mismo origen,
   misma cookie).
4. **Sin imagen web, todo como antes.** Si la imagen `web` falta o no queda sana, el panel se publica directamente
   como hoy (F1 ya lo hace, también en la vuelta atrás).
5. **Conviven pantalla vieja y nueva.** Cada pantalla vieja sigue en el backend hasta que la nueva tiene igualdad de
   funciones comprobada y ha pasado por «Actualizar» en producción. Ninguna función desaparece en el camino.
6. **F4 al final y con red.** El HTML viejo solo se quita cuando todas las pantallas están migradas y la versión
   con las dos interfaces lleva al menos un release en todos los clientes; así siempre queda una versión anterior
   completa a la que volver.
7. **Primero el .149.** Cada fase se activa primero en el .149 (D3); el resto de clientes la recibe cuando el
   dueño lo da por bueno.
