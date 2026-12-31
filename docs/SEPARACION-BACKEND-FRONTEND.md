# Separación de backend y frontend del panel — auditoría y plan

Estado: **fases 1 y 2 hechas (pruebas de la API en el CI; suite completa pendiente en la VPS), fase 3 en curso** (decisiones en §7, contratos en §8 y §9, migración de clientes en §10). Rama `separacion-front-back`.

## 1. Situación actual

El panel es un único programa Python (`images/panel/rootfs/usr/local/lib/ids-panel/`) que hace a la vez de
API, de lógica de negocio y de generador de la interfaz. Corre en el contenedor `ids-maat-panel`, en la red
`ids-core` (10.254.0.2), escuchando en `IDS_PUERTO` (5637) y publicado en el host por `core.yml.tmpl`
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
9. **Salidas que no son HTML ni JSON** (se quedan en el backend): CSV, PDF y texto plano de reglas RouterOS.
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
| F3 Pantallas | Migración pantalla por pantalla al frontend (login → barra y selector de punto → En vivo → Eventos → Puntos → Cuarentena → Reputación → Conducta → Histórico → Ficha → Exclusiones → Registro → Ajustes → Documentación). Cada pantalla: igualdad de funciones contra la vieja + capturas con Playwright. | Cada pantalla migrada sale del backend. |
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

**Contenedor `ids-core-web`** en la red `ids-core`, IP **10.254.0.3**, escucha en **8080** dentro. Entorno:
`IDS_WEB_UPSTREAM` (por defecto `http://10.254.0.2:5637`). El entrypoint genera la configuración de Nginx al
arrancar: si existen `/tls/cert.pem` y `/tls/key.pem` (montaje `ro` de `/srv/ids/tls`), escucha con `ssl`;
si no, HTTP.

**Rutas de Nginx:**

| Ruta | Destino |
|---|---|
| `/assets/`, `/mapa/`, `/logo.png`, `/favicon.png`, `/ids-web.json` | archivos de `dist/` (`/assets/` con caché larga, inmutables) |
| `/` y cada pantalla del router (`/eventos`, `/puntos/p001`, `/ajustes/…`) | GET: SPA, `dist/index.html` sin caché. POST: al panel (formularios del panel anterior) |
| `/app` y sus subrutas | `302` a la misma ruta en la raíz (la interfaz vivió ahí en la v0.1.20) |
| `/api/` | proxy al panel; si no responde: `503` JSON `{"ok": false, "codigo": "SIN_SERVICIO"}` |
| todo lo demás | proxy al panel (pantallas viejas mientras dura la migración); si no responde: `no-disponible.html` estática con `503` |

Cabeceras hacia el panel: `Host` original, `X-Forwarded-For` (`$proxy_add_x_forwarded_for`),
`X-Forwarded-Proto`, `X-Forwarded-Host`. Cuerpo de subida hasta 20 MB. Preparado para WebSocket en `/api/`
(`Upgrade`/`Connection`), sin usarlo todavía.

**Orquestador:** si `imagenes.json` trae `web`, `core.yml` lleva el servicio `web` (publica
`PUERTO_PANEL:8080`) y el panel **deja de publicar puertos**; sin `web`, todo queda como hoy. La IP del `web`
entra en `IDS_PROXY` del panel (si no, todas las peticiones parecerían venir de 10.254.0.3: rompería la lista de
IPs de confianza y el bloqueo por intentos). Órdenes nuevas: `ids-orq web aplicar` (recrea solo `web`) y
`panel aplicar` deja de recrear `web` (`--no-deps`).

**Backend (F1):** `GET /api/v1/salud` → `{"ok": true, "version": "<ORQ>", "api": 1}` sin sesión;
`GET /api/v1/version` → `{"api": 1, "api_min": 1, "version": "<ORQ>"}` sin sesión; cualquier otra `/api/…`
→ `404` JSON. Respuestas `Content-Type: application/json; charset=utf-8` y `Cache-Control: no-store`.

**Frontend (F1):** Vite + React + TypeScript (`strict`) + TanStack Query + React Router, `base: "/"`.
Cliente de API único (`src/api/`) que llama a rutas relativas `/api/v1/...`; ante error de red, `502`, `503` o
`504` muestra un **modal** «API no disponible» y reintenta solo. Pantalla inicial que muestra la versión del
backend. `dist/ids-web.json` con `{"api_requerida": 1, "version": "<package.json>"}`. Scripts `build`,
`typecheck`, `lint`, `test` (Vitest). Sin secretos ni URLs absolutas.

**Release y actualización:** `web` es la 5.ª imagen, **opcional** como `dns` (una release sin `web` sigue
instalando). `ids-actualizar.sh` construye solo las partes que cambiaron; `lab-actualizar.sh` construye `web` del mismo commit.

**Scripts** (`scripts/despliegue/`, en el servidor, como root, sobre `ids-orq` e `imagenes.json`):
`deploy-backend.sh`, `deploy-frontend.sh`, `deploy-all.sh`, `rollback-backend.sh`, `rollback-frontend.sh`,
`healthcheck.sh`. Cada deploy guarda la referencia anterior de su imagen en
`/etc/ids-maat/imagenes.anterior.json`, comprueba compatibilidad (`api_requerida` del frontend entre `api_min` y
`api` del backend) y recrea solo su contenedor. `install.sh` es el instalador actual.

## 9. Contrato de la fase 2 (API `/api/v1`)

Objetivo: que **todo lo que hoy hace una pantalla se pueda hacer por la API**, con los mismos permisos, la misma
bitácora y los mismos datos, sin quitar nada del HTML viejo (sección 10, regla 5). El backend se prueba entero
sin `frontend/`.

### 9.1 Reglas generales

- **Prefijo y versión.** Todo bajo `/api/v1/`. Añadir rutas o campos no cambia la versión (`api` sigue en 1);
  quitar o cambiar el significado de algo sube `api` a 2.
- **Despacho.** `api_v1.py` deja de ser una función suelta y pasa a una **tabla de rutas**: cada entrada es
  `(método, patrón, permiso, función)`. Los módulos de cada pantalla (`api_<pantalla>.py`, en la misma carpeta
  del panel) exportan su lista `RUTAS` y `api_v1.py` las junta. Patrones con parámetros de ruta tipo
  `/api/v1/puntos/{pid}`.
- **Orden en `_get`/`_post`.** Solo `/api/v1/salud` y `/api/v1/version` quedan antes de la comprobación de IP y
  de sesión (como hoy). El resto de `/api/v1/…` pasa, en este orden, por `ip_confiable` → sesión (`_auth_ok`
  sin redirigir) → punto (`_ctx_nodo`) → permiso de la tabla (`_puede`). Mismos datos de sesión que el HTML.
- **Permiso obligatorio.** Cada ruta declara uno de: un permiso del catálogo (`permisos.CATALOGO`),
  `"sesion"` (cualquier usuario con sesión), `"admin"` (`es_admin_ctx`) o `"publico"` (solo salud, version y
  login). Una prueba falla si alguna ruta no lo declara o usa un permiso que no existe. Los permisos son los
  mismos que hoy exige el HTML para esa acción (inventario en el apéndice A).
- **Sesión.** La misma cookie `sid` (HttpOnly, SameSite=Strict, 12 h). El frontend está en el mismo origen
  (Nginx), así que no hay tokens nuevos.
- **Peticiones que cambian algo** (POST, PUT, PATCH, DELETE): cuerpo JSON (`Content-Type: application/json`,
  si no 415), límite de 1 MiB, y además la comprobación de mismo origen que ya hacen los POST
  (`_post_mismo_origen`). Nunca un GET cambia nada (el `GET /logout` viejo se queda, la API usa `DELETE`).
- **Punto activo.** Parámetro `nodo` en la query (`pNNN` o `_todos`), igual que hoy, validado con
  `nodos.poner_nodo`. Sin `nodo`, el de la sesión. La API **no** cambia el punto guardado en la sesión.
- **Respuestas.** Éxito: `200` con el objeto (`{"ok": true, …}`), `201` al crear, `202 {"ok": true, "op_id"}`
  para operaciones largas que se siguen con `GET /api/v1/operaciones/{op_id}`. Error:
  `{"ok": false, "codigo": "…", "mensaje": "…"}` con mensaje en español para mostrar tal cual, y `campos` en los
  errores de validación. Códigos:

  | HTTP | `codigo` | Cuándo |
  |---|---|---|
  | 400 | `NODO_INVALIDO`, `PETICION_INVALIDA` | parámetro mal formado |
  | 401 | `NO_SESION` | sin sesión o caducada |
  | 403 | `PROHIBIDO`, `IP_NO_PERMITIDA`, `ORIGEN` | sin permiso / IP fuera de confianza / otro origen |
  | 404 | `NO_EXISTE` | ruta, punto (o punto ajeno) o recurso inexistente |
  | 409 | `CONFLICTO` | ya existe / operación en curso |
  | 415 | `TIPO_NO_ADMITIDO` | cuerpo que no es JSON |
  | 422 | `DATOS_INVALIDOS` | validación (con `campos: {campo: mensaje}`) |
  | 429 | `DEMASIADOS_INTENTOS` | límite de login u otros límites existentes |
  | 500 | `INTERNO` | fallo inesperado (detalle solo en el log) |
  | 503 | `NO_DISPONIBLE` | dependencia caída (orquestador, MikroTik, AbuseIPDB…) |

- **Login.** Fallo = siempre «Usuario o contraseña incorrectos» (401); el bloqueo por intentos no se revela al
  usuario, solo queda en el registro (regla vigente).
- **Listas largas.** `cursor` opaco + `limite`; la respuesta trae `siguiente` (o `null`).
- **Fechas.** ISO 8601 con zona (`-05:00`), como las guarda el backend; el frontend las muestra en hora de
  Ecuador.
- **Misma lógica, sin copiarla.** Si los datos de una pantalla se calculan dentro de su función `*_page`, se
  extraen a una función `datos_<pantalla>()` que usan **las dos**: la página vieja y la API. La página vieja debe
  dar el mismo HTML que antes (sus pruebas siguen pasando sin cambios). Las acciones igual: la parte que valida y
  ejecuta se separa de la que redirige, y la usan el POST viejo y la API.
- **Bitácora.** Cada acción por la API deja la misma línea de bitácora que su equivalente viejo.
- **Formatos no JSON** que se quedan: CSV de conducta, PDF del informe, texto RouterOS (`.rsc`),
  la foto de usuario y el logo de la empresa (imagen).
- **Documentación.** El contenido pasa al frontend como estático (fase 3); no hay API para ella.

### 9.2 Endpoints por pantalla

Orden = orden de la fase 3. Entre paréntesis, el permiso. «→ viejo» indica la ruta de hoy que cubre.

**Sesión y barra**
- `POST /api/v1/sesion` {usuario, clave} → cookie + datos de sesión (publico) → `POST /login`
- `GET /api/v1/sesion` → usuario, nombre, rol, permisos, puntos visibles `[{id, nombre}]`, si puede ver
  «Todos», punto inicial, `sin_puntos`, pantalla inicial (`inicio_permitido`), empresa (nombre, si hay logo),
  versión (sesion)
- `DELETE /api/v1/sesion` (sesion) → `GET /logout`
- `GET /api/v1/empresa/logo`, `GET /api/v1/yo/foto` (sesion) → `/logo.png`, `/mi-foto`

**En vivo (inicio)** — pantalla `/`; falta en la lista vieja de la fase 3 y se añade tras la barra
- `GET /api/v1/resumen?nodo=` datos del resumen y su `version` (resumen.ver) → `/`, `/r/report-*.html`
- `GET /api/v1/resumen/estado?nodo=` (resumen.ver) → `/ventana-estado`
- `PUT /api/v1/resumen/ventana` {min} (ajustes.ventana) → `POST /ventana`
- `GET /api/v1/top`, `GET /api/v1/detalle` (resumen.ver) → `/top`, `/detalle`
- `GET /api/v1/duenos?ip=…` (resumen.ver) → `/duenos`

**Eventos**
- `GET /api/v1/eventos?desde,hasta,tipo,firma,sev,ip,ipdir,puerto,pdir,proto,por,cursor` (resumen.eventos)
- `GET /api/v1/eventos/detalle?ref=` referencia firmada igual que hoy (resumen.eventos)

**Puntos**
- `GET /api/v1/puntos` (puntos.ver); `POST /api/v1/puntos` {nombre} → 202 op_id (puntos.crear)
- `GET /api/v1/operaciones/{op_id}` (puntos.ver) → `/operaciones/<id>?json=1`
- `GET /api/v1/puntos/{pid}` ficha (puntos.ver); `GET …/logs?parte=vpn|suricata` (puntos.logs);
  `GET …/huella` (puntos.api)
- `DELETE /api/v1/puntos/{pid}` {confirmar, limpiar_router} (puntos.borrar)
- `POST /api/v1/puntos/{pid}/regenerar` (puntos.vpn_regenerar); `POST …/arrancar|parar|reiniciar`
  (puntos.arrancar)
- `PUT …/prefijos` {redes} (puntos.prefijos); `POST …/api` {accion: guardar|probar|confirmar|olvidar, …}
  (puntos.api); `POST …/desbanear` {ip} (puntos.desbanear); `PUT …/telegram` (puntos.telegram);
  `PUT …/atacantes` (puntos.atacantes)

**Cuarentena** (y su ficha)
- `GET /api/v1/cuarentena?nodo=` (cuarentena.ver); `GET /api/v1/cuarentena/ficha?ip=` (cuarentena.ver)
- `POST /api/v1/cuarentena/ips` {ip, score, lista: normal|graduada|dns} y `DELETE /api/v1/cuarentena/ips`
  {ips[], lista} (cuarentena.enviar | .graduada | .dns según lista)
- `POST /api/v1/cuarentena/enviar-confirmados` {lista: normal|dns} (cuarentena.masivo [+ .dns])
- `POST|DELETE /api/v1/cuarentena/destinos-bloqueados` {ip} (cuarentena.destinos)
- `POST|DELETE /api/v1/cuarentena/destinos-confianza` {destino} (cuarentena.confianza)

**Reputación**
- `GET /api/v1/reputacion?ips=&refrescar=` (reputacion.consultar; sin `ips`, reputacion.ver)
- `GET /api/v1/reputacion/{ip}` ficha (reputacion.consultar); `POST /api/v1/reputacion/denuncias`
  (reputacion.denunciar)
- Redes públicas: `GET /api/v1/redes-publicas`, `GET …/estado`, `POST …/{rid}/entradas`,
  `DELETE …/{rid}/entradas`, `POST …/{rid}/detectar`, `POST /api/v1/redes-publicas/revisar` (ajustes.publicas)

**Conducta e Histórico**
- `GET /api/v1/conducta?q,p,n`, `GET /api/v1/conducta.csv` (resumen.conducta);
  `POST /api/v1/conducta/regenerar` (resumen.conducta_generar); `GET /api/v1/informe.pdf?dias` (resumen.informe)
- `GET /api/v1/resumen/rango?dias=2|7|30` (resumen.historico) → rango largo de «En vivo», solo consulta: sale de historial.db, no cambia la ventana
- `GET /api/v1/historico?d=7|30|90|365` (resumen.historico; cada atacante lleva `puntos: [{pid, alertas}]`, a quién atacó); `POST /api/v1/atacantes/enviar` (puntos.atacantes)

**Ataques de internet**
- `GET /api/v1/ataques` (resumen.ver): atacantes de la ventana con riesgo, ciudad y operador, lo nuevo (`novedades`) y
  el estado de la lista negra; `GET /api/v1/ataques/{ip}?horas=24|72|168` (resumen.eventos): ficha de uno, 422 si la IP
  es de la red propia o no es de internet

**Exclusiones**
- `GET /api/v1/exclusiones`, `POST /api/v1/exclusiones`, `PUT|DELETE /api/v1/exclusiones/{id}`,
  `POST /api/v1/exclusiones/importar`, `GET /api/v1/exclusiones/exportar` (ajustes.exclusiones)

**Registro**
- `GET /api/v1/registro?tipo=accesos|auditoria|log&cursor` (ajustes.bitacora)

**Ajustes** (una sección por tarjeta)
- Perfil: `PUT /api/v1/yo/clave`, `PUT /api/v1/yo/foto` (sesion)
- Empresa: `GET|PUT /api/v1/ajustes/empresa` (ajustes.empresa)
- Usuarios: `GET|POST /api/v1/usuarios`, `PUT /api/v1/usuarios/{u}`, `PUT …/{u}/rol` (usuarios.editar);
  `DELETE …/{u}`, `PUT …/{u}/activo` (usuarios.borrar). Se respeta `usuario_gestionable`.
- Roles: `GET|PUT /api/v1/roles/{rol}` (admin)
- IPs de confianza: `GET|POST|DELETE /api/v1/ajustes/confianza`, `POST …/desbloquear` (ajustes.confianza)
- Feeds y reputación: `GET /api/v1/ajustes/feeds` (+ tabla), `PUT …/authkey`, `PUT …/aidb`, `PUT …/groq`,
  `PUT …/reportar`, `POST …/probar`, `POST …/actualizar` (ajustes.feeds)
- DNS resolutores: `GET|PUT /api/v1/ajustes/dns` (ajustes.dns)
- Telegram: `GET|PUT /api/v1/ajustes/telegram`, `POST …/detectar`, `POST …/prueba` (ajustes.telegram)
- DNS del IDS: `GET /api/v1/ajustes/dns-ids`, `PUT …/activo`, `PUT …/propio`, `POST …/listas`,
  `PUT|DELETE …/listas/{id}` y `POST …/listas/actualizar` (ajustes.dnsids). `PUT …/propio` con
  `{activo, pid}` cambia solo ese punto. `DELETE …/ia/{dominio}` saca un dominio de «Bloqueados
  por la IA» (el GET los trae en `bloqueados_ia`) y lo pasa a «nunca bloquear».
- MikroTik: `GET|PUT /api/v1/ajustes/mikrotik`; reglas `GET …/reglas/estado`, `GET …/reglas/ver?cat`,
  `POST …/reglas/{verificar|plan|aplicar|quitar}`, `POST …/listas/recargar` — todas JSON
  `{ok, texto}` (el texto RouterOS va dentro); `GET /api/v1/mikrotik/destinos.rsc|blocklist.rsc`
  (ajustes.mikrotik)
- Reglas de Suricata: `POST /api/v1/ajustes/reglas/actualizar`, `GET /api/v1/ajustes/reglas` y `PUT /api/v1/ajustes/reglas/automatica` (`{activo, hora}`: la actualización automática diaria) (ajustes.reglas)
- Actualizar el panel: `GET /api/v1/actualizacion`, `POST …/buscar`, `POST …/pedir` {commit} (ajustes.actualizar)

**Diferencias aceptadas al construirla (2026-12-23):**
- `POST /api/v1/ajustes/feeds/actualizar` y `POST /api/v1/ajustes/reglas/actualizar` responden 200 (no 202 con
  `op_id`): esos procesos no son operaciones del orquestador. El avance se sigue como hoy, con
  `GET /api/v1/ajustes/feeds` (`corriendo`) y el estado de las reglas.
- El reporte del resumen se publica también como `report-*.json` junto al HTML (lo escribe `html_report.py`
  en la misma pasada; si falla, el HTML se escribe igual). Hasta la primera pasada tras actualizar, la API
  responde `{"ok": true, "pendiente": true}`.
- El formulario viejo de login conserva sus mensajes; solo la API usa «Usuario o contraseña incorrectos» para
  fallo y bloqueo.
- Pruebas en el CI (decisión del dueño): job `pruebas-separacion` con `tests/separacion-ci.txt` + `test_api_*`.

### 9.3 Pruebas obligatorias de la fase 2

- `tests/test_api_rutas.py`: toda ruta de la tabla tiene permiso válido; sin sesión → 401 JSON; sin permiso →
  403; nodo ajeno → 404; POST sin JSON → 415; otro origen → 403.
- **Cobertura contra lo viejo:** una lista (`tests/api_cobertura.py`) mapea cada ruta vieja del apéndice A a su
  endpoint; la prueba falla si una ruta vieja no tiene equivalente o motivo escrito.
- Por cada pantalla, `tests/test_api_<pantalla>.py`: misma respuesta que la lógica vieja con los mismos datos
  de prueba (fixtures sin datos reales), misma bitácora, mismo permiso.
- Toda la suite del backend debe pasar **con `frontend/` borrado** (validación 1).
- Las pruebas viejas del HTML no se tocan en esta fase.

### 9.4 Reparto

Tandas por grupo de pantallas, cada una en su rama desde `separacion-front-back`. La 0 va primero; luego 1–4
en paralelo, cada una en sus propios `api_<pantalla>.py`. Se integran en este orden y, en cuanto una tanda
está, su pantalla pasa a la fase 3 (la API de la siguiente se construye mientras se hace la pantalla anterior).

| Tanda | Contenido |
|---|---|
| F2-0 Núcleo | tabla de rutas, orden de comprobaciones, errores, cuerpo JSON, sesión (login, datos, logout), logo y foto, operaciones, `test_api_rutas.py`, `api_cobertura.py` |
| F2-1 Lectura | En vivo, Top, Detalle, dueños, Eventos, Conducta, Histórico, Registro |
| F2-2 Puntos | Puntos completo |
| F2-3 Protección | Cuarentena, Reputación, redes públicas, Exclusiones, atacantes |
| F2-4 Ajustes | todas las tarjetas de Ajustes y Actualizar |

### Apéndice A. Inventario de rutas viejas

Inventario de rutas, parámetros, permisos y líneas (2026-12-23) en `docs/separacion/inventario-rutas.md`.

## 11. Contrato de la fase 3 (pantallas en `frontend/`)

**Aspecto (decisión del dueño, 2026-12-23):** el estilo aprobado de menú lateral, tablas y modales
(`docs/separacion/ref-radiuscontrol/`, se porta, no se importa) con los colores, el logo, la tipografía y el login
del IDS (`docs/separacion/aspecto-ids.md`). Los clientes ven un panel renovado con las mismas funciones.

### 11.1 Base común (bloque 1, antes de cualquier pantalla)

- **Rutas** (React Router 7, `base` `/`): `/login`, `/` (En vivo), `/top`, `/detalle`,
  `/eventos`, `/puntos`, `/puntos/:pid`, `/cuarentena`, `/reputacion`, `/historico`,
  `/conducta`, `/exclusiones`, `/registro`, `/ajustes/*`, `/documentacion`. Nginx ya sirve
  esas rutas con vuelta a `index.html`.
- **Sesión:** al arrancar, `GET /api/v1/sesion`; un 401 en cualquier consulta lleva a `/login?volver=…`.
  Login con `POST /api/v1/sesion`, salida con `DELETE`. Cuenta atrás de la sesión en el menú de usuario.
- **Punto activo:** en la URL (`?nodo=`), con el último elegido en `localStorage` (`ids-nodo`); se pasa a cada
  consulta. Selector como el de hoy (sección «Barra» de `aspecto-ids.md`).
- **Permisos:** el menú y los botones se muestran según `permisos` de la sesión (el servidor sigue mandando).
- **Datos:** TanStack Query; un archivo por grupo en `src/api/` con los tipos de las respuestas de `api_*.py` y
  sus hooks. Los errores de la API (`{codigo, mensaje}`) se muestran en modal; caída de la API → el modal de F1.
- **Componentes** (`src/componentes/ui/`): `Marco` (menú lateral: franja ~64 px, se despliega a 240 px encima del
  contenido con velo y desenfoque; en el teléfono, fila de secciones arriba), `Tabla` (mover con ⋮⋮ y Alt+flechas,
  ordenar, ancho con tirador y doble clic, ocultar columnas, paginación 5/10/20/50/100/Todos, todo en
  `localStorage`, «Restablecer»), `Modal` (sm/md/lg/xl, Radix Dialog), `Confirmar`, `Aviso`, `AccionesFila`,
  `Punto`, `Chip`, `Kpi`, `Tarjeta`, `Boton`, `Copiar`. Sin banners: todo aviso en modal.
- **Fechas:** todas las pantallas formatean con `src/lib/fechas.ts` (`es-EC`, hora de `America/Guayaquil`,
  24 h, «23/12/2026 14:05»); nada de `toLocaleString` propio. Las capturas corren con `locale: 'es-EC'` y
  `timezoneId: 'America/Guayaquil'` para que los `<input type=date|datetime-local>` salgan en español.
- **Tema** claro/oscuro con tokens explícitos (sin `invert`), preferencia en `localStorage['ids-theme']`.
- **Fuentes** empaquetadas (`@fontsource-variable/inter`, `@fontsource-variable/jetbrains-mono`). Iconos
  `lucide-react`. Nada desde CDN.
- **Logo, favicon y mapa** en `frontend/public/` (copiados de la imagen del panel; no se piden al backend).
- **Pruebas:** Vitest + Testing Library por componente y pantalla (fetch simulado). **Capturas:** Playwright con
  la API simulada por `page.route()` y datos de `frontend/e2e/datos/` (inventados, 192.0.2.x), escritorio
  1440×900 y teléfono 390×844, claro y oscuro, a `frontend/capturas/`. El CI las publica como artefacto y el
  coordinador las revisa antes de dar una pantalla por buena.
- Versiones exactas en `package.json`; `package-lock.json` lo genera el CI la primera vez.

### 11.2 Pantallas

Cada pantalla: mismas funciones que la vieja (lista de igualdad en el informe del constructor), mismos permisos,
textos en español, avisos en modal, capturas en el CI. Orden y bloques:

| Bloque | Pantallas |
|---|---|
| 1 | base común + login + barra/selector + En vivo |
| 2 | Top, Detalle, Eventos, Histórico, Conducta |
| 3 | Puntos (lista, alta, ficha y acciones) |
| 4 | Cuarentena, Reputación (con redes públicas), Exclusiones |
| 5 | Registro, Ajustes (todas las tarjetas), Documentación |

**La interfaz nueva es la principal desde el 2026-12-23** (decisión del dueño): sale en `/` y en cada pantalla, sin
`/app`. El HTML viejo sigue en el backend (sección 10, reglas 5 y 6) y atiende lo que no es una pantalla nueva:
enlaces de Telegram a `/cuarentena/ficha`, descargas, `/actualizando` y los formularios de pestañas abiertas. Para
volver a las pantallas viejas: `rollback-frontend.sh`. Una pantalla nueva en `Router.tsx` se añade también a
`images/web/…/nginx.conf`; `tests/test_imagen_web.py` falla si falta.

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
