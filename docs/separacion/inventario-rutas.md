# Inventario de rutas HTTP del panel (2026-12-23)

Base: `images/panel/rootfs/usr/local/lib/ids-panel/`. Ficheros: D = `dashboard.py`, P = `puntos_web.py`,
E = `eventos_web.py`, PM = `permisos.py`, N = `nodos.py`, A = `api_v1.py`. Líneas de la rama
`separacion-front-back` en esa fecha («~» = aproximada); cambian con cada edición, buscar por nombre.

Acceso: «S» = sesión válida (`_auth_ok` → `_sesion_ok`); «P:x» = `H._puede("x")`; «IP» = `ip_confiable`;
«Orig» = Origin/Referer (`origen_ajeno`); «pub» = sin sesión. Ningún POST lleva token CSRF: solo la comprobación
de Origin/Referer y la cookie SameSite=Strict.

## 0. Orden de despacho

- **GET**: `do_GET` (D:21714) → `_seguro` → `_get` (D:21822): `/api/*` (antes de IP y sesión) →
  `/dns/ids-dominios.txt` (pub con token) → `/logo.png`, `/favicon.ico` → `/vendor/*` → **`ip_confiable`**
  (D:21887) → `/login`, `/logout` → **`_auth_ok`** (D:21905) → `_ctx_nodo` → `/puntos*` y `/operaciones/*`
  (`puntos_web.get`) → **`PERMISO_RUTA_GET`** (D:21914) → `/eventos` → `.rsc` → resto → `/r/report-*.html` → 404.
- **POST**: `do_POST` (D:21717) → `_post_mismo_origen` → `_post` (D:22252): `ip_confiable`, límite 1 MiB
  (16 KiB en login), `/login`, `_auth_ok`, `_ctx_nodo`, `/puntos/` → `puntos_web.post`, rutas exactas,
  `_post_perfil` (D:23622) y `_post_exclusiones` (D:23967).

## 1. API existente

| Ruta | Devuelve | Acceso |
|---|---|---|
| GET /api/v1/salud | `{ok, version, api:1}` | pub |
| GET /api/v1/version | `{api:1, api_min:1, version}` | pub |
| GET /api/* otro | 404 `{ok:false, codigo:"NO_EXISTE"}` | pub |

## 2. Login, sesión y públicas

| Ruta | Parámetros | Devuelve | Acceso | Lógica |
|---|---|---|---|---|
| GET /login | — | HTML | pub (tras IP) | `login_page` D:14932 |
| POST /login | `usuario`, `clave` | 303 + cookie `sid` | pub, IP | `login_reservar` D:326, `verificar_login` D:10513, `sesion_abrir` D:169 |
| GET /logout | — | 303 /login | S, GET sin CSRF | `sesion_cerrar` D:183 |
| GET /dns/ids-dominios.txt | `token` | texto | pub con token | `dns_ids`, `_dns_ids_lista` D:21793 |
| GET /logo.png, /favicon.ico | — | PNG | pub | — |
| GET /vendor/tailwind.css, /vendor/mapa/* | — | CSS/JS/JSON | pub | — |

Barra y selector de punto: sin ruta propia; `nav` (D:12104), `_selector_nodo` (D:~11320), `?nodo=` en todo.

## 3. En vivo y resumen

| Ruta | Parámetros | Devuelve | Acceso | Lógica |
|---|---|---|---|---|
| GET /, /index.html | `nodo` | HTML | resumen.ver | `version_resumen` D:7288, `partes_reporte` D:10539, `estado_ventana` D:7273, `ventana_actual` D:7306 |
| GET /ventana-estado | `nodo` | JSON | resumen.ver | `estado_ventana` |
| POST /ventana | `min` 30…1440 | 303 | ajustes.ventana | `set_ventana` D:7312 |
| GET /r/report-XXXX.html | — | HTML guardado | resumen.ver | `nodos.dir_salida()` |
| GET /detalle | — | HTML (refresh 120 s) | resumen.ver | `partes_reporte` |
| GET /top | — | HTML | resumen.ver | `top_page` D:864, `partes_top` D:10558 |
| GET /duenos | `ip` repetible | JSON | resumen.ver | `duenos.resolver` |
| GET /feeds/tabla | — | JSON | ajustes.feeds | `feeds_tabla` D:7737 |
| GET /publicas/estado | — | JSON | ajustes.publicas | `publicas_revisando` D:9186 |

## 4. Pantallas

### Eventos
| Ruta | Parámetros | Acceso | Lógica |
|---|---|---|---|
| GET /eventos | `desde, hasta, tipo, firma, sev, ip, ipdir, puerto, pdir, proto, por, cursor` | resumen.eventos | `eventos_web._pagina` E:1418 |
| GET /eventos/detalle | `pid, nombre, offset, h, s` (HMAC) | resumen.eventos | `_detalle` E:1492, `validar_ref` E:1016, `leer_evento` E:1080 |

### Conducta e Histórico
| Ruta | Parámetros | Devuelve | Acceso | Lógica |
|---|---|---|---|---|
| GET /conducta | `q, msg, p, n` | HTML | resumen.conducta | `conducta_page` D:19430, `cargar_conducta` |
| GET /conducta.csv | — | CSV | resumen.conducta | `conducta_csv` |
| GET /informe.pdf | `dias` | PDF | resumen.informe | `informe_datos` D:19277, `informe_pdf.generar` |
| POST /conducta/refrescar | — | 303 | resumen.conducta_generar | `FORCE_CONDUCTA` |
| GET /historico | `d` 7/30/90/365 | HTML | resumen.historico | `historico_page` D:19598 |
| POST /atacantes/enviar | form | JSON | puntos.atacantes | D:22705 |

### Cuarentena
| Ruta | Parámetros | Devuelve | Acceso |
|---|---|---|---|
| GET /cuarentena | `msg, quitadas, errores` | HTML (`cuarentena_page` D:20450) | cuarentena.ver |
| GET /cuarentena/ficha | `ip, embed` | HTML (`ficha_page` D:20072) | cuarentena.ver |
| POST /cuarentena/enviar | `ip, score, ajax` | 303/JSON | cuarentena.enviar |
| POST /cuarentena/destino/bloquear, /destino/quitar | `ip` | 303 | cuarentena.destinos |
| POST /cuarentena/graduada, /graduada/quitar | `ip, score, ajax` | 303/JSON | cuarentena.graduada |
| POST /cuarentena/enviar-todos | `nodo` | 303 | cuarentena.masivo |
| POST /cuarentena/quitar, /quitar-uno, /quitar-varios | `ip` / `sel` | 303/JSON | cuarentena.enviar |
| POST /cuarentena/excluir-destino, /quitar-destino | `destino` | 303 | cuarentena.confianza |
| POST /cuarentena/dns/enviar, /dns/quitar | `ip, score, nodo` | 303 | cuarentena.dns |
| POST /cuarentena/dns/enviar-todos | `nodo` | 303 | cuarentena.dns + cuarentena.masivo |

### Reputación y redes públicas
| Ruta | Parámetros | Devuelve | Acceso |
|---|---|---|---|
| GET /reputacion | `ips, refrescar, volver, msg` | HTML (`reputacion_page` D:17372) | reputacion.ver (+ .consultar con ips) |
| GET /reputacion/ficha | `ip` | HTML | reputacion.consultar |
| POST /reputacion | `ips, refrescar` | HTML | reputacion.consultar |
| POST /reputacion/denunciar | `ip, firma, dport, proto, n` | JSON | reputacion.denunciar |
| POST /publicas, /publicas/agregar, /quitar, /quitar-varias, /detectar, /revisar | `rid, entrada(s), solo, ajax` | 303/JSON | ajustes.publicas |
| POST /feeds/reportar, /feeds/aidb | `reportar` / `aidbkey` | 303 | ajustes.feeds |

### Puntos (P; permiso por acción en `PERMISO_ACCION` P:181-189)
| Ruta | Parámetros | Devuelve | Acceso | Lógica |
|---|---|---|---|---|
| GET /puntos | — | HTML | puntos.ver | `lista` P:1197 |
| GET /puntos/nuevo | — | HTML | puntos.crear | `form_nuevo` P:1460 |
| POST /puntos/nuevo | `nombre, ajax` | 303/JSON op_id | puntos.crear | `crear` P:1483, `_encolar` P:2236 |
| GET /operaciones/<op_id>[?json=1] | — | HTML/JSON | puntos.ver | `pagina_op` P:2035, `json_op` P:2186 |
| GET /puntos/<pid> | — | HTML | puntos.ver | `ficha` P:2688 |
| GET /puntos/<pid>/logs | `parte` | HTML | puntos.logs | `logs` P:3103 |
| GET /puntos/<pid>/huella | `ver` | JSON | puntos.api | `huella_json` P:3074 |
| POST /puntos/<pid>/borrar | `confirmar, limpiar_router, op, ajax` | 303/JSON | puntos.borrar | `_baja_en_trabajo` P:3961 |
| POST /puntos/<pid>/regenerar | `op` | 303 | puntos.vpn_regenerar | `_encolar` |
| POST /puntos/<pid>/arrancar, /parar, /reiniciar | `op` | 303 | puntos.arrancar | `ACCIONES_COLA` P:108 |
| POST /puntos/<pid>/ajustar | `redes, ajax` | 303/JSON | puntos.prefijos | `validar_redes` P:252 |
| POST /puntos/<pid>/api | `guardar/probar/confirmar/olvidar` | HTML/JSON | puntos.api | `accion_api` P:3129 |
| POST /puntos/<pid>/desbanear | `ip, ajax` | HTML/JSON | puntos.desbanear | `accion_desbanear` P:3346 |
| POST /puntos/<pid>/telegram | form | HTML/JSON | puntos.telegram | `accion_telegram` P:3438 |
| POST /puntos/<pid>/atacantes | form | HTML/JSON | puntos.atacantes | `accion_atacantes` P:3574 |

### Exclusiones
| Ruta | Parámetros | Acceso |
|---|---|---|
| GET /exclusiones | `edit, msg` | ajustes.exclusiones (`exclusiones_page` D:14675) |
| GET /exclusiones/export | — | ajustes.exclusiones (descarga JSON) |
| POST /exclusiones | `accion` = nunca / import / del | ajustes.exclusiones (`_post_exclusiones` D:23967) |

### Registro
| Ruta | Parámetros | Acceso |
|---|---|---|
| GET /registro | `embed, tipo` | ajustes.bitacora (`registro_page` D:17118) |
| GET /log, /bitacora | `embed` | ajustes.bitacora (`log_page` D:17210, `bitacora_page` D:17214) |

### Ajustes (`perfil_page` D:13458)
| Tarjeta | Ruta | Acceso |
|---|---|---|
| Página | GET /ajustes (`msg`) | S |
| Mi clave / mi foto | POST /perfil `accion=mi_clave` / `mi_foto`; GET /mi-foto | S |
| Empresa | POST /empresa (`nombre, logo`) | ajustes.empresa |
| Usuarios | POST /perfil `add_user`, `edit_user`, `rol_user` / `del_user`, `toggle_user` | usuarios.editar / usuarios.borrar |
| Roles | POST /perfil `rol_permisos` | admin |
| IPs de confianza | POST /perfil `add_trust`, `del_trust`, `unlock_ip` | ajustes.confianza |
| Feeds | POST /feeds, /feeds/groq, /feeds/probar (JSON), /feeds/actualizar (JSON) | ajustes.feeds |
| DNS resolutores | POST /dns | ajustes.dns |
| Telegram | POST /telegram, /telegram/detectar (JSON), /telegram/prueba (JSON) | ajustes.telegram |
| Dominios para tu DNS | POST /dns-ids/activar, /token, /decidir, /propio | ajustes.dnsids |
| MikroTik | POST /mikrotik; /mikrotik/reglas/verificar, /ver, /plan, /aplicar, /quitar, /estado (JSON); /mikrotik/listas/recargar; GET /destinos.rsc, /blocklist.rsc | ajustes.mikrotik |
| Reglas | POST /update-reglas | ajustes.reglas |
| Actualizar | GET /actualizando, /actualizacion.json; POST /buscar-actualizacion, /actualizar-panel | ajustes.actualizar |
| Ventana | POST /ventana | ajustes.ventana |

### Documentación
GET /documentacion (`embed, p`), S (también sin puntos), `documentacion_page` D:15069.

## 5. Sesión, roles y punto activo

- Cookie `sid`: `HttpOnly; SameSite=Strict; Path=/; Max-Age=43200` (12 h, sin renovación deslizante);
  `Secure` solo si `_cookie_secure` confía en un proxy que anuncia https. Token `token_urlsafe(32)`; en disco solo
  su sha256 (`sesiones-dash.json`). Validación: `_sid` → `sesion_de` (D:199): caducidad, usuario activo, rol
  válido, `marca_usuario` (cambiar la clave invalida las sesiones). Sin 2FA. Fuerza bruta: `LOGIN_MAX = 8`.
- Roles `admin`, `operador`, `lectura` (D:7228); editables `operador` y `lectura` (PM:100). Catálogo de permisos
  `CATALOGO` (PM:17-76), `GLOBALES` (PM:79, solo con todos los puntos), plantillas `PLANTILLAS` (PM:91-98),
  `de_usuario` PM:122. Servidor: `H._puede` (D:21518), `H._admin`, `puede_ctx` (D:277), `es_admin_ctx` (D:282),
  `usuario_gestionable` (D:249).
- Usuario sin puntos: solo `/ajustes, /perfil, /mi-foto, /documentacion` (`RUTAS_SIN_PUNTOS` D:11297).
- Punto activo: `?nodo=` (pNNN o `_todos`), validado por `nodos.poner_nodo` (N:224) y guardado en la sesión;
  sin parámetro, el de la sesión o el primero. Mal formado → 400, ajeno o inexistente → 404. Sin cookie propia.

## 6. Sondeos

- En vivo: `/ventana-estado` cada 20 s (`ENVIVO_MIRA_S`), solo con la pestaña visible.
- Ventana pendiente: `/ventana-estado` cada 2 s. `/detalle`: refresh 120 s. `wrap()`: refresh 300 s (salvo
  Histórico y Cuarentena).
- Operación de Puntos: cada 1,5–2 s, 5 s tras 60 s. Feeds: cada 2 s, máx. 60. Actualización: cada 2 s.
  Redes públicas: cada 3 s. Dueños: 200 ms / 3 s.

## 7. Observaciones

- `/api/*`, `/dns/ids-dominios.txt`, `/logo.png` y `/vendor/*` se atienden antes de `ip_confiable` y de la
  sesión: la API con sesión no puede ir por ese atajo.
- `/mikrotik/reglas/estado` es un POST que solo lee; varias acciones de MikroTik devuelven texto plano.
