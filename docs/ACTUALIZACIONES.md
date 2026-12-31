# Actualizaciones y CI

Anexo de [ARQUITECTURA.md](ARQUITECTURA.md). Este anexo cubre:

- las imágenes y cómo se construyen;
- la firma y su verificación;
- el botón «Actualizar» y la reversión;
- el mantenimiento por CVE.

Las reglas ET y los feeds se actualizan aparte ([INSTANCIA.md](INSTANCIA.md) §11).

¿Viene de una versión antigua? Siga [ACTUALIZAR-DESDE-VERSIONES-ANTERIORES.md](ACTUALIZAR-DESDE-VERSIONES-ANTERIORES.md).

## 1. Imágenes

| Imagen | Contiene |
|---|---|
| `ghcr.io/<owner>/ids-maat-panel` | el panel; los servicios `web` y `worker` de compose usan la misma imagen sin s6. Incluye los assets (mapa, GeoIP: DB-IP lite fijada por commit y SHA256 en `geo_base.py`; el panel la renueva cada 30 días en `/srv/ids/panel/geo`) y `cryptography` instalado con `--require-hashes` |
| `ghcr.io/<owner>/ids-maat-vpn` | s6-overlay v3, OpenVPN, `tzsp-decap`, socat, nft, `ovpn-auth`, `salud-vpn` |
| `ghcr.io/<owner>/ids-maat-suricata` | Suricata del paquete de Debian (versión en `LABEL`), plantilla de `suricata.yaml`, `local.rules`, suricata-update |

- **Bases fijadas por digest** (`debian:trixie-slim@sha256:…`).
- **Etiquetas:** `1.4.0` y `sha-abc1234`. **La producción nunca usa `latest` ni etiquetas**: los
  compose llevan `image: …@sha256:<digest>`.
- **Paquetes públicos.** Los paquetes de GHCR nacen privados aunque el repositorio sea público.
  Hay que hacerlos públicos **una vez**, en los ajustes de cada paquete. Así el VPS descarga sin
  credenciales y no se guarda ningún PAT en los servidores.
  - La API REST de GitHub no permite cambiar la visibilidad de un paquete de una cuenta de
    usuario: es un paso manual en la web, tras la primera release que publica cada imagen.
    Para `ids-maat-panel`, `ids-maat-vpn` e `ids-maat-suricata`:
    `https://github.com/users/<owner>/packages/container/ids-maat-<img>/settings` →
    *Danger Zone* → *Change visibility* → *Public*.
  - El job `visibilidad` de `release.yml` pide cada manifiesto **sin credenciales** y falla (con
    el enlace en el aviso) mientras alguno siga privado. La release ya está publicada: basta con
    cambiar la visibilidad y relanzar el job.
  - Si se instala con un paquete todavía privado, `install.sh` se para con «el paquete … es
    privado» y el mismo enlace.

## 2. GitHub Actions

Hay dos workflows:

- **`ci.yml`**, en cada push y PR, **solo lint** (desde 2026-10-15, decisión del dueño):
  pyflakes, shellcheck, `bash -n`, la comprobación `eol=lf`, `tailwind.css` al día, la sintaxis
  YAML y `nft -c`. Las pruebas de comportamiento, las de imagen y la integración se corren en la VPS.
- **`release.yml`**, que **solo se dispara con etiquetas `v*`**:

```yaml
on: { push: { tags: ["v*"] } }
permissions: { contents: write, packages: write, id-token: write, attestations: write }
jobs:
  ci-verde:  # exige un ci.yml en verde para el commit etiquetado (no lo repite)
  imagen:
    needs: ci-verde
    strategy: { matrix: { img: [panel, vpn, suricata] } }
    steps:   # checkout, login GHCR, metadata (semver + sha-), build-push (provenance, sbom),
             # cosign sign --yes ghcr.io/<owner>/ids-maat-<img>@<digest>
  release:   # release.json = {version, imagenes:{panel,vpn,suricata: digest}, min_orq, migraciones}
             # cosign sign-blob --bundle release.json.bundle; adjuntos a la GitHub Release
```

- **Acciones fijadas por SHA de commit.**
- **Renovate o Dependabot** abren PR para las bases, las acciones y las dependencias Python.
- **Reconstrucción semanal por CVE.** Un workflow programado reconstruye con las bases al día. Si
  el escáner (Trivy o Grype) encuentra un CVE corregible alto o crítico, se publica una release de
  parche: se sube el último número (`v1.4.2` → `v1.4.3`). Nada de sufijos con `+`, que las
  etiquetas de imagen no admiten.

## 3. Verificación en el VPS

El orquestador verifica antes de descargar nada.

```sh
ID='^https://github\.com/<owner>/IDS_MAAT-Docker/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$'
ISS='https://token.actions.githubusercontent.com'
cosign verify-blob --bundle release.json.bundle \
  --certificate-identity-regexp "$ID" --certificate-oidc-issuer "$ISS" release.json
cosign verify --certificate-identity-regexp "$ID" --certificate-oidc-issuer "$ISS" \
  ghcr.io/<owner>/ids-maat-panel@sha256:<digest>      # y vpn, suricata
```

- **`cosign`** lo instala el instalador, con su sha256 verificado.
- **Lista blanca:** solo se aceptan las imágenes `ids-maat-{panel,vpn,suricata}`.
- **Salidas que necesita el orquestador:**
  - `ghcr.io`;
  - `github.com` y `objects.githubusercontent.com`, para la release;
  - la infraestructura de sigstore (`*.sigstore.dev`, TUF, Rekor), para la verificación keyless.

## 4. Botón «Actualizar»

### 4.0 Canales (issue #34, decisión del dueño 2026-12-29)

`CANAL` en `/etc/ids-maat/ids.conf` dice qué puede instalar cada servidor. Sin la clave, `estable`.

| Canal | Instala | Para |
|---|---|---|
| `estable` | versiones firmadas y aprobadas | clientes |
| `canario` | además, versiones firmadas que están a prueba | el servidor donde se prueba antes |
| `pruebas` | además, cualquier commit de `main` con el CI en verde, sin firma (§4.1) | laboratorio |

Se cambia con `ids-orq canal <canal>` o, al instalar, con `install.sh --canal <canal>`. Quien lo hace
cumplir es `ids-actualizar.sh` en el servidor, no el panel: un panel comprometido no puede instalar código
sin firma ni volver a una versión anterior.

**Publicar una versión:**

1. Subir el número en `install.sh`, `ids_orq.py`, `idspanel/__init__.py` y el README, y poner la etiqueta
   `vX.Y.Z` en un commit de `main` con el CI en verde. `release.yml` construye, firma y la publica **a
   prueba** (pre-release).
2. Actualizar el servidor canario y dejarlo trabajar. Llevar al menos un punto a la imagen nueva con
   `ids-orq punto reconfigurar <pid>`.
3. Si va bien, GitHub › Actions › **promover** › Run workflow, con el número. Vuelve a comprobar la firma
   (y las licencias, en la edición comercial) y la aprueba. Desde ahí la ven los servidores estables.

Para retirar una versión aprobada, marcarla otra vez como *pre-release* en GitHub: deja de ofrecerse, pero
los que ya la tienen no vuelven atrás solos. Ojo: `install.sh` instala `VERSION_DEFECTO` aunque siga a
prueba; hasta aprobarla, instale clientes nuevos con `--version` y la anterior.

**Qué comprueba el servidor antes de cambiar nada:** que la versión está publicada y aprobada para su
canal; la firma de `release.json` con la identidad de `release.yml` en esa etiqueta exacta; que no pide
pasos que no conoce (`v` y `migraciones`); que no es anterior a lo instalado (una versión, por su número; un
commit de `main`, porque el `commit` firmado lo lleva dentro); el sha256 del tar del host y la firma de las
cinco imágenes. Después siguen los pasos de §4.1 con respaldo y vuelta atrás, descargando las imágenes por
su digest en vez de construirlas. `imagenes.json` queda con `dev: false` y también apunta las de `vpn` y
`suricata`, que cada punto toma con `ids-orq punto reconfigurar <pid>`.

A mano, `ids-actualizar.sh vX.Y.Z` sí puede volver a una versión anterior.

### 4.1 Canal de pruebas: panel y orquestador desde la rama main

El dueño lo pidió el 2026-10-15: «integrar el botón de actualizaciones como tiene el oficial». Decidió
que actualice el **panel y el orquestador**, sin tocar los puntos, y que salga de **cada commit de
`main`** (no de las releases firmadas).

**En el panel** (solo admin), igual que en suricata-ids-lab:

- Cuando hay commits nuevos en `main`, avisa como la notificación de una app:
  - sale un punto naranja que late sobre la foto del menú del usuario;
  - dentro del menú, la tarjeta **Actualización disponible** («N cambios nuevos»);
  - la tarjeta abre una ventana con las novedades (los asuntos de los commits nuevos) y
    **Actualizar ahora**.

  Al principio era un botón suelto en la barra, y el dueño pidió que fuera dentro del menú porque
  se montaba encima del resto. Mientras se actualiza, el aviso dice «Actualizando el panel…» y
  lleva al avance.
- **Ajustes → Versión** muestra:
  - lo instalado;
  - si hay algo nuevo;
  - los botones **Actualizar ahora** (desactivado si se está al día), **Buscar
    actualizaciones** e **Historial de cambios**;
  - la última actualización: de qué versión a cuál, quién la hizo y cuándo, o por qué falló.
- La confirmación es el modal común del panel (`_ASK`).
- Qué hay nuevo lo pregunta el panel a la API pública de GitHub, sin token:
  - pide `commits?sha=main` y `compare/<instalado>...<último>`;
  - en un hilo de fondo, cada 30 min, o al pulsar Buscar;
  - lo guarda en `/srv/ids/panel/estado/actualizacion-busqueda.json`;
  - el módulo es `idspanel/actualizaciones.py`.
- **Solo se anuncia lo que se instala.** `area_de` clasifica los archivos cambiados:

  | Rutas | Lado |
  |---|---|
  | `frontend/`, `images/web/` | Frontend |
  | `images/panel/`, `images/dns/`, `images/base.env`, `images/build.sh`, `orquestador/`, `host/systemd/`, `host/logrotate/` | Backend |
  | `images/vpn/`, `images/suricata/` | Backend, solo en `estable` y `canario` (imágenes firmadas) |
  | `docs/`, `tests/`, `.github/`, `scripts/`, `*.md`, `install.sh`, `frontend/e2e/`, `*.test.tsx` | nada |

  Si entre lo instalado y lo último no cambia nada instalable, el panel queda «al día». El aviso, las
  novedades y **Ajustes → Versión** dicen «Backend», «Frontend» o ambos, y solo se listan los commits que
  instalan algo; en el historial, los posteriores que no instalan salen como «No instala». Los archivos de cada commit se piden una vez (como mucho 20 por búsqueda) y se guardan con
  la búsqueda. Si GitHub no contesta o corta la lista (300 archivos), se avisa como antes, sin etiqueta.
- Lo instalado se sabe por el primero de estos que exista:
  1. el `commit` de `estado.json`;
  2. la versión de la imagen del panel (`main-<sha>` / `lab-<sha>`);
  3. la de la release (`v0.1.3`, que GitHub resuelve como etiqueta).

**El flujo:**

1. El panel pide `POST /actualizar-panel` con `commit=<sha>`. Eso manda
   `sistema.actualizar {commit}` al orquestador y queda en la bitácora como `ACTUALIZAR-PANEL`.
2. El orquestador pone la orden en su cola, así que espera a las anteriores. Cuando le toca:
   - deja el pedido en `/srv/ids/estado/actualizar-pedido.json` (0600, con `op_id` y quién);
   - arranca `ids-actualizar.service` con `systemctl start --no-block`;
   - da la orden por terminada.
3. Mientras la unidad corre, la cola **no empieza ninguna orden**. Las que lleguen esperan y las
   hace el orquestador nuevo:
   - el orquestador nuevo arranca con la cola en pausa si la unidad sigue viva;
   - una actualización colgada solo para la cola 1 h.
4. La unidad ejecuta `/usr/local/lib/ids-orq/ids-actualizar.sh --pedido`. Es oneshot, con
   `UMask=0022` y fuera del encierro de `ids-orq`, porque lo reinicia. Pasos:
   1. **descargar**: `git fetch` en `/root/ids-maat/actualizar/src` y tres comprobaciones:
      - el commit es de `main` (`merge-base --is-ancestor`);
      - **solo se avanza**: un pedido del panel (`--pedido`) para un commit anterior al instalado
        se rechaza. Reinstalar el mismo commit sí vale, y a mano, en la consola, se puede volver
        atrás (QA O-01, 2026-11-14);
      - **el CI de GitHub en verde**: la última ejecución de `ci.yml` para ese commit tiene que
        haber terminado bien (API pública de *actions/runs*, como `scripts/lab-actualizar.sh`).
        Con el CI en rojo, todavía en marcha, sin ejecución o sin poder consultarlo, no se instala
        y el mensaje dice por qué. A mano, `IDS_SIN_CI=1` lo salta y queda anotado en
        `/root/ids-maat/actualizar/sin-ci.log`; desde el panel no (decisión del dueño 2026-11-14,
        QA T-03). Recién subido un commit, el botón falla unos minutos hasta que el CI termina;
   2. **validar**: están los ficheros que hacen falta, `ids_orq.py --help` arranca y
      `bash -n` del script;
   3. **construir**, con `images/build.sh` y sin firma, **solo las imágenes que cambiaron**. Panel, DNS y
      web son independientes. La etiqueta `main-<sha7>` de la imagen instalada dice de qué commit salió;
      si entre ese commit y el pedido no cambió nada de lo suyo, conserva su imagen:

      | Cambió | Se hace |
      |---|---|
      | `images/panel/` | construir y recrear el panel |
      | `frontend/`, `images/web/` | construir y recrear la web |
      | `images/dns/` | construir la imagen DNS y recrear el contenedor dns de los puntos que lo tienen encendido (paso 8) |
      | `orquestador/ids_orq.py`, sus plantillas o su unidad | reiniciar `ids-orq` |
      | `images/base.env`, `images/build.sh` | construir las tres |
      | solo `docs/` o `tests/` | nada que construir ni reiniciar |

      Se construye también si la instalada es de una release o ya no está en Docker. Pedir el commit ya
      instalado (desde la consola: `ids-orq actualizar <commit>`) lo rehace todo. Por eso `imagenes.json` puede tener
      etiquetas distintas por imagen: la versión instalada es su `commit`;
   4. **respaldo** en `/root/backups/ids-maat-actualizar-<ts>.tar.gz`:
      - lleva `/etc/ids-maat` sin `master.key`, el orquestador, `conf/` y `estado/` del panel,
        `estado`, `pki`, `puntos`, `fw` y las unidades;
      - quedan los 3 últimos de este tipo (el diario de `ids-respaldo.timer` va aparte,
        [OPERACION.md](OPERACION.md) §3.1);
      - además, una copia de lo instalado en `/root/ids-maat/actualizar/anterior`;
   5. **instalar el orquestador** del commit: `ids_orq.py`, el propio script, las plantillas, las
      unidades y `logrotate.conf`. Después `imagenes.json` queda con `dev: true`,
      `version: main-<sha7>`, `commit` y las imágenes nuevas (las demás no cambian);
   6. **reiniciar `ids-orq`**, solo si cambió, y esperar a que `ids-orq estado` conteste;
   7. **recrear** el panel o la web, solo lo que cambió (`ids-orq panel aplicar` y `web aplicar`, que esperan a sano);
   8. **recrear el DNS de los puntos**, si se construyó la imagen DNS o cambió el orquestador
      (`ids-orq dns reconciliar`, orden inmediata `dns.reconciliar`). Para cada punto con el DNS
      encendido, deseado activo y con túnel, el orquestador compara su contenedor `ids-<pid>-dns`
      (`docker inspect`: la imagen con que se creó y `HostConfig.Memory`) con lo que daría su compose
      (la imagen DNS de `imagenes.json` y `mem_limit` de 512 MiB). Si difiere, re-renderiza el compose
      del punto y recrea **solo el dns** (`compose up -d --no-deps --force-recreate dns`); vpn y
      suricata no se tocan y el resto de puntos tampoco. Hace falta porque un dns creado antes
      (128m, imagen sin `extended-statistics`) muere por OOM en cuanto el panel recarga la zona grande
      (HaGeZi, ~283.000 dominios, ~339 MB) y se queda reiniciando en bucle, con el punto sin DNS.
      Si este paso falla, queda en el log y en el avance como aviso, pero la actualización **no** se
      deshace: el panel y el orquestador nuevos ya están sanos.
5. Si falla un paso antes del respaldo, no se cambia nada. Si fallan 5, 6 o 7, se restaura
   `anterior`, se reinicia el orquestador y se recrea el panel: queda «revertida». Las imágenes
   `main-*` que no son la nueva ni la anterior se borran.
6. Dónde queda el avance:
   - en `/srv/ids/run/actualizacion.json` (0640 root:ids-panel), con el `op_id`, los pasos, de qué
     a qué, quién y el resultado;
   - la página `/actualizando` lo sigue cada 2 s y dice «el panel se está reiniciando» cuando no
     contesta. Si acaba bien, lleva a «En vivo» (`/`); si falla, se queda con el motivo;
   - la búsqueda guardada solo vale si se hizo con lo instalado (mismo `ref`). Tras actualizar,
     el panel la descarta y vuelve a buscar en cuanto arranca, nunca dos veces en menos de 2 min;
   - el resultado también va a `orq.jsonl` (`sistema.actualizar`).
7. Los puntos (vpn y suricata) **no se tocan**. Siguen con sus imágenes de `imagenes.json` y su
   configuración hasta un `ids-orq punto reconfigurar <pid>`. La excepción es el contenedor dns
   (paso 8): **Actualizar recrea el dns de los puntos que lo tienen encendido cuando cambia su
   imagen o su límite de memoria**. Hay dos redes más por si el paso 8 no llega a hacerse:
   - `ids-orq` encola `dns.reconciliar` cada vez que arranca, detrás de `sistema.reconciliar` (en la
     cola, así no bloquea el arranque ni se pisa con un alta; tras un reinicio de «Actualizar» corre
     cuando termina la unidad);
   - `dns.recargar` (lo pide el panel al regenerar la zona; recarga solo la zona de cambios,
     [OPERACION.md](OPERACION.md) §7) no recarga un dns con menos de 512 MiB o
     con otra imagen: lo recrea como en el paso 8 y el contenedor nuevo carga la zona al arrancar.
   Encender el DNS de un punto (`sistema.dns`) comprueba antes la memoria: cuenta 350 MB por DNS en
   la memoria comprometida y exige ese tanto libre más el margen; si no cabe, lo rechaza con
   `CONFLICTO` y no toca nada.
8. El host **tampoco**: fail2ban, journald, sysctl y los módulos del kernel los instala `install.sh`,
   no este botón. Al terminar bien, el script compara esos ficheros del commit con los instalados
   (`host_pendiente`) y, si alguno difiere, la actualización acaba igual en OK pero con el aviso
   «host sin actualizar (…): vuelve a ejecutar install.sh» (entre paréntesis, lo que difiere) en
   `actualizacion.json`, en su log y en `orq.jsonl`.

A mano, desde la consola: `ids-orq actualizar <commit>` (pasa por la cola). Volver a ejecutar
`install.sh` con `--version` (o `--solo-release`) deja otra vez las imágenes firmadas de esa release.

`install.sh --canal pruebas` sin `--version` hace esto mismo al terminar (decisión del dueño 2026-10-27,
`al_dia_con_main`): si el último commit de `main` no es el de la etiqueta de la release, llama a
`ids-actualizar.sh <commit> install.sh` y el resumen dice «panel y orquestador main-<sha7>». Si falla, la
instalación queda en la release con un aviso y se repite desde el panel. También se queda en la release
si el CI de ese commit todavía no está en verde (por ejemplo, recién subido).

### 4.2 Pendiente: también los puntos, de uno en uno y con canario automático

Las firmas y los canales ya están (§4.0). Falta que la actualización pase sola los puntos y vigile el
primero.

`panel → orq: sistema.actualizar {version, canario}`. La orden retiene la cola del orquestador
mientras dura.

1. **Verificar las firmas** (§3).
2. **`docker pull` de todos los digests** antes de parar nada. El orquestador también extrae la
   plantilla de `suricata.yaml` de la versión nueva y renderiza los yaml de los puntos.
3. **Respaldo verificado** en `/root/backups/ids-maat-<ts>.tar.gz` (0600):
   - qué incluye: `estado.db`, `bitacora.db` y `orq.db` con `setpriv`, la PKI, `/srv/ids/puntos` y
     el firewall; `eventos.db` va aparte y es opcional;
   - cómo se verifica: `tar -tzf` y sha256;
   - **si falla, se aborta**;
   - si el proveedor lo permite, también un snapshot del VPS.
4. **Panel primero** (servicios `web` y `worker`):
   - el `web` nuevo migra el esquema al arrancar y tiene que responder `/salud` con
     `{ok, schema_version, version}` antes de 120 s;
   - si no lo hace, se vuelve al digest anterior y, si hubo migración, se restaura `estado.db` del
     respaldo;
   - mientras se recrea, el panel muestra «reconectando», porque la orden la ejecuta el
     orquestador.
5. **Canario:** se recrea el punto elegido y debe cumplir durante 10 min:
   - contenedores sanos y netns coherentes;
   - el eve crece;
   - `host == pid`;
   - el TZSP llega;
   - `drops_pct` no empeora más de 2 puntos.

   Si falla, se revierte y se para.
6. **El resto, de uno en uno.** El `vpn` solo se recrea si cambió su digest; el MikroTik reconecta
   en segundos. Cada punto tiene 3 min de comprobación y, si falla, se revierte solo ese.
7. **[B] ACTUALIZACION**, con origen, destino, quién la lanzó, resultado por componente y ruta del
   respaldo.

No hay actualización automática: la lanza siempre una persona.

## 5. Reversión y migraciones

- **Instancias (`vpn` y `suricata`).** No guardan esquema. «Volver a la versión anterior» recrea
  con los digests previos de `orq.db` y está disponible **30 días**. Las imágenes previas no se
  borran hasta la siguiente actualización buena.
- **Panel.** Las migraciones **solo avanzan**:
  - si la versión nueva no migró el esquema, volver al digest anterior es inmediato;
  - si migró, volver atrás **exige restaurar `estado.db` del respaldo de esa actualización**, y se
    pierde lo cambiado desde entonces. El panel lo dice antes de confirmar y no lo ofrece pasados
    los 30 días.
- **`sistema.revertir {objetivo, pid?}`** aplica lo anterior: al panel, a un punto o a todo.

## 6. El orquestador

Hoy el orquestador se actualiza junto con el panel desde el botón «Actualizar» (§4.1, commit de
`main`) o volviendo a ejecutar `install.sh` con una release. Para las releases firmadas, el diseño
sigue siendo `/root/ids-maat/actualizar-orquestador.sh`:

1. respaldo;
2. verificación de la firma del fichero de la release;
3. sustitución;
4. `systemctl restart ids-orq`;
5. prueba del socket;
6. si falla, reversión.

`release.json` declara `min_orq`. Si el orquestador instalado es más viejo, el panel avisa y no
ofrece esa versión.
