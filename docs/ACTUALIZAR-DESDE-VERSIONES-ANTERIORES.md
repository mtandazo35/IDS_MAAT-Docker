# Actualizar desde versiones anteriores

Guía para quien administra una instalación antigua del IDS y quiere llevarla a la versión actual.
Todos los comandos se ejecutan **en el servidor, como `root`**. Las direcciones y nombres de esta
guía son de ejemplo (`192.0.2.x`, `ids.example.net`).

> **Qué está probado y qué no.** Lo que describe esta guía sale de leer el instalador, el
> actualizador y el orquestador (los actuales y los de las etiquetas antiguas). **El salto completo
> desde una versión antigua no se ha probado en un servidor real.** Antes de empezar haga los
> respaldos de la sección 3 y, si puede, una instantánea del disco en su proveedor.

Índice:

1. [Saber qué tiene instalado](#1-saber-qué-tiene-instalado)
2. [Qué camino le toca](#2-qué-camino-le-toca)
3. [Antes de empezar: respaldo y clave maestra](#3-antes-de-empezar-respaldo-y-clave-maestra)
4. [Camino A: reinstalar con install.sh (recomendado)](#4-camino-a-reinstalar-con-installsh-recomendado)
5. [Camino B: con el botón Actualizar](#5-camino-b-con-el-botón-actualizar)
6. [Qué cambia en el servidor](#6-qué-cambia-en-el-servidor)
7. [Comprobaciones posteriores](#7-comprobaciones-posteriores)
8. [Reconfigurar los puntos](#8-reconfigurar-los-puntos)
9. [Volver atrás](#9-volver-atrás)
10. [Problemas frecuentes](#10-problemas-frecuentes)
11. [Desde suricata-ids-lab (sin Docker)](#11-desde-suricata-ids-lab-sin-docker)

## 1. Saber qué tiene instalado

### 1.1 ¿Es la versión en Docker o la antigua sin Docker?

```bash
ls /etc/ids-maat/imagenes.json /usr/local/bin/suricata-dashboard 2>/dev/null
```

| Aparece | Tiene |
|---|---|
| `/etc/ids-maat/imagenes.json` | IDS_MAAT-Docker (siga en 1.2) |
| `/usr/local/bin/suricata-dashboard` | suricata-ids-lab, sin Docker (vaya a la [sección 11](#11-desde-suricata-ids-lab-sin-docker)) |

### 1.2 Versión o commit instalado

```bash
cat /etc/ids-maat/imagenes.json
docker ps --format 'table {{.Names}}\t{{.Status}}\t{{.Image}}'
```

En `imagenes.json`:

- `"dev": false` y `"version": "0.1.18"` (por ejemplo): instaló una **release** y no se ha
  actualizado desde el panel.
- `"dev": true`, `"version": "main-abc1234"` y un campo `"commit"`: se actualizó desde la rama
  `main` (botón **Actualizar** o el propio instalador).

El dato `VERSION=` de `/etc/ids-maat/ids.conf` es el de la última vez que se ejecutó `install.sh`;
el botón Actualizar no lo cambia.

### 1.3 ¿Tiene ya la interfaz web separada?

```bash
docker ps --format '{{.Names}}' | grep -x ids-core-web && echo "web separada" || echo "sin web separada"
```

### 1.4 Reconocerlo por la pantalla de actualización

Si al pulsar **Actualizar** el tercer paso dice:

| Texto del tercer paso | El actualizador instalado es de |
|---|---|
| «construir la imagen del panel» (7 pasos) | v0.1.4 a v0.1.18 (no construye la web) |
| «construir las imágenes del panel y DNS» | v0.1.19 (no construye la web) o v0.1.20 (sí) |
| «construir solo lo que cambió: …», «construir las imágenes: panel, dns, web» o «construir: nada…» | v0.1.21 o posterior |

La pantalla la dibuja el actualizador **que ya está instalado**, no el de la versión a la que se va.
En caso de duda, mande lo que dice `imagenes.json` y la comprobación 1.3.

## 2. Qué camino le toca

| Lo que tiene | Botón Actualizar | Web separada al terminar la primera vez | Camino recomendado |
|---|---|---|---|
| v0.1.0 a v0.1.3 | no existe | — | [A](#4-camino-a-reinstalar-con-installsh-recomendado), obligatorio |
| v0.1.4 a v0.1.7 | sí | no | [A](#4-camino-a-reinstalar-con-installsh-recomendado) (faltan paquetes del sistema que el botón no instala) |
| v0.1.8 a v0.1.19 | sí | **no**: hace falta una segunda pasada | A; o [B](#5-camino-b-con-el-botón-actualizar) si no puede tener cortes |
| v0.1.20 a v0.1.25 | sí | ya la tiene (compruébelo, [1.3](#13-tiene-ya-la-interfaz-web-separada)) | B, o A para migrar las redes internas y el host |
| v0.1.26 o posterior | sí | ya la tiene | B |
| suricata-ids-lab (sin Docker) | es otro actualizador | no | [sección 11](#11-desde-suricata-ids-lab-sin-docker) |

Diferencias entre A y B:

| | A: `install.sh` | B: botón Actualizar |
|---|---|---|
| Panel, web y orquestador | sí | sí |
| Imágenes firmadas de la release | sí (con `--solo-release`) | no: se construyen en el servidor, sin firma |
| Imágenes de VPN y Suricata | sí (luego hay que reconfigurar cada punto) | **no cambian** |
| Plantillas de los puntos (`server.conf`, `compose.yml`…) | sí, al reconfigurar | sí, al reconfigurar |
| Paquetes del sistema, firewall, fail2ban, journald, sysctl | sí | no |
| Redes internas antiguas `10.210.x` → `10.254.x` | las migra (hay corte) | no las toca |

La versión de la tabla es la del **actualizador instalado**. Si una instalación vieja se actualizó una sola
vez con el botón, puede tener código reciente y seguir sin web: mande siempre la comprobación
[1.3](#13-tiene-ya-la-interfaz-web-separada).

## 3. Antes de empezar: respaldo y clave maestra

### 3.1 La clave maestra

`/etc/ids-maat/master.key` descifra las claves de los MikroTik y los tokens guardados. **Ningún
respaldo automático la incluye.** Guárdela una vez en su gestor de contraseñas, fuera del servidor:

```bash
cat /etc/ids-maat/master.key    # 64 caracteres hexadecimales
```

No la copie a `/root/backups`, ni a un correo, ni a un repositorio.

### 3.2 Respaldo

El instalador y el actualizador dejan su propio respaldo en `/root/backups/`
(`ids-maat-install-<fecha>.tar.gz` o `ids-maat-actualizar-<fecha>.tar.gz`). No incluyen los eventos
de `/srv/ids/datos`. Para uno completo hecho a mano, siga
[OPERACION.md, sección 3](OPERACION.md#3-respaldos-y-recuperación), y **copie el fichero fuera del
servidor**.

### 3.3 Comprobaciones

```bash
df -h /                     # deje varios GB libres: hay que descargar o construir imágenes
free -m
grep PRETTY /etc/os-release # tiene que ser Debian 13
ids-orq punto estado '*'    # anote qué puntos están activos y cuáles apagados a propósito
```

Elija una hora de poco tráfico y tenga a mano la consola de su proveedor.

## 4. Camino A: reinstalar con install.sh (recomendado)

Reinstalar **no borra** puntos, usuarios ni configuración: las opciones que no se pasan se conservan
de `/etc/ids-maat/ids.conf`, y la clave maestra, la CA y la clave del panel se mantienen.

### 4.1 Ejecutar

Entre por SSH como `root`:

```bash
curl -fsSL --retry 5 --retry-all-errors \
  https://raw.githubusercontent.com/mtandazo35/IDS_MAAT-Docker/main/install.sh \
  -o /root/ids-maat-install.sh
bash /root/ids-maat-install.sh --solo-release
```

- Deja las **imágenes firmadas** de la última release.
- Solo con `--canal pruebas` y sin `--solo-release`, al terminar se pone además al día con la rama `main`
  (construye en el servidor, sin firma).

Para ver antes qué valores va a usar, sin tocar nada:

```bash
bash /root/ids-maat-install.sh --solo-validar
```

### 4.2 Si tiene el acceso SSH restringido: confirmar

Si la instalación está limitada a redes de gestión (`--gestion`), el instalador entra en **modo
seguro** y se detiene pidiendo confirmación. Sin cerrar la primera sesión, abra **otra sesión SSH
nueva** desde una red de gestión y ejecute:

```bash
bash /root/ids-maat-install.sh --confirmar
```

Tiene **5 minutos**. Si no confirma, el firewall vuelve a como estaba y la instalación se da por no
hecha: corrija las redes y vuelva a ejecutar. Con el SSH abierto a cualquier IP no se pide.

### 4.3 Cortes que habrá

- **Desde v0.1.25 o anterior:** las redes internas pasan de `10.210.0.0/16` a `10.254.0.0/24`. Cada
  punto se recrea (unos minutos sin captura) y, si la red `docker0` tiene que cambiar, Docker se
  reinicia una vez y **todo** se corta de 1 a 3 minutos. Los MikroTik reconectan solos y no hay que
  tocarlos. Detalle en
  [OPERACION.md, sección 5](OPERACION.md#migrar-las-redes-internas-10210--10254).
- El panel no está disponible unos minutos.

Si alguna de sus redes de abonados o de gestión usa direcciones `10.254.0.0/24`, **no continúe**:
chocaría con las redes internas nuevas.

### 4.4 Cuando termine

Haga las [comprobaciones](#7-comprobaciones-posteriores) y [reconfigure los
puntos](#8-reconfigurar-los-puntos).

## 5. Camino B: con el botón Actualizar

En el panel, como administrador: **Ajustes → Versión → Buscar actualizaciones → Actualizar ahora**.
No toca los puntos y, si el panel o el orquestador no quedan sanos, vuelve solo a lo anterior.

Requisitos: el servidor llega a GitHub y, si sigue `main`, su último commit tiene las comprobaciones (CI)
en verde.

**Después de actualizar cambia de dónde salen las versiones:** el servidor pasa al canal `estable` y solo
ofrecerá versiones firmadas y aprobadas. Si es de laboratorio y debe seguir `main`:
`ids-orq canal pruebas`.

### 5.1 Desde v0.1.20 o posterior

Una sola pasada. Siga con las [comprobaciones](#7-comprobaciones-posteriores).

### 5.2 Desde v0.1.19 o anterior: son dos pasadas

**Primera pasada.** La ejecuta el actualizador viejo. Con v0.1.18 o anterior verá estos 7 pasos:

1. descargar el commit
2. validar
3. construir la imagen del panel
4. respaldo
5. instalar el orquestador
6. reiniciar el orquestador
7. recrear el panel

Al terminar tiene el panel y el orquestador nuevos, **pero todavía sin el contenedor de la web**: el
panel sigue publicando su puerto y mostrando la interfaz clásica. Lo que sí queda instalado es el
actualizador nuevo, que ya sabe construir la web.

**Segunda pasada.** Primero mire **Ajustes → Versión → Buscar actualizaciones**:

- Si ofrece una versión nueva, pulse **Actualizar ahora**. El actualizador nuevo ve que falta la web
  y la construye.
- Si dice que está al día, el botón sale desactivado. Repita desde la consola el commit que ya tiene
  instalado:

```bash
commit=$(python3 -c 'import json; print(json.load(open("/etc/ids-maat/imagenes.json"))["commit"])')
echo "$commit"            # tiene que salir una cadena de 40 caracteres
ids-orq actualizar "$commit"
```

`ids-orq actualizar` solo **lanza** la actualización y vuelve enseguida. Siga el avance con:

```bash
journalctl -u ids-actualizar -f          # salir con Ctrl+C: no detiene la actualización
cat /srv/ids/run/actualizacion.json      # "estado": en_curso | ok | revertida | fallo
```

Al repetir el mismo commit se reconstruyen las imágenes (puede tardar varios minutos) y aparece el
contenedor `ids-core-web`.

**Importante:** con el camino B las imágenes de VPN y Suricata siguen siendo las antiguas y las redes
internas no se migran. Para eso, use el camino A cuando pueda.

## 6. Qué cambia en el servidor

### 6.1 Contenedores

| Contenedor | Antes (v0.1.19 o anterior) | Después |
|---|---|---|
| `ids-core-panel` | panel: datos e interfaz; publica el puerto 5637 | panel; ya no publica puerto |
| `ids-core-web` | no existe | interfaz web (Nginx); publica el 5637 y reenvía al panel |
| `ids-<punto>-vpn`, `ids-<punto>-suricata` | un par por punto | igual |
| `ids-<punto>-dns` | no existe antes de v0.1.19 | solo en los puntos donde se encienda el DNS |

**La dirección del panel no cambia**: mismo nombre y mismo puerto. Los puertos VPN (1194 y
siguientes) tampoco. Con HTTPS propio (dominio), la web publica además el 443 y el 80.

### 6.2 En disco

| Ruta | Qué es |
|---|---|
| `/etc/ids-maat/imagenes.json` | pasa a apuntar a las imágenes nuevas, incluida `web` |
| `/usr/local/lib/ids-orq/` | orquestador, plantillas y actualizador nuevos |
| `/srv/ids/panel/` | usuarios, configuración e histórico: **se conservan** |
| `/srv/ids/puntos/` | definición de cada punto: se conserva |
| `/srv/ids/pki/` | CA y certificados: se conservan (los MikroTik no se tocan) |
| `/srv/ids/dns/`, `/srv/ids/tls/` | carpetas nuevas para el DNS y el HTTPS propio |
| `/root/backups/` | respaldo nuevo de la operación |
| `/root/ids-maat/actualizar/` | código descargado y registros del actualizador |

No hay que mover ni separar carpetas a mano: la separación entre panel y web es de contenedores e
imágenes; sus datos siguen donde estaban.

## 7. Comprobaciones posteriores

```bash
docker ps --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}'
ids-orq estado
ids-orq punto estado '*'
cat /etc/ids-maat/imagenes.json
```

- Todos los contenedores `Up` y `healthy`.
- Existe `ids-core-web` y es quien publica el 5637.
- El panel abre y puede entrar con su usuario de siempre (recargue con Ctrl+F5).
- En cada punto activo entran eventos nuevos y el router aparece conectado.
- En el log o en el aviso final no aparece «host sin actualizar».
- Los puntos que estaban apagados a propósito siguen apagados.

## 8. Reconfigurar los puntos

Actualizar **no** aplica a los puntos en marcha sus plantillas nuevas. Hágalo de uno en uno, después
de actualizar:

```bash
ids-orq punto reconfigurar p001
```

- Reescribe `server.conf`, `suricata.yaml` y `compose.yml` del punto con las plantillas actuales y lo
  pasa a las imágenes de VPN y Suricata que indique `imagenes.json`.
- Mientras dura, ese punto no captura y su VPN se corta; el MikroTik reconecta solo.
- Si no queda sano, vuelve a lo anterior y dice el motivo.
- Entre otras cosas, las plantillas actuales suben el límite de direcciones de abonados por punto
  (antes 256), que hacía que la VPN rechazara tráfico en puntos grandes.

Compruebe que el primero vuelve a `activo` antes de seguir con el siguiente.

Con el camino B las imágenes de VPN y Suricata de `imagenes.json` son las de la release antigua: se
aplican las plantillas nuevas, pero no las mejoras que vayan dentro de esas imágenes.

## 9. Volver atrás

- **Fallo durante Actualizar:** se deshace solo; el resultado queda como «revertida». Las
  comprobaciones están en la sección 7.
- **Fallo durante `install.sh`:** lea `/root/ids-maat/install-<fecha>.log`, corrija la causa y vuelva
  a ejecutarlo; es repetible.
- **Terminó bien pero quiere volver a la versión anterior:** no hay un procedimiento probado para
  volver a una versión sin web o con las redes antiguas. La vía segura es restaurar la instantánea del
  disco del proveedor, o recuperar en un servidor nuevo con la versión antigua siguiendo
  [OPERACION.md, sección 3](OPERACION.md#3-respaldos-y-recuperación) (necesita la clave maestra).

No use `docker system prune` ni borre carpetas de `/srv/ids` para «empezar de cero».

## 10. Problemas frecuentes

| Síntoma | Causa probable y qué hacer |
|---|---|
| «el CI de GitHub … todavía está en marcha» | El commit es muy reciente. Espere unos minutos y repita |
| «no se pudo consultar el CI» | Sin salida a GitHub, o límite de consultas de su API. Reintente más tarde |
| «falló la construcción de la imagen …» | Vea `/root/ids-maat/actualizar/*.log`. Suele ser disco, memoria o red |
| «ya hay una actualización en curso» | Espere; vea `systemctl status ids-actualizar` |
| Aviso «host sin actualizar (…)» | Ejecute el camino A para aplicar los cambios del sistema |
| Terminó bien y sigue la interfaz de antes | Falta la segunda pasada ([5.2](#52-desde-v0119-o-anterior-son-dos-pasadas)) o el navegador guarda la página (Ctrl+F5) |
| «falta la imagen …: docker pull …» al reconfigurar | Ejecute el `docker pull` que indica el mensaje, o el camino A |
| «Acceso restringido» al abrir el panel | Su IP no está en las IPs de confianza: `ids-orq panel confianza agregar <su IP>` |
| No recuerda la clave del panel | `ids-orq panel restablecer admin` |

## 11. Desde suricata-ids-lab (sin Docker)

suricata-ids-lab es el IDS anterior, instalado directamente en el sistema. **Su actualización solo
descarga versiones de su propio repositorio: nunca se convierte en esta.** Además, **no hay
importación automática** (estaba prevista como fase opcional en
[FASES-Y-CANARIO.md](FASES-Y-CANARIO.md) y no está hecha).

El paso es una instalación nueva. Use un **VPS nuevo y dedicado** con Debian 13: el instalador aplica
su propio firewall y cerraría los servicios del IDS antiguo, y los dos competirían por la memoria.

### 11.1 Anotar lo del servidor antiguo

Saque una copia (contiene contraseñas y claves: trátela como secreto y no la suba a ningún sitio
público):

```bash
(umask 077; tar -czf /root/ids-antiguo-conf.tar.gz /etc/suricata-*)
```

| Fichero | Qué contiene | Dónde va en el nuevo |
|---|---|---|
| `/etc/suricata-routers.json` | routers y sus redes | un **punto** por router |
| `/etc/suricata-mikrotik.conf` | conexión a la API del MikroTik | API de cada punto |
| `/etc/suricata-dashboard-users.json` | usuarios | crearlos de nuevo |
| `/etc/suricata-exclusiones.json` | exclusiones | apartado Exclusiones |
| `/etc/suricata-nunca-bloquear.lst` | IPs que no se bloquean | lista de nunca bloquear |
| `/etc/suricata-publicas.json` | IPs públicas declaradas | IPs públicas de cada punto |
| `/etc/suricata-destinos-confianza.lst`, `/etc/suricata-resolutores.lst` | destinos y resolutores propios | sus ajustes |
| `/etc/suricata-feeds.conf` | claves de los servicios de reputación | Ajustes → Feeds |

No todas las instalaciones antiguas tienen todos esos ficheros. El historial de eventos no se
traslada: conserve el servidor antiguo mientras lo necesite para consultarlo.

### 11.2 Montar el nuevo

1. Instale con el comando de [README.md](../README.md#-quick-install-one-liner).
2. Cree un punto por cada router.
3. En cada MikroTik, aplique los comandos que entrega el panel y configure el espejo y la API según
   [OPERACION.md, secciones 1 y 2](OPERACION.md#1-preparar-el-mikrotik). Retire antes, o sustituya,
   lo que apuntaba al IDS antiguo (túnel, espejo, reglas y usuario de API), para no enviar el tráfico
   a dos sitios ni dejar reglas huérfanas.
4. Vuelva a crear usuarios, exclusiones, listas y claves.
5. Migre **un router primero**, compruebe durante unos días y siga con el resto.
6. Cuando todo esté comprobado, apague el servidor antiguo.
