#!/bin/bash
# ids-maat — instalador del VPS (CONTRATO-F1a §7). Debian 13 (trixie), amd64, como root.
#
#   curl -fsSL --retry 5 --retry-all-errors https://raw.githubusercontent.com/mtandazo35/IDS_MAAT-Docker/main/install.sh \
#        -o /root/ids-maat-install.sh && bash /root/ids-maat-install.sh
#
# Las instalaciones nuevas salen de main (decisión del dueño 2026-10-19), que instala la última release
# (VERSION_DEFECTO) y al terminar pone el panel y el orquestador al día con main, lo mismo que el
# botón «Actualizar» (decisión del dueño 2026-10-27: recién instalado, nada pendiente); el
# install.sh de una etiqueta (.../vX.Y.Z/install.sh) instala la suya.
#
# Sin opciones instala todo (la release de este instalador, reglas, timers y panel) con el nombre =
# la IP pública del VPS, la zona America/Guayaquil y el acceso ABIERTO: SSH y panel desde cualquier
# IP (fail2ban sigue activo). Para cerrarlo, volver a ejecutarlo con --gestion y --panel (o --proxy):
#   bash /root/ids-maat-install.sh --gestion 192.0.2.0/25,198.51.100.0/26 --panel 192.0.2.0/25,198.51.100.0/26
#
# Al terminar imprime la URL del panel, el usuario «admin» y su clave (UNA sola vez; en el log
# /root/ids-maat/install-<ts>.log sale enmascarada).
#
# Laboratorio (canario antes de la primera release; NO verifica firmas):
#   bash install.sh --desde-repo /root/IDS_MAAT-Docker \
#        --imagenes vpn=<ref>,suricata=<ref>,panel=<ref>,dns=<ref>,web=<ref> [--nombre …] [--gestion …] [--panel …]
#
# Opciones (todas opcionales; en una reinstalación, la que falta conserva lo que ya había):
#   --version          release vX.Y.Z; por defecto la de este instalador. Con --version se queda en
#                      esa release; sin ella, al terminar se pone al día con main (como «Actualizar»)
#   --solo-release     sin --version: instala la release y NO se pone al día con main
#   --nombre           nombre DNS (o IP) con el que los MikroTik llegan al VPS; por defecto la IP
#                      pública: la de la ruta por defecto o, si es privada (detrás de NAT), la que
#                      se averigua por internet; si no se averigua, la privada (MikroTik de la red)
#   --gestion          redes desde las que se entra por SSH (hasta /16); sin ella, abierto
#   --panel            redes desde las que se abre el panel directamente (hasta /16); el panel no se fía
#                      de sus cabeceras X-Forwarded-*
#   --proxy            IP o /28 del proxy inverso del panel: abre el panel y el panel se fía de sus
#                      X-Forwarded-*. Sin --panel ni --proxy, el panel queda abierto
#                      (sin proxy de confianza)
#   --tun-base         100.64 (por defecto) o 198.18
#   --dueno-ip         IP que fail2ban nunca banea
#   --zona             zona horaria del servidor y de lo que se muestra (panel, informes); por defecto
#                      America/Guayaquil. Los contenedores trabajan en UTC por dentro
#   --dominio          SSL propio: nombre DNS del panel (su registro A apuntando a este VPS). El panel
#                      pasa a https://<dominio>/ con un certificado de Let's Encrypt que se renueva solo
#                      (certbot); abre el 443 a las mismas redes que el panel y el 80 a todos (Let's
#                      Encrypt valida desde IPs que no se conocen; en el 80 solo hay el reto y la
#                      redirección a https). Lo mismo, sin reinstalar: ids-orq tls activar <dominio>
#   --correo           correo para los avisos de caducidad de Let's Encrypt (opcional)
#   --sin-dominio      quita el SSL propio: vuelve a HTTP y cierra el 443 y el 80
#   --solo-validar     valida los argumentos y sale sin tocar nada
#   --confirmar        desde una sesión SSH NUEVA: confirma el acceso y anula la reversión
#   --sin-reversion    sin modo seguro (instalación desde la consola del proveedor); con el SSH
#                      abierto no hay modo seguro: nada que revertir
#   --forzar-acceso    sigue aunque la IP de tu sesión SSH no esté en --gestion o no se pueda
#                      averiguar
#
# Idempotente: volver a ejecutarlo cambia gestión, panel y proxy. Respaldo en /root/backups antes de tocar
# firewall, Docker o fail2ban. No toca sshd: el SSH admite contraseña o clave, como lo tenga el
# servidor. Nunca instala iptables-persistent ni ufw ni hace flush ruleset.
set -euo pipefail
umask 022

OWNER=mtandazo35
REPO=IDS_MAAT-Docker
COSIGN_VERSION=v2.6.5
COSIGN_SHA256=c3b4f5410e608af03a5eb0aaac84a4313d8da131248e08ff1759ac70c79d1644
DOCKER_MAYOR=28
GID_PANEL=10500
UID_PANEL=10500
PUERTO_PANEL=5637
POOL_DOCKER=10.254.0.0/24
VENTANA_REVERSION=300
UNIDAD_REVERSION=ids-maat-revertir-acceso
ZONA_DEFECTO=America/Guayaquil   # zona del servidor y del panel sin --zona (los clientes son ISP de Ecuador)
VERSION_DEFECTO=v0.1.26          # la release de este instalador (sin --version); = ORQ_VERSION de su etiqueta
ABIERTO=0.0.0.0/0                # gestión o panel sin --gestion/--panel/--proxy: cualquier IP
R="${IDS_RAIZ:-}"            # prefijo de rutas para las pruebas; vacío en producción
R="${R%/}"

GESTION_ABIERTA=0 PROXY_ABIERTO=0 NOMBRE_AUTO=0 IP_LOCAL=""
VERSION="" NOMBRE="" GESTION="" PROXY="" PANEL="" TUN_BASE="100.64" TUN_BASE_DADO=0 DUENO=""
DESDE_REPO="" IMAGENES="" SOLO_VALIDAR=0 CONFIRMAR=0 SIN_REVERSION=0 FORZAR_ACCESO=0
SOLO_RELEASE=0 VERSION_DADA=0 AL_DIA="" POOL_ANTERIOR=""
DOMINIO="" CORREO="" SIN_DOMINIO=0
HOST_DIR="" IMG_VPN="" IMG_SUR="" IMG_PANEL="" IMG_DNS="" IMG_WEB="" DEV=false TS="" T0_REVERSION="" ZONA=""
USUARIO_PANEL=admin PANEL_ESTADO="" CLAVE_PANEL="" LOG_INSTALL=""
PANEL_IP=10.254.0.2      # IP fija del panel en la red ids-core (túnel SSH de emergencia)

# El log del instalador (/root/ids-maat/install-<ts>.log, 0600) recibe lo mismo que log/aviso/
# fallar y el resumen con la clave del panel ENMASCARADA. La clave solo va a la terminal.
registrar() {
  [ -n "$LOG_INSTALL" ] || return 0
  printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >> "$LOG_INSTALL" 2>/dev/null || true
}
log()    { printf '\033[1;32m==>\033[0m %s\n' "$*"; registrar "==> $*"; }
aviso()  { printf '\033[1;33m!!\033[0m  %s\n' "$*" >&2; registrar "!!  $*"; }
fallar() { printf '\033[1;31mERROR:\033[0m %s\n' "$*" >&2; registrar "ERROR: $*"; exit 1; }

uso() {   # la cabecera: de la línea 2 hasta la primera que no es comentario
  sed -n '2,/^[^#]/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'
}

# ---------------------------------------------------------------------------------------------
# Direcciones IPv4 en bash puro (antes de instalar paquetes no hay python3 garantizado)
# ---------------------------------------------------------------------------------------------
ip_a_int() {
  local o1 o2 o3 o4
  [[ "$1" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
  o1=$((10#${BASH_REMATCH[1]})) o2=$((10#${BASH_REMATCH[2]}))
  o3=$((10#${BASH_REMATCH[3]})) o4=$((10#${BASH_REMATCH[4]}))
  [ "$o1" -le 255 ] && [ "$o2" -le 255 ] && [ "$o3" -le 255 ] && [ "$o4" -le 255 ] || return 1
  echo $(( (o1 << 24) | (o2 << 16) | (o3 << 8) | o4 ))
}

int_a_ip() {
  echo "$(( ($1 >> 24) & 255 )).$(( ($1 >> 16) & 255 )).$(( ($1 >> 8) & 255 )).$(( $1 & 255 ))"
}

# "inicio fin prefijo" de un CIDR o de una IP suelta (/32)
cidr_rango() {
  local ip len n mask ini
  ip="${1%/*}"
  if [[ "$1" == */* ]]; then len="${1#*/}"; else len=32; fi
  [[ "$len" =~ ^[0-9]{1,2}$ ]] && [ "$((10#$len))" -le 32 ] || return 1
  len=$((10#$len))
  n=$(ip_a_int "$ip") || return 1
  if [ "$len" -eq 0 ]; then mask=0; else mask=$(( (0xFFFFFFFF << (32 - len)) & 0xFFFFFFFF )); fi
  ini=$(( n & mask ))
  echo "$ini $(( ini | (~mask & 0xFFFFFFFF) )) $len"
}

cidr_norm() {
  local ini fin len
  read -r ini fin len <<<"$(cidr_rango "$1")" || return 1
  [ -n "$ini" ] || return 1
  : "$fin"
  if [ "$len" -eq 32 ]; then int_a_ip "$ini"; else echo "$(int_a_ip "$ini")/$len"; fi
}

solapan() {
  local a1 a2 b1 b2 x
  read -r a1 a2 x <<<"$(cidr_rango "$1")"
  read -r b1 b2 x <<<"$(cidr_rango "$2")"
  : "$x"
  [ "$a1" -le "$b2" ] && [ "$b1" -le "$a2" ]
}

ip_en_lista() {   # ip_en_lista <ip> <cidr,cidr…>
  local c
  ip_a_int "$1" >/dev/null || return 1
  for c in ${2//,/ }; do
    solapan "$1/32" "$c" && return 0
  done
  return 1
}

# ---------------------------------------------------------------------------------------------
# Argumentos
# ---------------------------------------------------------------------------------------------
parsear_args() {
  local op val
  while [ $# -gt 0 ]; do
    op="$1"; val=""
    case "$op" in
      --*=*) val="${op#*=}"; op="${op%%=*}" ;;
    esac
    case "$op" in
      --solo-validar) SOLO_VALIDAR=1; shift; continue ;;
      --confirmar) CONFIRMAR=1; shift; continue ;;
      --sin-reversion) SIN_REVERSION=1; shift; continue ;;
      --forzar-acceso) FORZAR_ACCESO=1; shift; continue ;;
      --solo-release) SOLO_RELEASE=1; shift; continue ;;
      --sin-dominio) SIN_DOMINIO=1; shift; continue ;;
      -h|--help) uso; exit 0 ;;
      --version|--nombre|--gestion|--proxy|--panel|--tun-base|--dueno-ip|--desde-repo|--imagenes|--zona|--dominio|--correo)
        if [ -z "$val" ]; then
          [ $# -ge 2 ] || fallar "falta el valor de $op"
          val="$2"; shift
        fi
        shift ;;
      *) fallar "opción desconocida: $op (--help)" ;;
    esac
    case "$op" in
      --version) VERSION="$val"; VERSION_DADA=1 ;;
      --nombre) NOMBRE="$val" ;;
      --gestion) GESTION="$val" ;;
      --proxy) PROXY="$val" ;;
      --panel) PANEL="$val" ;;
      --tun-base) TUN_BASE="$val"; TUN_BASE_DADO=1 ;;
      --dueno-ip) DUENO="$val" ;;
      --desde-repo) DESDE_REPO="$val" ;;
      --imagenes) IMAGENES="$val" ;;
      --zona) ZONA="$val" ;;
      --dominio) DOMINIO="$val" ;;
      --correo) CORREO="$val" ;;
    esac
  done
}

zona_valida() {   # UTC o Región/Ciudad[/Subzona]: lo mismo que acepta ids-orq (RE_ZONA)
  [[ "$1" =~ ^(UTC|[A-Za-z]+(/[A-Za-z0-9_+-]+){1,2})$ ]]
}

valor_conf() {   # valor_conf <CLAVE>: su valor en ids.conf (reinstalación), o vacío
  sed -n "s/^$1=//p" "${R}/etc/ids-maat/ids.conf" 2>/dev/null | head -n1 || true
}

ip_privada() {   # la IP no la alcanza un MikroTik por internet (privada, CGNAT, loopback, enlace local)
  ip_en_lista "$1" 10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10,127.0.0.0/8,169.254.0.0/16
}

ip_publica_nat() {   # la IP pública con la que sale a internet un VPS detrás de NAT; vacío si no se averigua
  local url v
  for url in https://checkip.amazonaws.com https://icanhazip.com https://api.ipify.org; do
    v=$(curl -4 -fsS --max-time 5 "$url" 2>/dev/null | head -n1 | tr -d '[:space:]') || v=""
    if ip_a_int "$v" >/dev/null 2>&1 && ! ip_privada "$v" && ! ip_en_lista "$v" 0.0.0.0/8,224.0.0.0/3; then
      echo "$v"
      return 0
    fi
  done
  return 0
}

texto_acceso() {   # texto_acceso <lista>: «abierto a cualquier IP» o «solo desde <lista>»
  if [ "$1" = "$ABIERTO" ]; then echo "abierto a cualquier IP"; else echo "solo desde $1"; fi
}

panel_desde() {   # quién llega al panel (el set @proxy del firewall): --panel y --proxy, o abierto
  if [ "$PROXY_ABIERTO" = 1 ]; then echo "$ABIERTO"; else echo "${PANEL}${PANEL:+${PROXY:+,}}${PROXY}"; fi
}

validar_args() {
  local c norm lista="" lista_proxy="" lista_panel="" otro tun len anchas="" estrechas=""
  local proxy_dado="$PROXY" panel_dado="$PANEL"
  # Sin --nombre: el de la instalación anterior y, en una nueva, la IP pública (la del certificado
  # del servidor OpenVPN y la que reciben los MikroTik en sus órdenes, así que tiene que alcanzarse).
  # Con la IP de la ruta por defecto privada no se para (el dueño, 2026-10-19: «instalar en cualquier
  # situación»): la pública del NAT (NOMBRE_AUTO=2) o, si no se averigua, la privada (3), que solo
  # alcanzan los MikroTik de la misma red. Se cambia volviendo a ejecutarlo con --nombre.
  [ -n "$NOMBRE" ] || NOMBRE=$(valor_conf NOMBRE_DNS)
  if [ -z "$NOMBRE" ]; then
    NOMBRE=$(ip_publica)
    NOMBRE="${NOMBRE%%$'\n'*}"
    [ -n "$NOMBRE" ] || fallar "--nombre: no se pudo averiguar la IP pública del VPS (sin ruta por defecto): pasa --nombre"
    NOMBRE_AUTO=1
    if ip_privada "$NOMBRE"; then
      IP_LOCAL="$NOMBRE"
      NOMBRE=$(ip_publica_nat)
      if [ -n "$NOMBRE" ]; then
        NOMBRE_AUTO=2
        aviso "--nombre: la IP del VPS es $IP_LOCAL, privada (detrás de NAT): se usa la IP pública $NOMBRE, la que reciben los MikroTik. El NAT tiene que pasar al VPS los puertos de la VPN (1194+N-1/tcp) y del panel ($PUERTO_PANEL/tcp). Si los MikroTik están en la misma red, vuelve a ejecutarlo con --nombre $IP_LOCAL"
      else
        NOMBRE="$IP_LOCAL" NOMBRE_AUTO=3
        aviso "--nombre: la IP del VPS es $NOMBRE, privada, y no se pudo averiguar la pública: se usa la privada, que solo alcanzan los MikroTik de la misma red. Para MikroTik por internet, vuelve a ejecutarlo con --nombre <nombre DNS o IP pública>"
      fi
    fi
  fi
  [[ "$NOMBRE" =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$ ]] \
    || fallar "--nombre debe ser el nombre DNS del VPS (p. ej. ids.empresa.example)"
  case "$TUN_BASE" in 100.64|198.18) ;; *) fallar "--tun-base debe ser 100.64 o 198.18" ;; esac
  tun="$TUN_BASE.0.0/16"
  # SSL propio: lo mismo que acepta ids-orq (RE_DOMINIO, RE_CORREO)
  if [ -n "$DOMINIO" ] && [ "$SIN_DOMINIO" = 1 ]; then fallar "--dominio y --sin-dominio a la vez"; fi
  DOMINIO="${DOMINIO,,}"
  if [ -n "$DOMINIO" ]; then
    [ ${#DOMINIO} -le 253 ] && [[ "$DOMINIO" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$ ]] \
      || fallar "--dominio debe ser un nombre DNS (p. ej. ids.example.net)"
  fi
  if [ -n "$CORREO" ]; then
    [[ "$CORREO" =~ ^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}$ ]] || fallar "--correo no es un correo válido"
  fi
  # Sin --gestion ni --proxy (o con 0.0.0.0/0): lo de la instalación anterior y, en una nueva,
  # abierto. El dueño lo pidió así (2026-10-15): instalar sin preguntas y cerrar después volviendo
  # a ejecutarlo con --gestion y --proxy. Una reinstalación sin ellas no reabre lo cerrado.
  [ -n "$GESTION" ] || GESTION=$(valor_conf REDES_GESTION)
  if [ -z "$GESTION" ] || [ "$GESTION" = "$ABIERTO" ]; then
    GESTION="$ABIERTO" GESTION_ABIERTA=1
  else
    for c in ${GESTION//,/ }; do
      norm=$(cidr_norm "$c") || fallar "--gestion: '$c' no es un CIDR IPv4"
      [ "$(cidr_rango "$c" | cut -d' ' -f3)" -ge 16 ] || fallar "--gestion: '$c' es más ancha que /16 (o 0.0.0.0/0: abierto)"
      solapan "$c" "$tun" && fallar "--gestion: '$c' se solapa con la base de túneles $tun"
      solapan "$c" "$POOL_DOCKER" && fallar "--gestion: '$c' se solapa con el pool de Docker $POOL_DOCKER"
      for otro in ${lista//,/ }; do
        solapan "$c" "$otro" && fallar "--gestion: '$c' se solapa con '$otro'"
      done
      lista="${lista:+$lista,}$norm"
    done
    GESTION="$lista"
  fi
  # con el SSH abierto el firewall no puede dejar a nadie fuera: no hay nada que revertir
  if [ "$GESTION_ABIERTA" = 1 ]; then SIN_REVERSION=1; fi
  # Panel: --panel son redes que lo abren directamente (solo firewall, hasta /16); --proxy es el proxy
  # inverso (firewall y cabeceras X-Forwarded-*, hasta /28). Separadas desde 2026-10-15: el dueño
  # entra desde sus /25 y /26, que como proxy no cabían y harían que el panel se fiara de toda la red.
  # La que falta conserva lo de ids.conf; sin ninguna de las dos, abierto (instalación nueva).
  [ -n "$PROXY" ] || PROXY=$(valor_conf IPS_PROXY)
  [ -n "$PANEL" ] || PANEL=$(valor_conf REDES_PANEL)
  # dar una cierra la otra si venía abierta de ids.conf (si no, cerrar con --panel no cerraría nada)
  if [ -n "$panel_dado" ] && [ -z "$proxy_dado" ] && [ "$PROXY" = "$ABIERTO" ]; then PROXY=""; fi
  if [ -n "$proxy_dado" ] && [ -z "$panel_dado" ] && [ "$PANEL" = "$ABIERTO" ]; then PANEL=""; fi
  # IPS_PROXY de ids.conf con redes de más de /28 (abiertas por consola, OPERACION §4, antes de que
  # existiera --panel): son redes que abren el panel, no proxies. Pasan a REDES_PANEL.
  if [ -z "$proxy_dado" ] && [ -n "$PROXY" ] && [ "$PROXY" != "$ABIERTO" ]; then
    for c in ${PROXY//,/ }; do
      len=$(cidr_rango "$c" | cut -d' ' -f3) || len=""
      if [ -n "$len" ] && [ "$len" -lt 28 ]; then anchas="${anchas:+$anchas,}$c"; else estrechas="${estrechas:+$estrechas,}$c"; fi
    done
    if [ -n "$anchas" ]; then
      aviso "IPS_PROXY de ids.conf tiene redes de más de /28 ($anchas): pasan a REDES_PANEL (abren el panel) y el panel deja de fiarse de sus cabeceras X-Forwarded-*"
      PANEL="${PANEL:+$PANEL,}$anchas" PROXY="$estrechas"
    fi
  fi
  [ -n "$PROXY$PANEL" ] || PROXY="$ABIERTO"
  if [ "$PROXY" = "$ABIERTO" ] || [ "$PANEL" = "$ABIERTO" ]; then PROXY_ABIERTO=1; fi
  if [ -n "$PROXY" ] && [ "$PROXY" != "$ABIERTO" ]; then
    for c in ${PROXY//,/ }; do
      norm=$(cidr_norm "$c") || fallar "--proxy: '$c' no es una IP o CIDR IPv4"
      [ "$(cidr_rango "$c" | cut -d' ' -f3)" -ge 28 ] \
        || fallar "--proxy: '$c' es más ancha que /28: --proxy es el proxy inverso; para abrir el panel a una red, --panel"
      for otro in ${lista_proxy//,/ }; do
        solapan "$c" "$otro" && fallar "--proxy: '$c' se solapa con '$otro'"
      done
      lista_proxy="${lista_proxy:+$lista_proxy,}$norm"
    done
    PROXY="$lista_proxy"
  fi
  if [ -n "$PANEL" ] && [ "$PANEL" != "$ABIERTO" ]; then
    for c in ${PANEL//,/ }; do
      norm=$(cidr_norm "$c") || fallar "--panel: '$c' no es un CIDR IPv4"
      [ "$(cidr_rango "$c" | cut -d' ' -f3)" -ge 16 ] || fallar "--panel: '$c' es más ancha que /16 (o 0.0.0.0/0: abierto)"
      for otro in ${lista_panel//,/ }; do
        solapan "$c" "$otro" && fallar "--panel: '$c' se solapa con '$otro'"
      done
      lista_panel="${lista_panel:+$lista_panel,}$norm"
    done
    PANEL="$lista_panel"
  fi
  if [ -n "$DUENO" ]; then
    ip_a_int "$DUENO" >/dev/null || fallar "--dueno-ip debe ser una IPv4"
  fi
  if [ -n "$ZONA" ] && ! zona_valida "$ZONA"; then
    fallar "--zona debe ser UTC o Región/Ciudad (p. ej. America/Guayaquil)"
  fi
  if [ -n "$DESDE_REPO" ]; then
    [ -f "$DESDE_REPO/orquestador/ids_orq.py" ] || fallar "--desde-repo: $DESDE_REPO no es un checkout de $REPO"
    [ -n "$IMAGENES" ] || fallar "--desde-repo exige --imagenes vpn=<ref>,suricata=<ref>,panel=<ref>"
    for c in ${IMAGENES//,/ }; do
      case "$c" in
        vpn=*) IMG_VPN="${c#vpn=}" ;;
        suricata=*) IMG_SUR="${c#suricata=}" ;;
        panel=*) IMG_PANEL="${c#panel=}" ;;
        dns=*) IMG_DNS="${c#dns=}"; [ -n "$IMG_DNS" ] || fallar "--imagenes: referencia dns vacía" ;;
        web=*) IMG_WEB="${c#web=}"; [ -n "$IMG_WEB" ] || fallar "--imagenes: referencia web vacía" ;;
        *) fallar "--imagenes: '$c' no es vpn, suricata, panel, dns ni web" ;;
      esac
    done
    [ -n "$IMG_PANEL" ] || fallar "--imagenes: falta panel=<ref> (el instalador levanta el panel y crea su admin)"
    for c in "$IMG_VPN" "$IMG_SUR" "$IMG_PANEL"; do
      [[ "$c" =~ ^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}$ ]] || fallar "--imagenes: referencia inválida '$c'"
    done
    [ -z "$IMG_DNS" ] || [[ "$IMG_DNS" =~ ^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}$ ]] || fallar "--imagenes: referencia inválida '$IMG_DNS'"
    [ -z "$IMG_WEB" ] || [[ "$IMG_WEB" =~ ^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}$ ]] || fallar "--imagenes: referencia inválida '$IMG_WEB'"
    if [ -z "$VERSION" ]; then
      VERSION="v$(sed -n 's/^ORQ_VERSION = "\(.*\)"$/\1/p' "$DESDE_REPO/orquestador/ids_orq.py")"
    fi
    DEV=true
  else
    [ -z "$IMAGENES" ] || fallar "--imagenes solo vale con --desde-repo (en producción salen de release.json)"
    VERSION="${VERSION:-$VERSION_DEFECTO}"
  fi
  [[ "$VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || fallar "--version debe ser vX.Y.Z (p. ej. v0.1.0)"
}

# ---------------------------------------------------------------------------------------------
# Comprobaciones previas
# ---------------------------------------------------------------------------------------------
hay_puntos() {
  compgen -G "${R}/srv/ids/puntos/p[0-9][0-9][0-9]" >/dev/null
}

comprobar_tun_base() {
  local conf="${R}/etc/ids-maat/ids.conf" actual
  [ -f "$conf" ] || return 0
  actual=$(sed -n 's/^TUN_BASE=//p' "$conf")
  [ -n "$actual" ] || return 0
  if [ "$TUN_BASE_DADO" = 0 ]; then
    TUN_BASE="$actual"
  elif [ "$actual" != "$TUN_BASE" ] && hay_puntos; then
    fallar "--tun-base solo se acepta si todavía no hay puntos (la base actual es $actual)"
  fi
}

# Zona horaria del servidor y del panel: --zona; sin ella, la de ids.conf (una reinstalación la
# conserva, como --tun-base); si no hay ninguna, la de Ecuador. La de ids.conf pudo editarse a
# mano: se valida igual que --zona antes de usarla en una ruta.
elegir_zona() {
  local conf="${R}/etc/ids-maat/ids.conf"
  if [ -z "$ZONA" ] && [ -f "$conf" ]; then
    ZONA=$(sed -n 's/^ZONA_HORARIA=//p' "$conf")
  fi
  ZONA="${ZONA:-$ZONA_DEFECTO}"
  zona_valida "$ZONA" \
    || fallar "zona horaria inválida: '$ZONA' (--zona o ZONA_HORARIA de /etc/ids-maat/ids.conf): debe ser UTC o Región/Ciudad, p. ej. $ZONA_DEFECTO"
}

comprobar_sistema() {
  local os_id os_ver
  [ "$(id -u)" = 0 ] || fallar "ejecútalo como root"
  os_id=$(. "${R}/etc/os-release" && echo "${ID:-}")
  os_ver=$(. "${R}/etc/os-release" && echo "${VERSION_ID:-}")
  [ "$os_id" = debian ] && [ "$os_ver" = 13 ] || fallar "solo Debian 13 (trixie); este es $os_id $os_ver"
  [ "$(dpkg --print-architecture)" = amd64 ] || fallar "solo amd64"
  comprobar_memoria
}

# Admisión del orquestador (INSTANCIA §10.3): host 1024 + panel 1536 (CONTRATO-F2 §6) + un punto
# «reducido» (900 + 192 + 32) + la reserva del suricata -T (900) = 4584 MiB. Por debajo se instala,
# pero no cabe ningún punto: se avisa antes de empezar.
MEM_MIN_UN_PUNTO_MB=4584
comprobar_memoria() {
  local kb
  kb=$(sed -n 's/^MemTotal:[[:space:]]*\([0-9]*\) kB$/\1/p' "${R}/proc/meminfo" 2>/dev/null || true)
  [ -n "$kb" ] || return 0
  if [ $((kb / 1024)) -lt "$MEM_MIN_UN_PUNTO_MB" ]; then
    aviso "memoria: $((kb / 1024)) MiB; con menos de $MEM_MIN_UN_PUNTO_MB MiB no cabe ningún punto (el panel reserva 1536 MiB)"
  fi
  return 0
}

ppid_de() {   # ppid_de <pid> -> PPid según ${R}/proc/<pid>/status
  sed -n 's/^PPid:[[:space:]]*\([0-9][0-9]*\)[[:space:]]*$/\1/p' "${R}/proc/$1/status" 2>/dev/null | head -n1 || true
}

# IP de origen de la sesión SSH. Con «sudo -i» o «su -» se pierde SSH_CONNECTION: se busca en el
# entorno de los procesos padre (/proc/<pid>/environ, subiendo por PPid) y, si no, en «who -m --ips».
ip_sesion_ssh() {
  local pid sc n=0 ip
  if [ -n "${SSH_CONNECTION:-}" ]; then
    echo "${SSH_CONNECTION%% *}"
    return 0
  fi
  pid=$(ppid_de "$$")
  while [[ "$pid" =~ ^[0-9]+$ ]] && [ "$pid" -gt 1 ] && [ "$n" -lt 64 ]; do
    if [ -r "${R}/proc/$pid/environ" ]; then
      sc=$(tr '\0' '\n' < "${R}/proc/$pid/environ" 2>/dev/null | sed -n 's/^SSH_CONNECTION=//p' | head -n1 || true)
      if [ -n "$sc" ]; then
        echo "${sc%% *}"
        return 0
      fi
    fi
    pid=$(ppid_de "$pid")
    n=$((n + 1))
  done
  ip=$(who -m --ips 2>/dev/null | awk 'NF >= 5 {print $NF; exit}' | tr -d '()' || true)
  if [ -n "$ip" ] && { ip_a_int "$ip" >/dev/null || [[ "$ip" =~ ^[0-9A-Fa-f]*:[0-9A-Fa-f]*:[0-9A-Fa-f:.]*$ ]]; }; then
    echo "$ip"
    return 0
  fi
  return 1
}

comprobar_acceso_ssh() {
  local ip
  if ! ip=$(ip_sesion_ssh); then
    if [ "$FORZAR_ACCESO" = 1 ] || [ "$SIN_REVERSION" = 1 ]; then
      aviso "no se pudo averiguar la IP de tu sesión SSH: no se comprueba que esté en --gestion"
      return 0
    fi
    fallar "no se pudo averiguar la IP de tu sesión SSH (sudo -i y su - la pierden): ejecútalo como root en la sesión SSH, o usa --sin-reversion desde la consola del proveedor o --forzar-acceso"
  fi
  # Solo cuenta --gestion: es lo único que el set @gestion de ids_host.nft deja entrar al 22
  # (--dueno-ip solo va al ignoreip de fail2ban).
  if ip_en_lista "$ip" "$GESTION"; then
    return 0
  fi
  if [ "$FORZAR_ACCESO" = 1 ]; then
    aviso "tu IP SSH $ip no está en --gestion: te quedarás fuera al aplicar el firewall (--forzar-acceso)"
    return 0
  fi
  fallar "tu IP SSH $ip no está en --gestion ($GESTION): te quedarías fuera. Añádela o usa --forzar-acceso"
}

# ---------------------------------------------------------------------------------------------
# Pasos
# ---------------------------------------------------------------------------------------------
respaldo() {
  local destino rel=() p
  install -d -m 0700 "${R}/root/backups"
  destino="${R}/root/backups/ids-maat-install-${TS}.tar.gz"
  # Incluye el panel (usuarios, routers.json con las claves API cifradas, exclusiones, registros),
  # el estado del orquestador (orq.db), la PKI y los puntos (auditoría B-05). La clave maestra NO
  # entra: con ella y el tar se descifrarían los secretos; se respalda aparte (OPERACION §3, B-06).
  # La zona horaria del servidor también (zona_host la cambia): /etc/localtime va como enlace.
  for p in etc/ssh/sshd_config etc/ssh/sshd_config.d etc/docker srv/ids/fw etc/fail2ban etc/ids-maat \
           etc/systemd/journald.conf.d etc/localtime etc/timezone srv/ids/panel srv/ids/estado srv/ids/pki \
           srv/ids/puntos; do
    # -L: un enlace se guarda aunque apunte a algo que ya no existe (-e lo sigue)
    { [ -e "${R}/$p" ] || [ -L "${R}/$p" ]; } && rel+=("$p")
  done
  if [ ${#rel[@]} -gt 0 ]; then
    (umask 077; tar -czf "$destino" --exclude=etc/ids-maat/master.key -C "${R:-/}" "${rel[@]}")
  else
    tar -czf "$destino" -T /dev/null
  fi
  chmod 0600 "$destino"
  tar -tzf "$destino" >/dev/null || fallar "el respaldo $destino no se puede leer: no se toca nada"
  if tar -tzf "$destino" | grep -E '(^|/)master\.key$' >/dev/null; then
    fallar "el respaldo $destino lleva la clave maestra: no se toca nada"
  fi
  log "respaldo: $destino (sin la clave maestra: respáldala aparte, OPERACION §3)"
}

paquetes() {
  local pkg
  for pkg in iptables-persistent netfilter-persistent ufw; do
    if dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null | grep 'install ok installed' >/dev/null; then
      fallar "$pkg está instalado: restaura reglas viejas o filtra aparte y pisa a Docker. Quítalo (apt purge $pkg; revisa /etc/iptables/rules.v4) y vuelve a ejecutar"
    fi
  done
  if [ -f "${R}/etc/nftables.conf" ] && systemctl is-enabled nftables.service >/dev/null 2>&1 \
     && grep -Eq '(^|[[:space:]])(accept|drop|reject|dnat|snat|masquerade)([[:space:]]|;|$)' "${R}/etc/nftables.conf"; then
    fallar "nftables.service carga reglas propias de /etc/nftables.conf (empieza por flush ruleset y borraría las de Docker). Pásalas a otra tabla y desactívalo antes"
  fi
  log "paquetes del sistema"
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  # git: el botón «Actualizar» del panel (ids-actualizar) descarga el commit de main con él
  # python3-cryptography: el orquestador guarda cifrada la clave VPN de cada punto (AES-256-GCM con la
  # clave maestra) para que los comandos del MikroTik salgan siempre completos
  apt-get install -y -qq --no-install-recommends nftables fail2ban python3 python3-systemd python3-cryptography \
    openssl logrotate curl ca-certificates systemd-timesyncd tzdata git >/dev/null
  # nftables.service hace «flush ruleset» al parar o recargar: se desactiva y se enmascara SIN pararlo
  systemctl disable nftables.service >/dev/null 2>&1 || true
  systemctl mask nftables.service >/dev/null 2>&1 || true
}

docker_ce() {
  local v mayor
  if command -v docker >/dev/null 2>&1; then
    v=$(docker version --format '{{.Server.Version}}' 2>/dev/null || docker --version | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n1)
    mayor="${v%%.*}"
    [ "$mayor" = "$DOCKER_MAYOR" ] || fallar "hay Docker $v instalado; ids-maat fija la versión mayor $DOCKER_MAYOR y no la cambia sola"
    if ! docker compose version >/dev/null 2>&1; then
      apt-get install -y -qq docker-compose-plugin >/dev/null || fallar "falta docker-compose-plugin"
    fi
    log "Docker $v ya instalado"
    return 0
  fi
  log "Docker CE $DOCKER_MAYOR desde download.docker.com"
  install -d -m 0755 "${R}/etc/apt/keyrings" "${R}/etc/apt/preferences.d"
  descargar "${R}/etc/apt/keyrings/docker.asc" https://download.docker.com/linux/debian/gpg \
    || fallar "no se pudo descargar la clave del repositorio de Docker tras $REINTENTOS intentos"
  chmod a+r "${R}/etc/apt/keyrings/docker.asc"
  echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian trixie stable" \
    > "${R}/etc/apt/sources.list.d/docker.list"
  cat > "${R}/etc/apt/preferences.d/ids-maat-docker" <<EOF
# ids-maat: versión mayor de Docker fijada; cada salto se prueba en el canario
Package: docker-ce docker-ce-cli docker-ce-rootless-extras
Pin: version 5:${DOCKER_MAYOR}.*
Pin-Priority: 1001
EOF
  apt-get update -qq
  apt-get install -y -qq docker-ce docker-ce-cli containerd.io docker-compose-plugin >/dev/null
}

docker_daemon() {
  local dst="${R}/etc/docker/daemon.json" r
  install -d -m 0755 "${R}/etc/docker"
  r=$(python3 - "$dst" "$HOST_DIR/host/docker/daemon.json" <<'PY'
import json, os, sys
dst, src = sys.argv[1], sys.argv[2]
nuevo = json.load(open(src, encoding="utf-8"))
actual = json.load(open(dst, encoding="utf-8")) if os.path.exists(dst) and os.path.getsize(dst) else {}
fusion = dict(actual)
fusion.update(nuevo)
if fusion == actual:
    print("igual")
else:
    with open(dst + ".ids-nuevo", "w", encoding="utf-8") as f:
        json.dump(fusion, f, indent=2)
        f.write("\n")
    print("cambia")
PY
)
  if [ "$r" = cambia ]; then
    mv "${dst}.ids-nuevo" "$dst"
    if [ -n "$(docker ps -q 2>/dev/null)" ]; then
      aviso "daemon.json cambia con contenedores en marcha: se reinicia dockerd (live-restore todavía no estaba activo)"
    fi
    systemctl restart docker
    log "daemon.json actualizado (live-restore, userland-proxy false, bip, pool)"
  fi
  systemctl enable --now docker >/dev/null
  docker info >/dev/null || fallar "dockerd no responde"
  update-alternatives --query iptables 2>/dev/null | grep '^Value: /usr/sbin/iptables-nft$' >/dev/null \
    || fallar "iptables no es iptables-nft (update-alternatives --set iptables /usr/sbin/iptables-nft)"
}

modulos_sysctl_hora() {
  local m
  install -m 0644 "$HOST_DIR/host/modules/ids.conf" "${R}/etc/modules-load.d/ids.conf"
  for m in tun veth nft_ct; do modprobe "$m" 2>/dev/null || aviso "no se pudo cargar el módulo $m"; done
  install -m 0644 "$HOST_DIR/host/sysctl/90-ids.conf" "${R}/etc/sysctl.d/90-ids.conf"
  sysctl -q -p "${R}/etc/sysctl.d/90-ids.conf" >/dev/null || aviso "sysctl 90-ids.conf no se aplicó"
  # journald: ritmo y tamaño (VPN-15). Lo lee al reiniciar; si no se puede, en el próximo arranque.
  install -d -m 0755 "${R}/etc/systemd/journald.conf.d"
  install -m 0644 "$HOST_DIR/host/journald/90-ids.conf" "${R}/etc/systemd/journald.conf.d/90-ids.conf"
  systemctl restart systemd-journald >/dev/null 2>&1 \
    || aviso "systemd-journald no se reinició: journald.conf.d/90-ids.conf vale desde el próximo arranque"
  systemctl enable --now systemd-timesyncd >/dev/null 2>&1 || aviso "systemd-timesyncd no arrancó"
}

# Zona horaria del SERVIDOR (paso 5, la hora): journal, logs, nombres de los rotados de logrotate y
# timers en la hora de ZONA (--zona, la de ids.conf o la de Ecuador). Los contenedores siguen en UTC
# por dentro (TZ=UTC en el compose) y el panel muestra en ZONA_HORARIA. Idempotente: si
# /etc/localtime ya apunta a la zona, no toca nada.
zona_del_host() {   # zona a la que apunta ${R}/etc/localtime, como la lee timedatectl; vacío si no se sabe
  local l
  l=$(readlink "${R}/etc/localtime" 2>/dev/null) || return 0
  case "$l" in
    /usr/share/zoneinfo/*) echo "${l#/usr/share/zoneinfo/}" ;;
    ../usr/share/zoneinfo/*) echo "${l#../usr/share/zoneinfo/}" ;;   # el relativo de timedatectl
  esac
}

zona_host() {
  local z antes
  elegir_zona
  z="$ZONA"
  [ -f "${R}/usr/share/zoneinfo/$z" ] \
    || fallar "la zona horaria $z no existe (falta /usr/share/zoneinfo/$z): revisa --zona (UTC o Región/Ciudad, p. ej. $ZONA_DEFECTO)"
  antes=$(zona_del_host)
  [ "$antes" = "$z" ] && return 0
  # timedatectl (systemd-timedated por D-Bus). Sin D-Bus (contenedor, chroot) o en las pruebas, el
  # mismo enlace a mano: se crea aparte y se renombra encima (atómico: nunca falta /etc/localtime).
  if [ -n "$R" ] || ! timedatectl set-timezone "$z" >/dev/null 2>&1; then
    if ! { ln -sfn "/usr/share/zoneinfo/$z" "${R}/etc/.localtime.ids" \
           && mv -Tf "${R}/etc/.localtime.ids" "${R}/etc/localtime"; }; then
      rm -f "${R}/etc/.localtime.ids"
      aviso "no se pudo poner el servidor en la zona $z (sigue en ${antes:-desconocida}); el panel la usa igual"
      return 0
    fi
  fi
  if [ -f "${R}/etc/timezone" ]; then
    printf '%s\n' "$z" > "${R}/etc/timezone" || aviso "no se pudo actualizar /etc/timezone"
  fi
  # fail2ban toma la zona al arrancar (fechas de su log); ids-orq, cuando arrancar lo reinicia
  systemctl try-restart fail2ban.service >/dev/null 2>&1 || true
  log "zona horaria del servidor: ${antes:-desconocida} -> $z"
}

mkd() {   # mkd <ruta> <modo> [gid]
  install -d -m "$2" "${R}$1"
  chmod "$2" "${R}$1"
  chown "root:${3:-0}" "${R}$1"
}

usuario_y_arbol() {
  local g u
  g=$(getent group ids-panel | cut -d: -f3 || true)
  if [ -z "$g" ]; then
    getent group "$GID_PANEL" >/dev/null && fallar "el gid $GID_PANEL ya lo usa otro grupo"
    groupadd -g "$GID_PANEL" ids-panel
  elif [ "$g" != "$GID_PANEL" ]; then
    fallar "el grupo ids-panel existe con gid $g (se necesita $GID_PANEL)"
  fi
  u=$(getent passwd ids-panel | cut -d: -f3 || true)
  if [ -z "$u" ]; then
    getent passwd "$UID_PANEL" >/dev/null && fallar "el uid $UID_PANEL ya lo usa otro usuario"
    useradd -u "$UID_PANEL" -g "$GID_PANEL" -M -d /nonexistent -s /usr/sbin/nologin ids-panel
  elif [ "$u" != "$UID_PANEL" ]; then
    fallar "el usuario ids-panel existe con uid $u (se necesita $UID_PANEL)"
  fi
  mkd /etc/ids-maat 0750
  mkd /srv/ids 0755
  mkd /srv/ids/estado 0700
  mkd /srv/ids/pki 0700
  mkd /srv/ids/pki/servidores 0700
  mkd /srv/ids/fw 0700
  mkd /srv/ids/puntos 0700
  mkd /srv/ids/datos 0750 "$GID_PANEL"
  mkd /srv/ids/run 0750 "$GID_PANEL"
  mkd /srv/ids/ctl 0700
  mkd /srv/ids/reglas 0755
  mkd /srv/ids/reglas/releases 0755
  mkd /srv/ids/reglas/cache 0755
  mkd /root/ids-maat 0700
  mkd /root/backups 0700
}

escribir_ids_conf() {
  local tmp="${R}/etc/ids-maat/.ids.conf.nuevo"
  elegir_zona     # ZONA_HORARIA siempre: --zona, la que hubiera o la de Ecuador
  cat > "$tmp" <<EOF
VERSION=${VERSION#v}
NOMBRE_DNS=$NOMBRE
TUN_BASE=$TUN_BASE
REDES_GESTION=$GESTION
IPS_PROXY=$PROXY
REDES_PANEL=$PANEL
IGNOREIP_DUENO=$DUENO
PUERTO_PANEL=$PUERTO_PANEL
POOL_DOCKER=$POOL_DOCKER
ZONA_HORARIA=$ZONA
EOF
  # SSL propio: aquí solo se conserva el que hubiera (un dominio NUEVO lo pone `ids-orq tls activar`
  # en ssl_propio(), que antes comprueba que el 80 y el 443 estén libres); --sin-dominio lo quita
  local dom corr
  dom=$(valor_conf DOMINIO_PANEL) corr=$(valor_conf CORREO_ACME)
  if [ "$SIN_DOMINIO" = 0 ] && [ -n "$dom" ]; then
    echo "DOMINIO_PANEL=$dom" >> "$tmp"
    if [ -n "$corr" ]; then echo "CORREO_ACME=$corr" >> "$tmp"; fi
  fi
  chmod 0644 "$tmp"
  mv "$tmp" "${R}/etc/ids-maat/ids.conf"
}

hex32() {
  od -An -tx1 -N32 /dev/urandom | tr -d ' \n'
}

secretos() {
  local d="${R}/etc/ids-maat"
  if [ ! -s "$d/master.key" ]; then
    (umask 077; hex32 > "$d/master.key")
  fi
  # CONTRATO-F2 §10.3: se monta en el panel (/run/secrets/master_key, ro), que corre como 10500
  # sin capacidades y la lee por grupo. Fuera de los respaldos tar: se guarda aparte (OPERACION §3).
  chmod 0440 "$d/master.key"; chown "root:$GID_PANEL" "$d/master.key"
  if [ ! -s "$d/orq_token" ]; then
    (umask 077; hex32 > "$d/orq_token")
  fi
  chmod 0640 "$d/orq_token"; chown "root:$GID_PANEL" "$d/orq_token"
  [ -e "$d/avisos.conf" ] || : > "$d/avisos.conf"
  chmod 0600 "$d/avisos.conf"; chown root:0 "$d/avisos.conf"
}

pki() {
  local p="${R}/srv/ids/pki" t
  if [ ! -s "$p/ca.crt" ] || [ ! -s "$p/ca.key" ]; then
    log "PKI: CA común del VPS (RSA 2048, SHA-256, 20 años, válida desde 2 días antes)"
    # Válida desde 2 días antes, como el certificado de servidor que firma el orquestador (revisión
    # C3): un router con el reloj atrasado rechazaría la CA «aún no válida». `openssl ca -selfsign
    # -startdate` porque `req -x509 -not_before` solo existe desde OpenSSL 3.4 (= ids_orq._crear_ca).
    t=$(mktemp -d "$p/.ca.XXXXXX") || fallar "PKI: sin directorio temporal en $p"
    : > "$t/index.txt"
    openssl rand -hex 16 > "$t/serial"
    printf '%s\n' "[ca]" "default_ca = ids" "[ids]" "dir = $t" "database = \$dir/index.txt" \
      "new_certs_dir = \$dir" "serial = \$dir/serial" "default_md = sha256" "policy = politica" \
      "unique_subject = no" "copy_extensions = none" "email_in_dn = no" "[politica]" \
      "commonName = supplied" > "$t/ca.cnf"
    printf '%s\n' "basicConstraints=critical,CA:TRUE" "keyUsage=critical,keyCertSign,cRLSign" \
      "subjectKeyIdentifier=hash" > "$t/ext"
    if ! openssl req -new -newkey rsa:2048 -sha256 -nodes -keyout "$p/ca.key" -out "$t/ca.csr" \
           -subj "/CN=ids-maat-ca $NOMBRE" >/dev/null 2>&1 \
       || ! openssl ca -batch -selfsign -config "$t/ca.cnf" -keyfile "$p/ca.key" -in "$t/ca.csr" \
           -notext -preserveDN -startdate "$(date -u -d '-2 days' +%Y%m%d%H%M%SZ)" -days 7300 \
           -md sha256 -extfile "$t/ext" -out "$p/ca.crt" >/dev/null 2>&1; then
      rm -rf "$t"
      fallar "PKI: no se pudo crear la CA del VPS"
    fi
    rm -rf "$t"
  fi
  chmod 0600 "$p/ca.key"; chmod 0644 "$p/ca.crt"
  if [ ! -s "$p/dh.pem" ]; then
    openssl genpkey -genparam -algorithm DH -pkeyopt dh_param:ffdhe2048 -out "$p/dh.pem" 2>/dev/null
  fi
  chmod 0644 "$p/dh.pem"
}

# Red inestable (2026-10-19): desde algunas redes GitHub y ghcr.io cortan conexiones al azar (curl 35/56
# «unexpected eof», conexiones que no llegan a abrir o que se quedan colgadas a mitad) mientras el
# resto de internet va bien. Cada descarga se reintenta: curl con --retry-all-errors y un mínimo de
# velocidad (una descarga colgada se corta y se repite); cosign y docker pull, con con_reintentos.
REINTENTOS=10
ESPERA_REINTENTO=5      # s; con_reintentos espera 5, 10, 15… hasta 30 entre intentos

descargar() {   # descargar <destino> <url>
  curl -fsSL --connect-timeout 20 --speed-limit 1024 --speed-time 30 \
    --retry "$REINTENTOS" --retry-delay "$ESPERA_REINTENTO" --retry-all-errors -o "$1" "$2"
}

# con_reintentos <orden…>: la repite hasta REINTENTOS veces si falla; imprime la salida del último
# intento y devuelve su código. Un registro que dice «denied/unauthorized» (paquete privado) no se
# arregla reintentando: se devuelve enseguida para que motivo_registro lo explique.
con_reintentos() {
  local n=1 salida rc espera
  while :; do
    salida=$("$@" 2>&1) && { printf '%s\n' "$salida"; return 0; }
    rc=$?
    if [ "$n" -ge "$REINTENTOS" ] \
       || [[ "${salida,,}" =~ (denied|unauthorized|authentication\ required|forbidden) ]]; then
      printf '%s\n' "$salida"
      return "$rc"
    fi
    espera=$((ESPERA_REINTENTO * n))
    [ "$espera" -le 30 ] || espera=30
    aviso "falló «$1${2:+ $2}» (intento $n de $REINTENTOS, código $rc): se reintenta en $espera s"
    sleep "$espera"
    n=$((n + 1))
  done
}

asegurar_cosign() {
  local bin="${R}/root/ids-maat/bin/cosign-${COSIGN_VERSION}"
  install -d -m 0700 "${R}/root/ids-maat/bin"
  if [ -x "$bin" ] && echo "$COSIGN_SHA256  $bin" | sha256sum -c --status 2>/dev/null; then
    echo "$bin"; return 0
  fi
  descargar "$bin.tmp" "https://github.com/sigstore/cosign/releases/download/${COSIGN_VERSION}/cosign-linux-amd64" \
    || fallar "no se pudo descargar cosign de GitHub tras $REINTENTOS intentos (¿la red corta las conexiones a github.com?)"
  echo "$COSIGN_SHA256  $bin.tmp" | sha256sum -c --status || { rm -f "$bin.tmp"; fallar "sha256 de cosign incorrecto"; }
  chmod 0755 "$bin.tmp"
  mv "$bin.tmp" "$bin"
  echo "$bin"
}

# Por qué falló una descarga o una verificación de imagen. Los paquetes de GHCR nacen privados
# aunque el repo sea público: sin credenciales, el registro contesta «denied»/«unauthorized».
motivo_registro() {   # motivo_registro <ref> <salida de docker pull o de cosign>
  local nombre="${1%%@*}" ultima="" linea
  nombre="${nombre##*/}"
  nombre="${nombre%%:*}"
  if [[ "$1" == ghcr.io/* ]] && [[ "${2,,}" =~ (denied|unauthorized|authentication\ required|forbidden) ]]; then
    echo "el paquete ghcr.io/$OWNER/$nombre es privado (o no existe). Los paquetes de GHCR nacen privados: hazlo público en https://github.com/users/$OWNER/packages/container/$nombre/settings (Danger Zone > Change visibility > Public) y vuelve a ejecutar (docs/ACTUALIZACIONES.md §1)"
    return 0
  fi
  while IFS= read -r linea; do
    [ -n "$linea" ] && ultima="$linea"
  done <<<"$2"
  echo "${ultima:-sin detalle}"
}

obtener_release() {
  local cosign rel base id iss datos v tar_nombre tar_sha destino tmp salida
  if [ -n "$DESDE_REPO" ]; then
    HOST_DIR="$DESDE_REPO"
    aviso "################################################################"
    aviso "#  MODO LABORATORIO: --desde-repo $DESDE_REPO"
    aviso "#  NO se verifican firmas; imagenes.json queda con \"dev\": true"
    aviso "################################################################"
    return 0
  fi
  cosign=$(asegurar_cosign)
  rel="${R}/root/ids-maat/release-${VERSION}"
  install -d -m 0700 "$rel"
  base="https://github.com/${OWNER}/${REPO}/releases/download/${VERSION}"
  log "release $VERSION: descarga y verificación (cosign keyless)"
  descargar "$rel/release.json" "$base/release.json" \
    || fallar "no se pudo descargar release.json de la release $VERSION tras $REINTENTOS intentos ($base)"
  descargar "$rel/release.json.bundle" "$base/release.json.bundle" \
    || fallar "no se pudo descargar release.json.bundle de la release $VERSION tras $REINTENTOS intentos"
  id="^https://github\\.com/${OWNER}/${REPO}/\\.github/workflows/release\\.yml@refs/tags/v[0-9]+\\.[0-9]+\\.[0-9]+\$"
  iss="https://token.actions.githubusercontent.com"
  con_reintentos "$cosign" verify-blob --bundle "$rel/release.json.bundle" --certificate-identity-regexp "$id" \
    --certificate-oidc-issuer "$iss" "$rel/release.json" >/dev/null \
    || fallar "la firma de release.json no es válida"
  datos=$(python3 - "$rel/release.json" <<'PY'
import json, re, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert d.get("v") == 1
for parte in ("vpn", "suricata", "panel"):
    ref = d["imagenes"][parte]
    assert re.fullmatch(r"ghcr\.io/mtandazo35/ids-maat-%s@sha256:[0-9a-f]{64}" % parte, ref), ref
if "dns" in d["imagenes"]:
    ref = d["imagenes"]["dns"]
    assert re.fullmatch(r"ghcr\.io/mtandazo35/ids-maat-dns@sha256:[0-9a-f]{64}", ref), ref
if "web" in d["imagenes"]:
    ref = d["imagenes"]["web"]
    assert re.fullmatch(r"ghcr\.io/mtandazo35/ids-maat-web@sha256:[0-9a-f]{64}", ref), ref
t = d["host_tar"]
assert re.fullmatch(r"ids-maat-host-[0-9.]+\.tar\.gz", t["nombre"]) and re.fullmatch(r"[0-9a-f]{64}", t["sha256"])
print(d["version"], d["imagenes"]["vpn"], d["imagenes"]["suricata"], d["imagenes"]["panel"], d["imagenes"].get("dns", "-"), d["imagenes"].get("web", "-"), t["nombre"],
      t["sha256"])
PY
) || fallar "release.json no tiene el formato esperado"
  read -r v IMG_VPN IMG_SUR IMG_PANEL IMG_DNS IMG_WEB tar_nombre tar_sha <<<"$datos"
  [ "$IMG_DNS" != "-" ] || IMG_DNS=""
  [ "$IMG_WEB" != "-" ] || IMG_WEB=""
  [ "v$v" = "$VERSION" ] || fallar "release.json es de la versión $v, no de $VERSION"
  descargar "$rel/$tar_nombre" "$base/$tar_nombre" \
    || fallar "no se pudo descargar $tar_nombre tras $REINTENTOS intentos"
  echo "$tar_sha  $rel/$tar_nombre" | sha256sum -c --status || fallar "sha256 de $tar_nombre incorrecto"
  for v in "$IMG_VPN" "$IMG_SUR" "$IMG_PANEL" "$IMG_DNS" "$IMG_WEB"; do
    [ -n "$v" ] || continue
    salida=$(con_reintentos "$cosign" verify --certificate-identity-regexp "$id" --certificate-oidc-issuer "$iss" "$v") \
      || fallar "la firma de la imagen $v no se pudo verificar: $(motivo_registro "$v" "$salida")"
  done
  destino="${R}/root/ids-maat/host-${VERSION#v}"
  tmp="${destino}.tmp"
  rm -rf "$tmp"
  install -d -m 0700 "$tmp"
  tar -xzf "$rel/$tar_nombre" -C "$tmp" --no-same-owner
  rm -rf "$destino"
  mv "$tmp" "$destino"
  HOST_DIR="$destino"
  DEV=false
}

instalar_orquestador() {
  local lib="${R}/usr/local/lib/ids-orq" u
  log "orquestador y unidades systemd"
  install -d -m 0755 "$lib" "$lib/plantillas" "${R}/usr/local/bin" "${R}/etc/systemd/system"
  install -m 0755 "$HOST_DIR/orquestador/ids_orq.py" "$lib/ids_orq.py"
  # el de la unidad ids-actualizar.service (botón «Actualizar» del panel, ACTUALIZACIONES §4)
  install -m 0755 "$HOST_DIR/orquestador/ids-actualizar.sh" "$lib/ids-actualizar.sh"
  # respaldo diario (ids-respaldo.timer, QA D-16)
  install -m 0755 "$HOST_DIR/orquestador/ids-respaldo.sh" "$lib/ids-respaldo.sh"
  install -m 0644 "$HOST_DIR"/orquestador/plantillas/*.tmpl "$lib/plantillas/"
  printf '#!/bin/sh\nexec python3 /usr/local/lib/ids-orq/ids_orq.py "$@"\n' > "${R}/usr/local/bin/ids-orq"
  chmod 0755 "${R}/usr/local/bin/ids-orq"
  for u in "$HOST_DIR"/host/systemd/*; do
    install -m 0644 "$u" "${R}/etc/systemd/system/"
  done
  install -m 0644 "$HOST_DIR/host/logrotate/ids-maat.conf" "${R}/etc/ids-maat/logrotate.conf"
  install -d -m 0755 "${R}/var/lib/logrotate"
  systemctl daemon-reload
}

armar_reversion() {
  local ant="${R}/root/ids-maat/acceso-anterior-${TS}" script="${R}/root/ids-maat/revertir-acceso.sh"
  if [ "$GESTION_ABIERTA" = 1 ]; then
    aviso "SSH abierto a cualquier IP (sin --gestion): sin modo seguro, no hay nada que revertir"
    return 0
  fi
  [ "$SIN_REVERSION" = 1 ] && { aviso "sin modo seguro (--sin-reversion)"; return 0; }
  install -d -m 0700 "$ant"
  [ -f "${R}/srv/ids/fw/ids_host.nft" ] && cp -p "${R}/srv/ids/fw/ids_host.nft" "$ant/ids_host.nft"
  cat > "$script" <<EOF
#!/bin/bash
# Generado por install.sh ($TS): vuelve al acceso anterior (firewall del host)
# si nadie confirmó desde una sesión SSH nueva en ${VENTANA_REVERSION} s.
set -u
# Marcador primero: desde aquí ni --confirmar ni el instalador pueden darlo por confirmado.
date -u +%s > /root/ids-maat/acceso-revertido
D="/root/ids-maat/acceso-anterior-${TS}"
if [ -f "\$D/ids_host.nft" ]; then
  cp -p "\$D/ids_host.nft" /srv/ids/fw/ids_host.nft
  nft -f /srv/ids/fw/ids_host.nft
else
  nft delete table inet ids_host 2>/dev/null
  rm -f /srv/ids/fw/ids_host.nft
  systemctl disable ids-host-fw.service 2>/dev/null
fi
logger -t ids-maat "acceso revertido: install.sh no se confirmó a tiempo"
echo "REVERTIDO \$(date -u)"
EOF
  chmod 0700 "$script"
  rm -f "${R}/root/ids-maat/acceso-confirmado" "${R}/root/ids-maat/acceso-revertido"
  systemctl stop "${UNIDAD_REVERSION}.timer" >/dev/null 2>&1 || true
  systemctl reset-failed "${UNIDAD_REVERSION}.service" "${UNIDAD_REVERSION}.timer" >/dev/null 2>&1 || true
  T0_REVERSION=$(date +%s)     # el timer vence en T0 + VENTANA: la espera se mide desde aquí
  systemd-run --quiet --unit "$UNIDAD_REVERSION" --on-active="$VENTANA_REVERSION" /bin/bash /root/ids-maat/revertir-acceso.sh
  log "modo seguro: si no se confirma en $((VENTANA_REVERSION / 60)) min, el acceso vuelve a como estaba"
}

comprobar_puertos_ajenos() {
  # El firewall del IDS descarta todo lo publicado por Docker fuera de @puertos_vpn y del panel, y
  # deja el host con política drop salvo SSH: en un VPS con otros servicios los cortaría.
  # Los del IDS llevan la etiqueta ids-maat.parte (vpn, suricata o panel).
  local contenedores ajenos propios p escuchan=""
  contenedores=$(docker ps --format '{{.Names}}|{{.Label "ids-maat.parte"}}|{{.Ports}}' 2>/dev/null || true)
  ajenos=$(awk -F'|' '$2 == "" && $3 ~ /->/ {print $1 " (" $3 ")"}' <<<"$contenedores")
  if [ -n "$ajenos" ]; then
    fallar "hay contenedores ajenos al IDS con puertos publicados; el firewall del IDS los cortaría (el VPS debe ser dedicado): $ajenos"
  fi
  # lo que publican los contenedores del IDS (VPN de los puntos y panel) no es un servicio del host:
  # en una reinstalación salían 1194 y 5637 como «cerrados» y siguen abiertos
  propios=" $(awk -F'|' '$2 != "" {print $3}' <<<"$contenedores" | grep -oE ':[0-9]+->' | tr -d ':>-' | sort -u | tr '\n' ' ' || true)"
  for p in $(ss -Hltn 2>/dev/null | awk '{print $4}' | grep -Ev '^(127\.|\[::1\]|::1)' | sed 's/.*://' | sort -un); do
    [ "$p" = 22 ] && continue
    case "$propios" in *" $p "*) continue ;; esac
    escuchan="${escuchan:+$escuchan }$p"
  done
  if [ -n "$escuchan" ]; then
    aviso "servicios del host escuchando en TCP $escuchan: el firewall del IDS los cierra (al host solo le deja el 22)"
  fi
}

firewall() {
  comprobar_puertos_ajenos
  log "firewall del host (inet ids_host): SSH $(texto_acceso "$GESTION"), panel $PUERTO_PANEL $(texto_acceso "$(panel_desde)")"
  IDS_RAIZ="${R:-/}" "${R}/usr/local/bin/ids-orq" fw-render --aplicar || fallar "el firewall no pasó nft -c"
  systemctl enable ids-host-fw.service >/dev/null
}

# sshd no se toca (decisión del dueño 2026-10-19: el SSH admite contraseña y clave, como lo tenga
# el cliente). Un /etc/ssh/sshd_config.d/10-ids.conf de una instalación anterior se queda como está.

lineas_ids_vpn() {   # CONTRATO-F1a §5.13. Solo casan las 2 de «ovpn-auth: rechazado» con motivo=formato
                     # o motivo=usuario (un escáner); clave y freno no banean al dueño del usuario (VPN-04)
  cat <<'EOF'
203.0.113.45:51234 TLS Auth Error: Auth Username/Password verification failed for peer
203.0.113.45:51234 TLS Error: TLS handshake failed
203.0.113.45:51234 ovpn-auth: rechazado usuario=vpn3a9f2c motivo=clave
203.0.113.45:51234 ovpn-auth: rechazado usuario=- motivo=freno
203.0.113.45:51234 ovpn-auth: rechazado usuario=- motivo=formato
203.0.113.45:51234 ovpn-auth: rechazado usuario=vpn000000 motivo=usuario
203.0.113.45:51234 ovpn-auth: aceptado usuario=vpn3a9f2c
tzsp-decap: rx=10 tx=10 descartados=0 muy_grandes=0 rechazados_origen=0 ultimo_origen=100.64.3.2
EOF
}

casan() {   # casan <fichero de líneas> <filtro> -> número de líneas que casan
  fail2ban-regex -d '{NONE}' "$1" "$2" 2>/dev/null | sed -n 's/^Lines: .* \([0-9][0-9]*\) matched.*/\1/p' | head -n1
}

render_jaula() {
  sed "s|@@IGNOREIP_DUENO@@|${DUENO}|" "$HOST_DIR/host/fail2ban/jail.d/10-ids.local.tmpl"
}

fail2ban_jaulas() {
  local f2b="${R}/etc/fail2ban" tmp n
  log "fail2ban: jaulas sshd e ids-vpn"
  install -d -m 0755 "$f2b/jail.d" "$f2b/filter.d"
  render_jaula > "$f2b/jail.d/10-ids.local"
  chmod 0644 "$f2b/jail.d/10-ids.local"
  install -m 0644 "$HOST_DIR/host/fail2ban/filter.d/ids-vpn.conf" "$f2b/filter.d/ids-vpn.conf"
  install -m 0644 "$HOST_DIR/host/fail2ban/filter.d/sshd.local.tmpl" "$f2b/filter.d/sshd.local"
  tmp="${R}/root/ids-maat/ids-vpn-lineas.txt"
  lineas_ids_vpn > "$tmp"
  n=$(casan "$tmp" "$f2b/filter.d/ids-vpn.conf")
  rm -f "$tmp"
  [ "$n" = 2 ] || fallar "el filtro ids-vpn casa con ${n:-0} de las líneas del contrato (se esperaban 2: ovpn-auth rechazado con motivo=formato/usuario)"
  systemctl enable fail2ban >/dev/null 2>&1
  systemctl restart fail2ban
  for _ in $(seq 1 15); do
    if fail2ban-client status sshd >/dev/null 2>&1 && fail2ban-client status ids-vpn >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  fallar "fail2ban no levantó las jaulas sshd e ids-vpn (journalctl -u fail2ban)"
}

reversion_armada() {   # el timer de la reversión sigue pendiente (activo y sin vencer)
  systemctl is-active --quiet "${UNIDAD_REVERSION}.timer" 2>/dev/null || return 1
  [ "$(systemctl show -p SubState --value "${UNIDAD_REVERSION}.timer" 2>/dev/null || true)" != elapsed ]
}

reversion_en_marcha() {   # la reversión ya empezó (marcador) o su servicio está corriendo
  [ -e "${R}/root/ids-maat/acceso-revertido" ] && return 0
  case "$(systemctl is-active "${UNIDAD_REVERSION}.service" 2>/dev/null || true)" in
    active|activating|deactivating|reloading) return 0 ;;
  esac
  return 1
}

esperar_confirmacion() {
  local fin
  [ "$SIN_REVERSION" = 1 ] && return 0
  echo
  log "CONFIRMA EL ACCESO: abre una sesión SSH NUEVA desde una red de gestión y ejecuta"
  log "    bash $(readlink -f "$0") --confirmar"
  log "(si no llega en $((VENTANA_REVERSION / 60)) min, el firewall vuelve a como estaba)"
  # El plazo cuenta desde que se armó el timer (T0), no desde ahora: firewall y fail2ban
  # ya gastaron parte de la ventana. Se deja de esperar 10 s antes de que venza.
  fin=$(( ${T0_REVERSION:-$(date +%s)} + VENTANA_REVERSION - 10 ))
  while [ "$(date +%s)" -lt "$fin" ]; do
    if [ -e "${R}/root/ids-maat/acceso-revertido" ]; then
      fallar "el acceso se revirtió (/root/ids-maat/acceso-revertido): ids-maat NO quedó instalado. Revisa --gestion y vuelve a ejecutar"
    fi
    if [ -f "${R}/root/ids-maat/acceso-confirmado" ]; then
      log "acceso confirmado"
      return 0
    fi
    if ! reversion_armada; then
      # --confirmar para el timer justo antes de escribir su marca: se le da un momento
      sleep 2
      if [ -f "${R}/root/ids-maat/acceso-confirmado" ] && [ ! -e "${R}/root/ids-maat/acceso-revertido" ]; then
        log "acceso confirmado"
        return 0
      fi
      fallar "el temporizador de la reversión ya no está activo y nadie confirmó: el acceso puede haberse revertido. Revisa --gestion y vuelve a ejecutar"
    fi
    sleep 2
  done
  fallar "no se confirmó el acceso: se revierte. Revisa --gestion y vuelve a ejecutar"
}

confirmar_acceso() {
  if reversion_en_marcha; then
    fallar "la reversión ya se ejecutó o está en marcha: el acceso vuelve a como estaba. Vuelve a ejecutar el instalador"
  fi
  if ! reversion_armada; then
    fallar "no hay reversión pendiente (${UNIDAD_REVERSION}.timer no está activo): ya venció o no se armó; no se confirma nada"
  fi
  systemctl stop "${UNIDAD_REVERSION}.timer" >/dev/null 2>&1 || true
  # el timer pudo dispararse entre la comprobación y el stop
  if reversion_en_marcha; then
    fallar "la reversión empezó mientras se confirmaba: el acceso vuelve a como estaba. Vuelve a ejecutar el instalador"
  fi
  systemctl reset-failed "${UNIDAD_REVERSION}.service" "${UNIDAD_REVERSION}.timer" >/dev/null 2>&1 || true
  install -d -m 0700 "${R}/root/ids-maat"
  date -u +%s > "${R}/root/ids-maat/acceso-confirmado"
  echo "CONFIRMADO: reversión anulada"
}

imagenes() {
  local f="${R}/etc/ids-maat/imagenes.json" img salida
  {
    printf '{"v": 1, "version": "%s", "dev": %s,\n "imagenes": {"vpn": "%s",\n              "suricata": "%s",\n              "panel": "%s"' \
      "${VERSION#v}" "$DEV" "$IMG_VPN" "$IMG_SUR" "$IMG_PANEL"
    [ -z "$IMG_DNS" ] || printf ',\n              "dns": "%s"' "$IMG_DNS"
    [ -z "$IMG_WEB" ] || printf ',\n              "web": "%s"' "$IMG_WEB"
    printf '}}\n'
  } > "$f.nuevo"
  chmod 0644 "$f.nuevo"
  mv "$f.nuevo" "$f"
  for img in "$IMG_VPN" "$IMG_SUR" "$IMG_PANEL" "$IMG_DNS" "$IMG_WEB"; do
    [ -n "$img" ] || continue
    if [ "$DEV" = true ] && docker image inspect "$img" >/dev/null 2>&1; then
      continue
    fi
    log "docker pull $img"
    salida=$(con_reintentos docker pull -q "$img") || fallar "no se pudo descargar $img: $(motivo_registro "$img" "$salida")"
  done
}

# Redes internas heredadas (10.210.0.0/16): se migran al /24 nuevo con el orquestador ya
# reiniciado (la orden la atiende el demonio, que hasta arrancar() seguía con el código viejo)
migrar_redes() {
  [ -n "$POOL_ANTERIOR" ] && [ "$POOL_ANTERIOR" != "$POOL_DOCKER" ] || return 0
  log "redes Docker: $POOL_ANTERIOR -> $POOL_DOCKER"
  "${R}/usr/local/bin/ids-orq" redes migrar \
    || fallar "falló la migración de redes Docker; el respaldo de cada compose quedó con sufijo .antes-redes"
}

esperar_socket_orq() {
  for _ in $(seq 1 30); do
    [ -S "${R}/run/ids-orq/orq.sock" ] && break
    sleep 1
  done
  [ -S "${R}/run/ids-orq/orq.sock" ] || fallar "ids-orq no abrió su socket (journalctl -u ids-orq)"
}

docker0_actual() { ip -4 -o addr show dev docker0 2>/dev/null | awk '{print $4; exit}'; }
bip_deseado() {
  python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("bip",""))' \
    "${R}/etc/docker/daemon.json" 2>/dev/null
}

# docker0 con el bip de daemon.json. Con live-restore y contenedores en marcha, dockerd restaura
# la red «bridge» de su base y NO aplica un bip nuevo (ni borrando docker0). Hace falta UN reinicio
# de dockerd con live-restore apagado: corta todos los contenedores 1-3 minutos. Después:
# - los contenedores no siempre vuelven solos (unless-stopped), se arrancan uno a uno;
# - primero los que tienen red propia (vpn, panel, web) y luego los que comparten la red de otro
#   (dns y suricata usan network_mode service:vpn y no arrancan si su vpn está parada);
# - ids-orq.service tiene Requires=docker.service: se para con Docker y hay que relanzarlo.
ajustar_docker0() {
  local bip actual dj="${R}/etc/docker/daemon.json" vivos c red i
  bip=$(bip_deseado); actual=$(docker0_actual)
  [ -n "$bip" ] && [ "$actual" != "$bip" ] || return 0
  vivos=$(docker ps -q 2>/dev/null)
  log "docker0: ${actual:-sin dirección} -> $bip (reinicio de dockerd; $(echo "$vivos" | grep -c .) contenedores se cortan 1-3 min)"
  cp -a "$dj" "${dj}.antes-docker0"
  python3 - "$dj" <<'PY' || fallar "no se pudo apagar live-restore en daemon.json"
import json, sys
p = sys.argv[1]; d = json.load(open(p)); d["live-restore"] = False
open(p, "w").write(json.dumps(d, indent=2) + "\n")
PY
  systemctl stop docker.service docker.socket
  ip link del docker0 2>/dev/null || true
  systemctl start docker.socket docker.service
  cp -a "${dj}.antes-docker0" "$dj"
  systemctl reload docker      # live-restore se recarga sin reiniciar
  docker info >/dev/null || fallar "dockerd no responde tras ajustar docker0 (respaldo: ${dj}.antes-docker0)"
  for red in propia compartida; do
    for c in $vivos; do
      case "$(docker inspect -f '{{.HostConfig.NetworkMode}}' "$c" 2>/dev/null)" in
        container:*) [ "$red" = compartida ] || continue ;;
        *) [ "$red" = propia ] || continue ;;
      esac
      [ "$(docker inspect -f '{{.State.Running}}' "$c" 2>/dev/null)" = true ] \
        || docker start "$c" >/dev/null || aviso "no arrancó el contenedor $c"
    done
    [ "$red" = compartida ] || sleep 5
  done
  systemctl start ids-orq.service
  esperar_socket_orq
  for i in $(seq 1 60); do
    [ -z "$(docker ps --format '{{.Status}}' | grep -E 'starting|unhealthy')" ] && break
    sleep 5
  done
  [ "$(docker0_actual)" = "$bip" ] || aviso "docker0 sigue en $(docker0_actual) (esperado $bip)"
  log "docker0 en $(docker0_actual); $(docker ps -q | grep -c .) contenedores en marcha"
}

arrancar() {
  systemctl enable ids-orq.service >/dev/null
  systemctl restart ids-orq.service
  esperar_socket_orq
  migrar_redes
  ajustar_docker0
  log "reglas: primera descarga y validación (unos minutos)"
  "${R}/usr/local/bin/ids-orq" reglas actualizar || fallar "ids-orq reglas actualizar falló"
  systemctl enable --now ids-reglas.timer ids-logrotate.timer ids-respaldo.timer >/dev/null
}

# Núcleo: ids-orq renderiza /srv/ids/core/compose.yml (proyecto ids-core, panel en 10.254.0.2),
# lo levanta y espera a sano. Si no hay usuarios, crea «admin» con un contenedor de un solo uso
# y guarda la clave SOLO en una variable para el resumen. En una reinstalación no la toca.
panel() {
  local salida="" rc=0 linea
  log "panel: núcleo ids-core ($PANEL_IP, $PUERTO_PANEL/tcp $(texto_acceso "$(panel_desde)"))"
  "${R}/usr/local/bin/ids-orq" panel aplicar >/dev/null \
    || fallar "el panel no quedó sano (docker logs ids-core-panel; ids-orq panel aplicar)"
  if [ -n "$IMG_WEB" ]; then
    "${R}/usr/local/bin/ids-orq" web aplicar >/dev/null || fallar "no se pudo aplicar la web"
  fi
  if [ -e "${R}/srv/ids/panel/conf/usuarios.json" ]; then
    PANEL_ESTADO=existente
    log "panel: ya hay usuarios (/srv/ids/panel/conf/usuarios.json): se conserva la clave existente"
    return 0
  fi
  salida=$("${R}/usr/local/bin/ids-orq" panel crear-admin --usuario "$USUARIO_PANEL") || rc=$?
  case "$rc" in
    0)
      while IFS= read -r linea; do
        if [[ "$linea" =~ ^CLAVE=([^[:space:]]+)$ ]]; then CLAVE_PANEL="${BASH_REMATCH[1]}"; break; fi
      done <<<"$salida"
      salida=""
      [ -n "$CLAVE_PANEL" ] || fallar "ids-orq panel crear-admin no devolvió la línea CLAVE=…"
      PANEL_ESTADO=nuevo
      log "panel: usuario $USUARIO_PANEL creado (la clave sale en el resumen, una sola vez)" ;;
    3)
      PANEL_ESTADO=existente
      log "panel: el usuario $USUARIO_PANEL ya existía: se conserva su clave" ;;
    *)
      fallar "ids-orq panel crear-admin falló (código $rc)" ;;
  esac
}

# Al día con main (decisión del dueño 2026-10-27): la release trae las imágenes firmadas, pero main
# suele ir por delante y el panel lo ofrecería enseguida como «Actualización disponible». Si main no
# es la release, se hace aquí lo mismo que el botón «Actualizar» (ids-actualizar.sh: panel y
# orquestador al último commit de main, con respaldo y vuelta atrás; los puntos no se tocan). Con
# --version, --solo-release o en laboratorio se queda en la release. Si falla, la instalación sigue
# buena en la release y se avisa: se repite desde el panel.
al_dia_con_main() {
  local refs main tag script
  if [ "$DEV" = true ] || [ "$VERSION_DADA" = 1 ] || [ "$SOLO_RELEASE" = 1 ]; then
    return 0
  fi
  script="${R}/usr/local/lib/ids-orq/ids-actualizar.sh"
  [ -f "$script" ] || { aviso "sin ids-actualizar.sh: queda en la release $VERSION (actualiza desde el panel)"; return 0; }
  refs=$(con_reintentos git ls-remote "https://github.com/${OWNER}/${REPO}.git" refs/heads/main \
           "refs/tags/${VERSION}" "refs/tags/${VERSION}^{}") || refs=""
  main=$(awk '$2 == "refs/heads/main" {print $1}' <<<"$refs")
  tag=$(awk -v t="refs/tags/${VERSION}^{}" '$2 == t {print $1}' <<<"$refs")
  [ -n "$tag" ] || tag=$(awk -v t="refs/tags/${VERSION}" '$2 == t {print $1}' <<<"$refs")
  if ! [[ "$main" =~ ^[0-9a-f]{40}$ ]]; then
    aviso "no se pudo leer main en GitHub: queda en la release $VERSION (actualiza desde el panel)"
    AL_DIA="release"
    return 0
  fi
  if [ "$main" = "$tag" ]; then
    log "main = release $VERSION: nada que poner al día"
    AL_DIA="release"
    return 0
  fi
  log "al día con main (${main:0:7}): panel y orquestador, como «Actualizar» (construye el panel: unos minutos)"
  if bash "$script" "$main" install.sh >>"${LOG_INSTALL:-/dev/null}" 2>&1; then
    log "panel y orquestador en main ${main:0:7}"
    AL_DIA="main-${main:0:7}"
  else
    aviso "no se pudo poner al día con main (detalle en /root/ids-maat/actualizar/*.log): queda en la release $VERSION; repítelo desde el panel («Actualizar»)"
    AL_DIA="release"
  fi
}

ip_publica() {   # IP de origen de la ruta por defecto (sin enviar nada); vacío si no hay
  ip -4 route get 192.0.2.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' || true
}

sin_proxy_https() {   # sin un proxy de --proxy (el que pone el HTTPS) ni SSL propio, el panel solo se ve en HTTP plano
  if tls_activo; then return 1; fi
  [ -z "$PROXY" ] || [ "$PROXY" = "$ABIERTO" ]
}

tls_activo() {   # SSL propio: dominio en ids.conf y certificado instalado en la web
  [ -n "$(valor_conf DOMINIO_PANEL)" ] && [ -s "${R}/srv/ids/tls/cert.pem" ]
}

# SSL propio (--dominio): `ids-orq tls activar` pone el dominio, certbot, el firewall y la web, y saca el
# certificado. Si falla (el DNS aún no apunta aquí, el 80 ocupado…) no para la instalación: el panel
# sigue en HTTP y se reintenta con `ids-orq tls activar`. Sin --dominio, renueva el que hubiera.
ssl_propio() {
  local dom
  if [ "$SIN_DOMINIO" = 1 ]; then
    if [ -s "${R}/srv/ids/tls/cert.pem" ]; then
      "${R}/usr/local/bin/ids-orq" tls desactivar >/dev/null || aviso "ids-orq tls desactivar falló"
    fi
    return 0
  fi
  dom="${DOMINIO:-$(valor_conf DOMINIO_PANEL)}"
  [ -n "$dom" ] || return 0
  [ -n "$CORREO" ] || CORREO=$(valor_conf CORREO_ACME)
  log "SSL propio: https://$dom/ (Let's Encrypt)"
  if [ -n "$DOMINIO" ]; then
    "${R}/usr/local/bin/ids-orq" tls activar "$DOMINIO" ${CORREO:+--correo "$CORREO"} \
      || aviso "SSL propio sin terminar: el panel sigue en HTTP. Cuando $DOMINIO apunte a este VPS: ids-orq tls activar $DOMINIO"
  else
    "${R}/usr/local/bin/ids-orq" tls emitir \
      || aviso "no se pudo renovar el certificado de $dom (ids-orq tls emitir; ids-orq tls estado)"
  fi
}

resumen_texto() {   # resumen_texto <clave tal como se muestra>
  local ip nota=""
  ip=$(ip_publica)
  ip="${ip%%$'\n'*}"
  case "$NOMBRE_AUTO" in
    1) nota="   (la IP pública: sin --nombre)" ;;
    2) nota="   (la IP pública del NAT; la del VPS es $IP_LOCAL: sin --nombre)" ;;
    3) nota="   (la IP privada: sin --nombre y sin IP pública; solo la alcanzan los MikroTik de la misma red)" ;;
  esac
  echo
  echo "==> ids-maat $VERSION instalado$([ "$DEV" = true ] && echo ' (LABORATORIO, sin firmas)')"
  case "$AL_DIA" in
    main-*) echo "  panel y orquestador ${AL_DIA}   (al día con main: nada pendiente en «Actualizar»)" ;;
  esac
  echo "  nombre DNS        $NOMBRE$nota"
  if [ "$NOMBRE_AUTO" = 2 ]; then
    echo "                    el NAT tiene que pasar a $IP_LOCAL los puertos 1194+N-1/tcp (VPN) y $PUERTO_PANEL/tcp (panel)"
  fi
  echo "  base de túneles   $TUN_BASE.N.0/24"
  echo "  SSH (22/tcp)      $(texto_acceso "$GESTION")"
  echo "  OpenVPN           1194+N-1/tcp, uno por punto, con freno de conexiones nuevas"
  if [ "$GESTION_ABIERTA" = 1 ]; then
    echo "  modo seguro       no (SSH abierto: no hay nada que revertir)"
  elif [ "$SIN_REVERSION" = 1 ]; then
    echo "  modo seguro       no (--sin-reversion)"
  else
    echo "  modo seguro       acceso confirmado; al cambiar --gestion, --panel o --proxy se vuelve a pedir"
    echo "                    (bash /root/ids-maat-install.sh --confirmar desde una sesión SSH NUEVA)"
  fi
  echo "  respaldo          /root/backups/ids-maat-install-${TS}.tar.gz"
  echo
  echo "PANEL"
  [ "$ip" = "$NOMBRE" ] && ip=""
  if tls_activo; then
    echo "  URL               https://$(valor_conf DOMINIO_PANEL)/   (certificado de Let's Encrypt; se renueva solo)"
    echo "                    también https://$NOMBRE:$PUERTO_PANEL (el certificado solo vale para el dominio)"
  else
    echo "  URL               http://$NOMBRE:$PUERTO_PANEL${ip:+   (o http://$ip:$PUERTO_PANEL)}"
  fi
  if [ "$PROXY_ABIERTO" = 1 ]; then
    echo "                    abierto a cualquier IP (sin --panel ni --proxy)"
  else
    if [ -n "$PANEL" ]; then
      echo "                    se abre desde las redes de --panel: $PANEL"
      [ -n "$PROXY" ] && echo "                    y desde el proxy de --proxy: $PROXY"
    else
      echo "                    solo se abre desde las IP de --proxy: $PROXY"
    fi
    echo "                    sin proxy, desde gestión: ssh -L $PUERTO_PANEL:$PANEL_IP:5637 root@$NOMBRE"
    echo "                    y en el navegador http://localhost:$PUERTO_PANEL"
  fi
  if [ -n "$PROXY" ] && [ "$PROXY" != "$ABIERTO" ]; then
    echo "  proxy de confianza $PROXY   (el panel solo se fía de las X-Forwarded-* que vienen de ahí)"
  else
    echo "  proxy de confianza ninguno   (el panel no hace caso de ninguna cabecera X-Forwarded-*)"
  fi
  # F2/F3 del escaneo: el panel solo habla HTTP; el HTTPS lo pone un proxy de fuera. No se cierra
  # nada (el acceso lo decide el cliente): se dice claro para que lo decida sabiendo
  if tls_activo; then
    echo "  cifrado           HTTPS propio (Let's Encrypt); ids-orq tls estado muestra la caducidad"
  elif sin_proxy_https; then
    echo "  cifrado           NINGUNO: HTTP plano (la clave y la sesión viajan en claro por la red)"
  else
    echo "  cifrado           HTTPS por el proxy de --proxy; quien entre directo o por túnel, HTTP"
  fi
  echo "  usuario           $USUARIO_PANEL"
  if [ "$PANEL_ESTADO" = nuevo ]; then
    echo "  clave             $1"
    echo "                    se muestra UNA sola vez: no se guarda en claro en ningún fichero ni log"
  else
    echo "  clave             se conserva la existente (reinstalación)"
  fi
  echo "  restablecer       ids-orq panel restablecer $USUARIO_PANEL   (imprime CLAVE=<nueva>)"
  if [ "$GESTION_ABIERTA" = 1 ] || [ "$PROXY_ABIERTO" = 1 ]; then
    echo
    echo "AVISO: acceso ABIERTO ($([ "$GESTION_ABIERTA" = 1 ] && echo 'SSH')$([ "$GESTION_ABIERTA$PROXY_ABIERTO" = 11 ] && echo ' y ')$([ "$PROXY_ABIERTO" = 1 ] && echo 'panel') desde cualquier IP; fail2ban activo). Para cerrarlo:"
    echo "  bash /root/ids-maat-install.sh --gestion <redes de gestión> --panel <redes que abren el panel>"
  fi
  if sin_proxy_https; then
    echo
    echo "AVISO: el panel va SIN CIFRAR (HTTP). Para HTTPS: --dominio <nombre DNS> (certificado propio de"
    echo "  Let's Encrypt) o un proxy inverso delante con su certificado"
    echo "  (NPM, Caddy…) que reenvíe a http://$NOMBRE:$PUERTO_PANEL y vuelve a ejecutar el instalador con"
    echo "  --proxy <IP del proxy>; o entra solo por un túnel SSH. Ejemplo: docs/OPERACION.md, sección 4.2"
  fi
  echo
  echo "Siguiente paso:  entra al panel, o desde SSH: ids-orq punto crear --nombre norte --redes 10.0.0.0/24"
}

resumen() {
  resumen_texto "$CLAVE_PANEL"
  if [ -n "$LOG_INSTALL" ]; then
    resumen_texto "$([ -n "$CLAVE_PANEL" ] && echo '******** (enmascarada; solo se mostró en pantalla)')" \
      >> "$LOG_INSTALL" 2>/dev/null || true
    echo "log del instalador: $LOG_INSTALL (sin la clave)"
  fi
  CLAVE_PANEL=""
}

principal() {
  parsear_args "$@"
  if [ "$CONFIRMAR" = 1 ]; then
    confirmar_acceso
    return 0
  fi
  validar_args
  if [ "$SOLO_VALIDAR" = 1 ]; then
    comprobar_tun_base
    elegir_zona
    echo "argumentos válidos: nombre=$NOMBRE gestion=$GESTION proxy=$PROXY panel=$PANEL tun-base=$TUN_BASE zona=$ZONA version=$VERSION${DOMINIO:+ dominio=$DOMINIO}"
    return 0
  fi
  comprobar_sistema
  comprobar_tun_base
  elegir_zona
  comprobar_acceso_ssh
  TS=$(date -u +%Y%m%dT%H%M%SZ)
  install -d -m 0700 "${R}/root/ids-maat"
  LOG_INSTALL="${R}/root/ids-maat/install-${TS}.log"
  (umask 077; : > "$LOG_INSTALL")
  registrar "install.sh $VERSION: nombre=$NOMBRE gestion=$GESTION proxy=$PROXY panel=$PANEL tun-base=$TUN_BASE zona=$ZONA"
  respaldo                   # 2
  paquetes                   # 3
  zona_host                  # 5 (adelantado: recién instalado tzdata; fuera del modo seguro y antes de
                             #    arrancar, que reinicia ids-orq ya con la zona)
  obtener_release            # 11 (adelantado: host/ y el orquestador salen de la release verificada)
  docker_ce                  # 4
  docker_daemon              # 4
  modulos_sysctl_hora        # 5
  usuario_y_arbol            # 6
  POOL_ANTERIOR=$(valor_conf POOL_DOCKER)   # para migrar las redes en arrancar()
  escribir_ids_conf          # 6
  secretos                   # 6
  pki                        # 7
  instalar_orquestador       # 11
  armar_reversion            # modo seguro
  firewall                   # 8
  fail2ban_jaulas            # 10
  esperar_confirmacion       # modo seguro
  imagenes                   # 11
  arrancar                   # 12
  panel                      # F1b: núcleo ids-core y primer admin
  ssl_propio                 # --dominio: HTTPS con Let's Encrypt (o renovar el que ya hubiera)
  al_dia_con_main            # panel y orquestador al último commit de main (como «Actualizar»)
  resumen                   # 13 (URL, usuario y clave del panel)
}

if [ "${IDS_INSTALL_SOLO_FUNCIONES:-0}" != 1 ]; then
  principal "$@"
fi
