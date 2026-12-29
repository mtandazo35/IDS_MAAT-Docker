#!/bin/bash
# Pruebas de install.sh SIN instalar nada (CONTRATO-F1a §8.2): bash -n, validación de argumentos y
# trozos ejecutables con las órdenes del sistema simuladas bajo un IDS_RAIZ temporal.
set -u
cd "$(dirname "$0")/.." || exit 1
CHECKOUT="$PWD"
FALLOS=0
ok()  { echo "  ok   $*"; }
mal() { echo "  MAL  $*"; FALLOS=$((FALLOS + 1)); }
esperar() {   # esperar <rc esperado> <descripción> <orden…>
  local esp="$1" desc="$2" rc
  shift 2
  "$@" >"$T/salida" 2>&1
  rc=$?
  if [ "$rc" = "$esp" ]; then ok "$desc"; else mal "$desc (rc=$rc, se esperaba $esp)"; sed 's/^/        /' "$T/salida"; fi
}

T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
WINDOWS=0
case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) WINDOWS=1 ;; esac
# Git Bash: «ln -s» copia el destino (y falla si no existe). Con winsymlinks:sys crea enlaces que
# readlink, mv y tar de MSYS tratan como tales, sin permisos de administrador (/etc/localtime).
if [ "$WINDOWS" = 1 ]; then export MSYS="${MSYS:+$MSYS }winsymlinks:sys"; fi
PY=""
for c in python3 python "py -3"; do
  # shellcheck disable=SC2086
  if $c -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' >/dev/null 2>&1; then PY="$c"; break; fi
done

echo "== install.sh: sintaxis"
if bash -n install.sh; then ok "bash -n install.sh"; else mal "bash -n install.sh"; fi

echo "== install.sh: argumentos (--solo-validar)"
V=(--version v0.1.0 --nombre ids.empresa.example --gestion "192.0.2.0/25,198.51.100.0/26")
export IDS_RAIZ="$T/vacio"
mkdir -p "$IDS_RAIZ"
esperar 0 "argumentos del ejemplo del contrato"            bash install.sh --solo-validar "${V[@]}"
esperar 0 "con --tun-base 198.18 y --dueno-ip"             bash install.sh --solo-validar "${V[@]}" --tun-base 198.18 --dueno-ip 203.0.113.20
esperar 0 "formato --opcion=valor"                         bash install.sh --solo-validar --version=v0.1.0 --nombre=ids.empresa.example --gestion=192.0.2.0/25 --panel=203.0.113.50
esperar 0 "SSL propio: --dominio y --correo"               bash install.sh --solo-validar "${V[@]}" --dominio IDS.example.net --correo noc@example.net
esperar 0 "SSL propio: --sin-dominio"                      bash install.sh --solo-validar "${V[@]}" --sin-dominio
esperar 1 "--dominio sin punto"                            bash install.sh --solo-validar "${V[@]}" --dominio sinpunto
esperar 1 "--dominio con «;»"                              bash install.sh --solo-validar "${V[@]}" --dominio "a.example.net;x"
esperar 1 "--dominio y --sin-dominio a la vez"             bash install.sh --solo-validar "${V[@]}" --dominio ids.example.net --sin-dominio
esperar 1 "--correo no válido"                             bash install.sh --solo-validar "${V[@]}" --dominio ids.example.net --correo noc
esperar 0 "--help"                                         bash install.sh --help
if grep -q "zona horaria del servidor" "$T/salida" && grep -q "ni hace flush ruleset" "$T/salida" \
   && ! grep -q "pipefail" "$T/salida"; then
  ok "--help: la cabecera entera, con --zona del servidor"
else
  mal "--help: la cabecera sale cortada, de más o sin --zona del servidor"; sed 's/^/        /' "$T/salida"
fi
esperar 0 "sin --gestion: SSH abierto"                     bash install.sh --solo-validar --version v0.1.0 --nombre ids.empresa.example
esperar 0 "sin --panel: panel abierto"                     bash install.sh --solo-validar --version v0.1.0 --nombre ids.empresa.example --gestion 192.0.2.0/25
esperar 0 "sin opciones salvo --nombre: todo abierto"      bash install.sh --solo-validar --nombre ids.empresa.example
if grep -qF "gestion=0.0.0.0/0 panel=0.0.0.0/0" "$T/salida" && grep -qF "zona=America/Guayaquil version=v" "$T/salida"; then
  ok "sin opciones: abierto, Ecuador y la release del instalador"
else
  mal "sin opciones: no sale abierto, en Ecuador y con la release del instalador"; sed 's/^/        /' "$T/salida"
fi
esperar 1 "gestión más ancha que /16"                      bash install.sh --solo-validar "${V[@]}" --gestion 10.0.0.0/8
esperar 0 "gestión 0.0.0.0/0 = abierto"                    bash install.sh --solo-validar "${V[@]}" --gestion 0.0.0.0/0
esperar 0 "--panel con una /25 y una /26"                  bash install.sh --solo-validar "${V[@]}" --panel 198.51.100.0/25,192.0.2.128/26
if grep -qF "panel=198.51.100.0/25,192.0.2.128/26" "$T/salida"; then
  ok "--panel: redes del panel"
else
  mal "--panel: no salen las redes"; sed 's/^/        /' "$T/salida"
fi
esperar 1 "--panel más ancha que /16"                      bash install.sh --solo-validar "${V[@]}" --panel 10.0.0.0/8
esperar 1 "--panel con dos redes que se solapan"           bash install.sh --solo-validar "${V[@]}" --panel 198.51.100.0/25,198.51.100.64/26
esperar 1 "--proxy eliminado" bash install.sh --solo-validar "${V[@]}" --proxy 203.0.113.50
if grep -qF -- "--proxy ya no existe: el panel no va detrás de un proxy; para abrirlo a una red usa --panel" "$T/salida"; then
  ok "--proxy: mensaje de eliminación"
else
  mal "--proxy: falta el mensaje de eliminación"
fi
esperar 1 "--proxy=valor eliminado" bash install.sh --solo-validar "${V[@]}" --proxy=203.0.113.50
if grep -qF -- "--proxy ya no existe: el panel no va detrás de un proxy; para abrirlo a una red usa --panel" "$T/salida"; then
  ok "--proxy=valor: mensaje de eliminación"
else
  mal "--proxy=valor: falta el mensaje de eliminación"
fi
esperar 1 "gestión 0.0.0.0/1 (ancha, no abierta)"          bash install.sh --solo-validar "${V[@]}" --gestion 0.0.0.0/1
esperar 1 "gestión solapa con la base 100.64"              bash install.sh --solo-validar "${V[@]}" --gestion 100.64.5.0/24
esperar 1 "gestión solapa con la base 198.18"              bash install.sh --solo-validar "${V[@]}" --gestion 198.18.0.0/24 --tun-base 198.18
esperar 0 "198.18 en gestión vale con base 100.64"         bash install.sh --solo-validar "${V[@]}" --gestion 198.18.0.0/24
esperar 1 "gestión solapa con el pool de Docker"           bash install.sh --solo-validar "${V[@]}" --gestion 10.254.0.0/24
esperar 0 "gestión fuera del pool de Docker"               bash install.sh --solo-validar "${V[@]}" --gestion 10.254.1.0/24
esperar 1 "dos redes de gestión que se solapan"            bash install.sh --solo-validar "${V[@]}" --gestion 192.0.2.0/25,192.0.2.64/26
esperar 1 "gestión con octeto > 255"                       bash install.sh --solo-validar "${V[@]}" --gestion 192.0.300.0/24
esperar 1 "tun-base inválida"                              bash install.sh --solo-validar "${V[@]}" --tun-base 10.0
esperar 1 "nombre con espacio"                             bash install.sh --solo-validar "${V[@]}" --nombre "ids empresa"
esperar 1 "nombre sin dominio"                             bash install.sh --solo-validar "${V[@]}" --nombre ids
esperar 1 "versión sin v"                                  bash install.sh --solo-validar "${V[@]}" --version 0.1.0
esperar 1 "dueño inválido"                                 bash install.sh --solo-validar "${V[@]}" --dueno-ip 203.0.113
esperar 1 "--imagenes sin --desde-repo"                    bash install.sh --solo-validar "${V[@]}" --imagenes vpn=a,suricata=b
esperar 1 "opción desconocida"                             bash install.sh --solo-validar "${V[@]}" --nada
esperar 1 "opción sin valor"                               bash install.sh --solo-validar "${V[@]}" --panel
LAB=(--nombre ids.empresa.example --gestion 192.0.2.0/25 --desde-repo "$CHECKOUT")
IMGS_CI="vpn=ids-maat-vpn:ci,suricata=ids-maat-suricata:ci,panel=ids-maat-panel:ci,dns=ids-maat-dns:ci"
esperar 0 "laboratorio --desde-repo (versión del repo)"    bash install.sh --solo-validar "${LAB[@]}" --imagenes "$IMGS_CI"
esperar 0 "laboratorio: panel= en cualquier orden"         bash install.sh --solo-validar "${LAB[@]}" --imagenes dns=ids-maat-dns:ci,panel=ids-maat-panel:ci,vpn=ids-maat-vpn:ci,suricata=ids-maat-suricata:ci
esperar 0 "laboratorio sin dns=: sigue"                    bash install.sh --solo-validar "${LAB[@]}" --imagenes vpn=a,suricata=b,panel=c
esperar 1 "laboratorio con dns vacío"                      bash install.sh --solo-validar "${LAB[@]}" --imagenes vpn=a,suricata=b,panel=c,dns=
esperar 1 "laboratorio con dns peligroso"                  bash install.sh --solo-validar "${LAB[@]}" --imagenes 'vpn=a,suricata=b,panel=c,dns=--privileged'
esperar 0 "laboratorio con web"                            bash install.sh --solo-validar "${LAB[@]}" --imagenes vpn=a,suricata=b,panel=c,web=ids-maat-web:ci
esperar 1 "laboratorio con web vacío"                      bash install.sh --solo-validar "${LAB[@]}" --imagenes vpn=a,suricata=b,panel=c,web=
esperar 1 "laboratorio con web peligroso"                  bash install.sh --solo-validar "${LAB[@]}" --imagenes 'vpn=a,suricata=b,panel=c,web=--privileged'
esperar 1 "laboratorio sin panel=: no sigue"               bash install.sh --solo-validar "${LAB[@]}" --imagenes vpn=ids-maat-vpn:ci,suricata=ids-maat-suricata:ci,dns=ids-maat-dns:ci
esperar 1 "--imagenes con una parte desconocida"           bash install.sh --solo-validar "${LAB[@]}" --imagenes "$IMGS_CI,otra=x"
esperar 1 "--desde-repo sin --imagenes"                    bash install.sh --solo-validar "${LAB[@]}"
esperar 1 "--desde-repo que no es el repo"                 bash install.sh --solo-validar --nombre ids.empresa.example --gestion 192.0.2.0/25 --desde-repo "$T" --imagenes vpn=a,suricata=b,panel=c
esperar 1 "--imagenes con referencia peligrosa"            bash install.sh --solo-validar "${LAB[@]}" --imagenes 'vpn=-v /:/x,suricata=b,panel=c'
esperar 1 "--imagenes con panel peligroso"                 bash install.sh --solo-validar "${LAB[@]}" --imagenes 'vpn=a,suricata=b,panel=--privileged'
esperar 0 "--zona Región/Ciudad"                           bash install.sh --solo-validar "${V[@]}" --zona America/Guayaquil
esperar 1 "--zona inválida"                                bash install.sh --solo-validar "${V[@]}" --zona 'America/Guayaquil;x'
esperar 1 "--zona con una ruta: no es una zona"            bash install.sh --solo-validar "${V[@]}" --zona ../../etc/passwd
esperar 0 "--zona UTC"                                     bash install.sh --solo-validar "${V[@]}" --zona UTC
if grep -q " zona=UTC " "$T/salida"; then ok "--solo-validar dice la zona (UTC)"; else mal "--solo-validar dice la zona (UTC)"; sed 's/^/        /' "$T/salida"; fi
esperar 0 "sin --zona ni ids.conf"                         bash install.sh --solo-validar "${V[@]}"
if grep -q " zona=America/Guayaquil " "$T/salida"; then ok "sin --zona: la de Ecuador"; else mal "sin --zona: la de Ecuador"; sed 's/^/        /' "$T/salida"; fi

# ---------------------------------------------------------------------------------------------
# Trozos del instalador con órdenes simuladas. Cada prueba corre en un subshell que carga las
# funciones de install.sh (sin ejecutar principal) y devuelve 0 si todo está bien.
# ---------------------------------------------------------------------------------------------
en_instalador() {
  (
    export IDS_RAIZ="$T/raiz"
    rm -rf "$IDS_RAIZ"
    mkdir -p "$IDS_RAIZ"
    IDS_INSTALL_SOLO_FUNCIONES=1
    # shellcheck disable=SC1091
    . ./install.sh
    set +e
    LLAMADAS="$T/llamadas"
    : > "$LLAMADAS"
    # órdenes del sistema simuladas: nunca se ejecuta nada real
    chown() { echo "chown $*" >> "$LLAMADAS"; }
    systemctl() { echo "systemctl $*" >> "$LLAMADAS"; return 0; }
    systemd-run() { echo "systemd-run $*" >> "$LLAMADAS"; }
    groupadd() { echo "groupadd $*" >> "$LLAMADAS"; }
    useradd() { echo "useradd $*" >> "$LLAMADAS"; }
    getent() { return 2; }
    apt-get() { echo "apt-get $*" >> "$LLAMADAS"; }
    timedatectl() { echo "timedatectl $*" >> "$LLAMADAS"; return 1; }
    # shellcheck disable=SC2086
    python3() { command $PY "$@"; }
    "$@"
  )
}

p_pki_ca_retrofechada() {
  # revisión 2026-10-15, C3: la CA vale desde 2 días antes, como el certificado de servidor (un
  # router con el reloj atrasado la rechazaba «aún no válida»). Con openssl real; sin él, nada.
  command -v openssl >/dev/null 2>&1 || return 0
  NOMBRE=ids.empresa.example
  mkdir -p "$R/srv/ids/pki"
  pki >/dev/null || return 1
  local ca="$R/srv/ids/pki/ca.crt" ahora
  ahora=$(date +%s)
  openssl verify -attime $((ahora - 86400)) -CAfile "$ca" "$ca" >/dev/null 2>&1 || return 2
  openssl verify -attime $((ahora - 3 * 86400)) -CAfile "$ca" "$ca" >/dev/null 2>&1 && return 3
  openssl x509 -in "$ca" -noout -text | grep -q "CA:TRUE" || return 4
  openssl x509 -in "$ca" -noout -subject | grep -q "ids-maat-ca ids.empresa.example" || return 5
  find "$R/srv/ids/pki" -maxdepth 1 -name '.ca.*' | grep -q . && return 6     # sin restos
  [ -s "$R/srv/ids/pki/dh.pem" ] || return 7
  local antes; antes=$(cat "$ca")
  pki >/dev/null || return 8
  [ "$(cat "$ca")" = "$antes" ] || return 9                                     # no se regenera
  return 0
}

p_helpers() {
  [ "$(cidr_norm 192.0.2.77/25)" = 192.0.2.0/25 ] || return 1
  [ "$(cidr_norm 203.0.113.50)" = 203.0.113.50 ] || return 1
  [ "$(cidr_norm 010.001.002.003/32)" = 10.1.2.3 ] || return 1      # sin octal
  solapan 10.0.0.0/8 10.254.0.0/24 || return 1
  solapan 192.0.2.0/25 192.0.2.128/25 && return 1
  ip_en_lista 198.51.100.7 192.0.2.0/25,198.51.100.0/26 || return 1
  ip_en_lista 198.51.100.70 192.0.2.0/25,198.51.100.0/26 && return 1
  ip_en_lista 2001:db8::1 192.0.2.0/25 && return 1
  cidr_rango 192.0.2.4/33 >/dev/null && return 1
  return 0
}

p_arbol_conf_secretos() {
  parsear_args "${V[@]}" --dueno-ip 203.0.113.20 && validar_args || return 1
  usuario_y_arbol || return 1
  grep -q "groupadd -g 10500 ids-panel" "$LLAMADAS" || return 2
  grep -q "useradd -u 10500 -g 10500 -M -d /nonexistent -s /usr/sbin/nologin ids-panel" "$LLAMADAS" || return 3
  for d in etc/ids-maat srv/ids/estado srv/ids/pki/servidores srv/ids/fw srv/ids/puntos srv/ids/datos srv/ids/run \
           srv/ids/ctl srv/ids/reglas/releases srv/ids/reglas/cache root/ids-maat root/backups; do
    [ -d "$IDS_RAIZ/$d" ] || { echo "falta $d"; return 4; }
  done
  grep -q "chown root:10500 $IDS_RAIZ/srv/ids/run" "$LLAMADAS" || return 5
  if [ "$WINDOWS" = 0 ]; then
    [ "$(stat -c %a "$IDS_RAIZ/srv/ids/estado")" = 700 ] || return 6
    [ "$(stat -c %a "$IDS_RAIZ/srv/ids/datos")" = 750 ] || return 6
  fi
  escribir_ids_conf || return 7
  cat > "$T/ids.conf.esperado" <<'EOF'
VERSION=0.1.0
NOMBRE_DNS=ids.empresa.example
TUN_BASE=100.64
REDES_GESTION=192.0.2.0/25,198.51.100.0/26
REDES_PANEL=0.0.0.0/0
IGNOREIP_DUENO=203.0.113.20
PUERTO_PANEL=5637
POOL_DOCKER=10.254.0.0/24
ZONA_HORARIA=America/Guayaquil
CANAL=estable
EOF
  diff "$T/ids.conf.esperado" "$IDS_RAIZ/etc/ids-maat/ids.conf" || return 8
  secretos || return 9
  grep -Eq '^[0-9a-f]{64}$' "$IDS_RAIZ/etc/ids-maat/master.key" || return 10
  grep -Eq '^[0-9a-f]{64}$' "$IDS_RAIZ/etc/ids-maat/orq_token" || return 10
  [ "$(cat "$IDS_RAIZ/etc/ids-maat/master.key")" != "$(cat "$IDS_RAIZ/etc/ids-maat/orq_token")" ] || return 11
  local antes
  antes=$(cat "$IDS_RAIZ/etc/ids-maat/orq_token")
  secretos || return 12
  [ "$(cat "$IDS_RAIZ/etc/ids-maat/orq_token")" = "$antes" ] || { echo "el token cambió al repetir"; return 13; }
  grep -q "chown root:10500 $IDS_RAIZ/etc/ids-maat/orq_token" "$LLAMADAS" || return 14
  # CONTRATO-F2 §10.3: la clave maestra la lee el panel (10500) por grupo, nadie más
  grep -q "chown root:10500 $IDS_RAIZ/etc/ids-maat/master.key" "$LLAMADAS" || return 16
  if [ "$WINDOWS" = 0 ]; then [ "$(stat -c %a "$IDS_RAIZ/etc/ids-maat/master.key")" = 440 ] || return 17; fi
  [ -f "$IDS_RAIZ/etc/ids-maat/avisos.conf" ] || return 15
  return 0
}

p_zona_en_ids_conf() {   # ZONA_HORARIA siempre: --zona; sin ella, la que hubiera; si no, Ecuador
  local conf="$IDS_RAIZ/etc/ids-maat/ids.conf"
  mkdir -p "$IDS_RAIZ/etc/ids-maat"
  parsear_args "${V[@]}" && validar_args && escribir_ids_conf || return 1      # primera vez, sin --zona
  grep -qx "ZONA_HORARIA=America/Guayaquil" "$conf" || { cat "$conf"; return 2; }
  ZONA=""
  parsear_args "${V[@]}" --zona America/Lima && validar_args && escribir_ids_conf || return 3
  grep -qx "ZONA_HORARIA=America/Lima" "$conf" || { cat "$conf"; return 4; }
  ZONA=""
  parsear_args "${V[@]}" && validar_args && escribir_ids_conf || return 5      # reinstalación sin --zona
  grep -qx "ZONA_HORARIA=America/Lima" "$conf" || { cat "$conf"; return 6; }
  [ "$(grep -c '^ZONA_HORARIA=' "$conf")" = 1 ] || return 7
  ZONA=""
  echo "VERSION=0.1.0" > "$conf"                                                # ids.conf sin ZONA_HORARIA
  parsear_args "${V[@]}" && validar_args && escribir_ids_conf || return 8
  grep -qx "ZONA_HORARIA=America/Guayaquil" "$conf" || { cat "$conf"; return 9; }
  ZONA=""
  echo "ZONA_HORARIA=../../etc/passwd" > "$conf"                                # editada a mano y mala
  ( parsear_args "${V[@]}" && validar_args && escribir_ids_conf ) >/dev/null 2>&1 && return 10
  grep -qx "ZONA_HORARIA=../../etc/passwd" "$conf" || return 11                 # no sigue ni la pisa
  return 0
}

zoneinfo_falso() {   # zoneinfo_falso <zona>…: ficheros de zona (falsos) bajo ${IDS_RAIZ}/usr/share/zoneinfo
  local z
  for z in "$@"; do
    mkdir -p "$(dirname "$IDS_RAIZ/usr/share/zoneinfo/$z")"
    echo "TZif falso $z" > "$IDS_RAIZ/usr/share/zoneinfo/$z"
  done
}

p_zona_host() {   # zona del SERVIDOR: enlace atómico, /etc/timezone, idempotente, zona inexistente, UTC
  local lt="$IDS_RAIZ/etc/localtime" tz="$IDS_RAIZ/etc/timezone"
  zoneinfo_falso America/Guayaquil America/Lima UTC
  mkdir -p "$IDS_RAIZ/etc/ids-maat"
  ln -s /usr/share/zoneinfo/Etc/UTC "$lt" || return 1                 # como viene la imagen de Debian
  echo Etc/UTC > "$tz"
  # sin --zona ni ids.conf: la de Ecuador; en pruebas, el enlace a mano (nunca timedatectl)
  zona_host > "$T/zona" 2>&1 || { cat "$T/zona"; return 2; }
  [ "$(readlink "$lt")" = /usr/share/zoneinfo/America/Guayaquil ] || { echo "localtime -> $(readlink "$lt")"; return 3; }
  [ "$(cat "$tz")" = America/Guayaquil ] || return 4
  if [ -e "$IDS_RAIZ/etc/.localtime.ids" ] || [ -L "$IDS_RAIZ/etc/.localtime.ids" ]; then return 5; fi
  grep -qF "zona horaria del servidor: Etc/UTC -> America/Guayaquil" "$T/zona" || { cat "$T/zona"; return 6; }
  grep -qx "systemctl try-restart fail2ban.service" "$LLAMADAS" || { cat "$LLAMADAS"; return 7; }
  grep -q "^timedatectl" "$LLAMADAS" && return 8
  # segunda pasada: no toca nada (ni enlace, ni /etc/timezone, ni fail2ban) ni dice nada
  ln() { echo "ln $*" >> "$LLAMADAS"; command ln "$@"; }
  mv() { echo "mv $*" >> "$LLAMADAS"; command mv "$@"; }
  : > "$LLAMADAS"
  zona_host > "$T/zona" 2>&1 || { cat "$T/zona"; return 9; }
  [ -s "$LLAMADAS" ] && { cat "$LLAMADAS"; return 10; }
  [ -s "$T/zona" ] && { cat "$T/zona"; return 11; }
  # el enlace relativo que deja timedatectl también es «ya está»
  command ln -sfn ../usr/share/zoneinfo/America/Guayaquil "$lt"
  zona_host > "$T/zona" 2>&1 || { cat "$T/zona"; return 12; }
  [ -s "$LLAMADAS" ] && { cat "$LLAMADAS"; return 13; }
  # una zona que no existe: falla con su nombre y sin tocar nada
  ZONA=America/Atlantida
  ( zona_host ) > "$T/zona" 2>&1 && return 14
  grep -qF "America/Atlantida no existe" "$T/zona" || { cat "$T/zona"; return 15; }
  [ "$(readlink "$lt")" = ../usr/share/zoneinfo/America/Guayaquil ] || return 16
  [ "$(cat "$tz")" = America/Guayaquil ] || return 17
  [ -s "$LLAMADAS" ] && { cat "$LLAMADAS"; return 18; }
  # sin --zona, la de ids.conf (reinstalación); sin /etc/timezone, no se crea
  ZONA=""
  echo "ZONA_HORARIA=America/Lima" > "$IDS_RAIZ/etc/ids-maat/ids.conf"
  rm -f "$tz"
  zona_host > "$T/zona" 2>&1 || { cat "$T/zona"; return 19; }
  [ "$(readlink "$lt")" = /usr/share/zoneinfo/America/Lima ] || { echo "localtime -> $(readlink "$lt")"; return 20; }
  [ -e "$tz" ] && return 21
  # --zona UTC: el servidor en UTC (/usr/share/zoneinfo/UTC)
  ZONA=""
  parsear_args "${V[@]}" --zona UTC && validar_args || return 22
  echo America/Lima > "$tz"
  zona_host > "$T/zona" 2>&1 || { cat "$T/zona"; return 23; }
  [ "$(readlink "$lt")" = /usr/share/zoneinfo/UTC ] || { echo "localtime -> $(readlink "$lt")"; return 24; }
  [ "$(cat "$tz")" = UTC ] || return 25
  grep -qF "zona horaria del servidor: America/Lima -> UTC" "$T/zona" || { cat "$T/zona"; return 26; }
  return 0
}

p_tun_base_con_puntos() {
  mkdir -p "$IDS_RAIZ/etc/ids-maat" "$IDS_RAIZ/srv/ids/puntos/p001"
  echo "TUN_BASE=198.18" > "$IDS_RAIZ/etc/ids-maat/ids.conf"
  parsear_args "${V[@]}" && validar_args && comprobar_tun_base || return 1
  [ "$TUN_BASE" = 198.18 ] || return 2                      # sin --tun-base se conserva la actual
  TUN_BASE=100.64 TUN_BASE_DADO=1
  comprobar_tun_base                                       # con puntos: fallar (sale del subshell con 1)
  return 0
}

p_respaldo() {
  mkdir -p "$IDS_RAIZ/etc/ssh/sshd_config.d" "$IDS_RAIZ/etc/docker" "$IDS_RAIZ/srv/ids/fw"
  echo "Port 22" > "$IDS_RAIZ/etc/ssh/sshd_config"
  echo "{}" > "$IDS_RAIZ/etc/docker/daemon.json"
  echo "table inet ids_host" > "$IDS_RAIZ/srv/ids/fw/ids_host.nft"
  # B-05/B-06: el panel y el estado del orquestador entran; la clave maestra no
  mkdir -p "$IDS_RAIZ/etc/ids-maat" "$IDS_RAIZ/srv/ids/panel/conf" "$IDS_RAIZ/srv/ids/estado"
  echo "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" > "$IDS_RAIZ/etc/ids-maat/master.key"
  echo "VERSION=0.1.0" > "$IDS_RAIZ/etc/ids-maat/ids.conf"
  echo '{"p001": {"PASS": "enc1:x"}}' > "$IDS_RAIZ/srv/ids/panel/conf/routers.json"
  echo "db" > "$IDS_RAIZ/srv/ids/estado/orq.db"
  # la zona del servidor (zona_host la cambia): el enlace entra como enlace, aunque esté colgado
  ln -s /usr/share/zoneinfo/America/Atlantida "$IDS_RAIZ/etc/localtime" || return 5
  echo America/Atlantida > "$IDS_RAIZ/etc/timezone"
  TS=20261010T081500Z
  respaldo || return 1
  local f="$IDS_RAIZ/root/backups/ids-maat-install-$TS.tar.gz" lista
  lista=$(tar -tzf "$f") || return 2
  for e in etc/ssh/sshd_config etc/docker/daemon.json srv/ids/fw/ids_host.nft etc/ids-maat/ids.conf \
           srv/ids/panel/conf/routers.json srv/ids/estado/orq.db etc/localtime etc/timezone; do
    grep -qx "$e" <<<"$lista" || { echo "falta $e en el respaldo"; return 3; }
  done
  if grep -E '(^|/)master\.key$' <<<"$lista" >/dev/null; then echo "la clave maestra está en el respaldo"; return 4; fi
  lista=$(tar -tvzf "$f") || return 2                      # sin tubería: pipefail y grep -q
  grep -q "etc/localtime -> /usr/share/zoneinfo/America/Atlantida$" <<<"$lista" \
    || { echo "etc/localtime no va como enlace"; echo "$lista"; return 6; }
  return 0
}

p_reversion_y_confirmar() {
  mkdir -p "$IDS_RAIZ/srv/ids/fw" "$IDS_RAIZ/root/ids-maat" "$IDS_RAIZ/etc/ssh/sshd_config.d"
  echo "anterior" > "$IDS_RAIZ/srv/ids/fw/ids_host.nft"
  # el 10-ids.conf de una instalación anterior no se respalda ni se revierte: sshd no es del IDS
  echo "PasswordAuthentication no" > "$IDS_RAIZ/etc/ssh/sshd_config.d/10-ids.conf"
  TS=20261010T081500Z
  armar_reversion || return 1
  [ "$(cat "$IDS_RAIZ/root/ids-maat/acceso-anterior-$TS/ids_host.nft")" = anterior ] || return 2
  [ -e "$IDS_RAIZ/root/ids-maat/acceso-anterior-$TS/10-ids.conf" ] && return 12
  grep -qE 'sshd|10-ids\.conf|reload ssh' "$IDS_RAIZ/root/ids-maat/revertir-acceso.sh" && return 13
  [ "$(cat "$IDS_RAIZ/etc/ssh/sshd_config.d/10-ids.conf")" = "PasswordAuthentication no" ] || return 14
  bash -n "$IDS_RAIZ/root/ids-maat/revertir-acceso.sh" || return 3
  grep -q 'D="/root/ids-maat/acceso-anterior-20261010T081500Z"' "$IDS_RAIZ/root/ids-maat/revertir-acceso.sh" || return 4
  grep -q "systemd-run --quiet --unit ids-maat-revertir-acceso --on-active=300 /bin/bash /root/ids-maat/revertir-acceso.sh" \
    "$LLAMADAS" || return 5
  grep -q "flush ruleset" "$IDS_RAIZ/root/ids-maat/revertir-acceso.sh" && return 6
  [ -f "$IDS_RAIZ/root/ids-maat/acceso-confirmado" ] && return 7
  confirmar_acceso >/dev/null || return 8
  [ -f "$IDS_RAIZ/root/ids-maat/acceso-confirmado" ] || return 9
  grep -q "systemctl stop ids-maat-revertir-acceso.timer" "$LLAMADAS" || return 10
  VENTANA_REVERSION=12
  esperar_confirmacion >/dev/null || return 11             # ya confirmado: vuelve enseguida
  return 0
}

# Reloj simulado que avanza 5 s por llamada a «date +%s» (se llama dentro de $(…): estado en fichero)
reloj_simulado() {   # reloj_simulado <segundos iniciales>
  echo "$1" > "$T/reloj"
  : > "$T/suenos"
  sleep() { echo x >> "$T/suenos"; }
  date() {
    if [ "${1:-}" = +%s ]; then
      local n
      n=$(( $(cat "$T/reloj") + 5 ))
      echo "$n" > "$T/reloj"
      echo "$n"
    else
      command date "$@"
    fi
  }
}

suenos() { wc -l < "$T/suenos" | tr -d ' '; }

p_revertir_escribe_marcador_primero() {
  mkdir -p "$IDS_RAIZ/root/ids-maat"
  TS=20261010T081500Z
  armar_reversion >/dev/null || return 1
  local s="$IDS_RAIZ/root/ids-maat/revertir-acceso.sh" l_marca l_nft
  l_marca=$(grep -n 'date -u +%s > /root/ids-maat/acceso-revertido' "$s" | head -n1 | cut -d: -f1)
  l_nft=$(grep -n 'nft ' "$s" | head -n1 | cut -d: -f1)
  [ -n "$l_marca" ] || return 2
  [ "$l_marca" -lt "$l_nft" ] || return 3                    # antes de tocar nada
  : > "$IDS_RAIZ/root/ids-maat/acceso-revertido"
  armar_reversion >/dev/null || return 4                     # rearmar borra el marcador viejo
  [ -e "$IDS_RAIZ/root/ids-maat/acceso-revertido" ] && return 5
  return 0
}

p_confirmar_tras_revertir_falla() {   # el marcador de la reversión existe: --confirmar no confirma
  mkdir -p "$IDS_RAIZ/root/ids-maat"
  TS=20261010T081500Z
  armar_reversion >/dev/null || return 1
  date -u +%s > "$IDS_RAIZ/root/ids-maat/acceso-revertido"
  ( confirmar_acceso ) >"$T/conf" 2>&1 && { cat "$T/conf"; return 2; }
  grep -q CONFIRMADO "$T/conf" && return 3
  [ -f "$IDS_RAIZ/root/ids-maat/acceso-confirmado" ] && return 4
  return 0
}

p_confirmar_sin_timer_falla() {   # el timer ya no está activo (venció): --confirmar no confirma
  mkdir -p "$IDS_RAIZ/root/ids-maat"
  systemctl() {
    echo "systemctl $*" >> "$LLAMADAS"
    case "$*" in *"is-active --quiet ids-maat-revertir-acceso.timer"*) return 3 ;; esac
    return 0
  }
  ( confirmar_acceso ) >/dev/null 2>&1 && return 1
  [ -f "$IDS_RAIZ/root/ids-maat/acceso-confirmado" ] && return 2
  # vencido pero todavía «active (elapsed)»: tampoco
  systemctl() {
    echo "systemctl $*" >> "$LLAMADAS"
    case "$*" in *"show -p SubState --value ids-maat-revertir-acceso.timer"*) echo elapsed ;; esac
    return 0
  }
  ( confirmar_acceso ) >/dev/null 2>&1 && return 3
  [ -f "$IDS_RAIZ/root/ids-maat/acceso-confirmado" ] && return 4
  return 0
}

p_confirmar_carrera_con_el_timer() {   # el timer dispara entre la comprobación y el stop
  mkdir -p "$IDS_RAIZ/root/ids-maat"
  rm -f "$T/parado"
  systemctl() {
    echo "systemctl $*" >> "$LLAMADAS"
    case "$*" in
      "stop ids-maat-revertir-acceso.timer") : > "$T/parado" ;;
      "is-active ids-maat-revertir-acceso.service") [ -e "$T/parado" ] && echo activating; return 3 ;;
    esac
    return 0
  }
  ( confirmar_acceso ) >/dev/null 2>&1 && return 1
  [ -f "$IDS_RAIZ/root/ids-maat/acceso-confirmado" ] && return 2
  return 0
}

p_esperar_revertido_aunque_confirmado() {   # confirmado tarde: la reversión ya corrió
  mkdir -p "$IDS_RAIZ/root/ids-maat"
  TS=20261010T081500Z
  armar_reversion >/dev/null || return 1
  date -u +%s > "$IDS_RAIZ/root/ids-maat/acceso-confirmado"
  date -u +%s > "$IDS_RAIZ/root/ids-maat/acceso-revertido"
  ( esperar_confirmacion ) >/dev/null 2>&1 && return 2
  return 0
}

p_esperar_cuenta_desde_t0() {   # firewall+sshd+fail2ban tardan 280 s: quedan 10 s, no 290
  mkdir -p "$IDS_RAIZ/root/ids-maat"
  TS=20261010T081500Z
  reloj_simulado 995
  armar_reversion >/dev/null || return 1                     # T0 = 1000
  [ "$T0_REVERSION" = 1000 ] || { echo "T0=$T0_REVERSION"; return 2; }
  echo 1275 > "$T/reloj"                                     # ahora = 1280
  ( esperar_confirmacion ) >/dev/null 2>&1 && return 3
  [ "$(suenos)" -le 3 ] || { echo "esperó $(suenos) vueltas más allá de T0+290"; return 4; }
  return 0
}

p_esperar_timer_inactivo_falla_ya() {   # nadie confirmó y el timer ya no está: no esperar a ciegas
  mkdir -p "$IDS_RAIZ/root/ids-maat"
  TS=20261010T081500Z
  reloj_simulado 1000
  armar_reversion >/dev/null || return 1
  systemctl() {
    echo "systemctl $*" >> "$LLAMADAS"
    case "$*" in *"is-active --quiet ids-maat-revertir-acceso.timer"*) return 3 ;; esac
    return 0
  }
  ( esperar_confirmacion ) >"$T/esp" 2>&1 && return 2
  [ "$(suenos)" -le 2 ] || { echo "esperó $(suenos) vueltas con el timer parado"; return 3; }
  return 0
}

p_principal_revertido_no_dice_instalado() {
  # Todo simulado salvo el modo seguro: la reversión se dispara durante fail2ban (lento) y el
  # dueño confirma tarde. El instalador debe fallar y no decir «instalado».
  local paso
  for paso in comprobar_sistema comprobar_tun_base comprobar_acceso_ssh respaldo paquetes zona_host \
              obtener_release docker_ce docker_daemon modulos_sysctl_hora usuario_y_arbol escribir_ids_conf \
              secretos pki instalar_orquestador firewall imagenes arrancar panel; do
    eval "$paso() { :; }"
  done
  readlink() { echo /root/ids-maat-install.sh; }
  mkdir -p "$IDS_RAIZ/root/ids-maat"
  fail2ban_jaulas() {
    date -u +%s > "$IDS_RAIZ/root/ids-maat/acceso-revertido"
    date -u +%s > "$IDS_RAIZ/root/ids-maat/acceso-confirmado"
  }
  ( principal "${V[@]}" ) >"$T/principal" 2>&1 && { cat "$T/principal"; return 1; }
  grep -q "ids-maat v0.1.0 instalado" "$T/principal" && { cat "$T/principal"; return 2; }
  grep -q "se revirtió" "$T/principal" || { cat "$T/principal"; return 3; }
  return 0
}

p_sin_confirmacion_falla() {
  VENTANA_REVERSION=11
  sleep() { :; }
  echo 1000 > "$T/reloj"
  date() {   # reloj simulado que avanza 5 s por llamada (se llama dentro de $(…): estado en fichero)
    if [ "${1:-}" = +%s ]; then
      local n
      n=$(( $(cat "$T/reloj") + 5 ))
      echo "$n" > "$T/reloj"
      echo "$n"
    else
      command date "$@"
    fi
  }
  esperar_confirmacion
  return 0
}

p_acceso_abierto() {   # sin --gestion ni --panel en una instalación nueva: abierto y sin modo seguro
  parsear_args --nombre ids.empresa.example && validar_args || return 1
  [ "$GESTION:$PANEL" = "0.0.0.0/0:0.0.0.0/0" ] || { echo "$GESTION:$PANEL"; return 2; }
  [ "$GESTION_ABIERTA$PANEL_ABIERTO$SIN_REVERSION" = 111 ] || return 3
  [ "$VERSION" = "$VERSION_DEFECTO" ] || return 4
  mkdir -p "$IDS_RAIZ/etc/ids-maat"
  escribir_ids_conf || return 5
  grep -qx "REDES_GESTION=0.0.0.0/0" "$IDS_RAIZ/etc/ids-maat/ids.conf" || return 6
  grep -qx "REDES_PANEL=0.0.0.0/0" "$IDS_RAIZ/etc/ids-maat/ids.conf" || return 7
  grep -qx "ZONA_HORARIA=America/Guayaquil" "$IDS_RAIZ/etc/ids-maat/ids.conf" || return 8
  [ "$(texto_acceso "$GESTION")" = "abierto a cualquier IP" ] || return 9
  [ "$(texto_acceso 192.0.2.0/25)" = "solo desde 192.0.2.0/25" ] || return 10
  return 0
}

p_reinstalacion_conserva_acceso_y_nombre() {   # sin opciones no reabre lo cerrado ni cambia el nombre
  mkdir -p "$IDS_RAIZ/etc/ids-maat"
  printf 'NOMBRE_DNS=ids.empresa.example\nREDES_GESTION=192.0.2.0/25\nIPS_PROXY=203.0.113.50\n' \
    > "$IDS_RAIZ/etc/ids-maat/ids.conf"
  ip() { echo "192.0.2.1 via 203.0.113.1 dev eth0 src 203.0.113.10 uid 0"; }
  parsear_args && validar_args || return 1
  [ "$NOMBRE:$GESTION:$PANEL" = "ids.empresa.example:192.0.2.0/25:203.0.113.50" ] || { echo "$NOMBRE:$GESTION:$PANEL"; return 2; }
  [ "$GESTION_ABIERTA$PANEL_ABIERTO$SIN_REVERSION$NOMBRE_AUTO" = 0000 ] || return 3
  # cerrar una instalación abierta: --gestion nueva, con modo seguro
  printf 'NOMBRE_DNS=203.0.113.10\nREDES_GESTION=0.0.0.0/0\nIPS_PROXY=0.0.0.0/0\n' > "$IDS_RAIZ/etc/ids-maat/ids.conf"
  GESTION_ABIERTA=0 PANEL_ABIERTO=0 SIN_REVERSION=0 NOMBRE="" GESTION="" PANEL=""
  parsear_args --gestion 198.51.100.0/26 && validar_args || return 4
  [ "$GESTION:$PANEL:$SIN_REVERSION:$PANEL_ABIERTO" = "198.51.100.0/26:0.0.0.0/0:0:1" ] || { echo "$GESTION:$PANEL:$SIN_REVERSION"; return 5; }
  return 0
}

p_nombre_por_defecto_ip_publica() {   # sin --nombre: la IP pública; detrás de NAT la del NAT o la privada
  ip() { echo "192.0.2.1 via 203.0.113.1 dev eth0 src 203.0.113.10 uid 0"; }
  curl() { echo "curl $*" >> "$LLAMADAS"; echo 198.51.100.7; }
  parsear_args && validar_args || return 1
  [ "$NOMBRE:$NOMBRE_AUTO" = "203.0.113.10:1" ] || { echo "$NOMBRE"; return 2; }
  grep -q '^curl' "$LLAMADAS" && return 3                                 # con IP pública no pregunta fuera
  # detrás de NAT: la IP pública que devuelve internet, con aviso; no se para
  ip() { echo "192.0.2.1 via 10.0.0.1 dev eth0 src 10.0.0.5 uid 0"; }
  NOMBRE="" NOMBRE_AUTO=0 IP_LOCAL=""
  { parsear_args && validar_args; } > "$T/nat" 2>&1 || { cat "$T/nat"; return 4; }
  [ "$NOMBRE:$NOMBRE_AUTO:$IP_LOCAL" = "198.51.100.7:2:10.0.0.5" ] || { echo "$NOMBRE:$NOMBRE_AUTO:$IP_LOCAL"; return 5; }
  grep -qF "detrás de NAT" "$T/nat" && grep -qF -- "--nombre 10.0.0.5" "$T/nat" || { cat "$T/nat"; return 6; }
  grep -q '^curl -4 ' "$LLAMADAS" || return 7
  resumen_texto x > "$T/resumen" 2>&1
  grep -qF "el NAT tiene que pasar a 10.0.0.5" "$T/resumen" || { cat "$T/resumen"; return 8; }
  # internet no contesta, o contesta algo que no es una IP pública: se queda la privada, con aviso
  for respuesta in "" "10.9.9.9" "<html>error</html>"; do
    curl() { echo "$respuesta"; [ -n "$respuesta" ] || return 7; }
    NOMBRE="" NOMBRE_AUTO=0 IP_LOCAL=""
    { parsear_args && validar_args; } > "$T/nat" 2>&1 || { cat "$T/nat"; return 9; }
    [ "$NOMBRE:$NOMBRE_AUTO" = "10.0.0.5:3" ] || { echo "$respuesta -> $NOMBRE:$NOMBRE_AUTO"; return 10; }
    grep -qF "misma red" "$T/nat" || { cat "$T/nat"; return 11; }
  done
  resumen_texto x > "$T/resumen" 2>&1
  grep -qF "la IP privada" "$T/resumen" || { cat "$T/resumen"; return 12; }
  ip() { return 1; }                                                      # sin ruta
  NOMBRE=""
  ( parsear_args && validar_args ) >/dev/null 2>&1 && return 13
  return 0
}

p_version_del_instalador_es_la_de_la_release() {   # VERSION_DEFECTO = ORQ_VERSION = README; one-liner de main
  local orq readme cab
  orq="v$(sed -n 's/^ORQ_VERSION = "\(.*\)"$/\1/p' orquestador/ids_orq.py)"
  [ "$VERSION_DEFECTO" = "$orq" ] || { echo "VERSION_DEFECTO=$VERSION_DEFECTO ORQ_VERSION=$orq"; return 1; }
  # las instalaciones nuevas salen de main (2026-10-19): ni el README ni la cabecera fijan una etiqueta
  readme=$(grep -o 'IDS_MAAT-Docker/[A-Za-z0-9.]*/install.sh' README.md | sort -u)
  [ "$readme" = "IDS_MAAT-Docker/main/install.sh" ] || { echo "README: $readme"; return 2; }
  cab=$(sed -n '2,10p' install.sh | grep -o 'IDS_MAAT-Docker/[A-Za-z0-9.]*/install.sh')
  [ "$cab" = "IDS_MAAT-Docker/main/install.sh" ] || { echo "cabecera: $cab"; return 3; }
  grep -qF "versión publicada \`$orq\`" README.md || { echo "README sin «versión publicada \`$orq\`»"; return 4; }
  return 0
}

# al_dia_con_main: git ls-remote simulado (main y la etiqueta) y un ids-actualizar.sh falso que
# apunta con qué commit lo llamaron y sale con ACT_RC
SHA_MAIN=1111111111111111111111111111111111111111
SHA_TAG=2222222222222222222222222222222222222222
al_dia_preparar() {   # $1 = commit de main que da GitHub
  local lib="$IDS_RAIZ/usr/local/lib/ids-orq"
  mkdir -p "$lib"
  printf '#!/bin/bash\necho "$*" >> "%s/actualizar"\nexit ${ACT_RC:-0}\n' "$T" > "$lib/ids-actualizar.sh"
  : > "$T/actualizar"
  GIT_MAIN="$1"
  git() {
    [ "$1" = ls-remote ] || return 1
    printf '%s\trefs/heads/main\n%s\trefs/tags/v0.1.0\n%s\trefs/tags/v0.1.0^{}\n' \
      "$GIT_MAIN" 3333333333333333333333333333333333333333 "$SHA_TAG"
  }
  VERSION=v0.1.0 DEV=false VERSION_DADA=0 SOLO_RELEASE=0 AL_DIA="" LOG_INSTALL="$T/log_install" CANAL=pruebas
}

p_al_dia_solo_en_el_canal_de_pruebas() {   # issue #34: sin --canal pruebas no se instala nada sin firma
  local c
  for c in "" estable canario; do
    al_dia_preparar "$SHA_MAIN"
    CANAL="$c"
    al_dia_con_main || return 1
    [ -s "$T/actualizar" ] && { cat "$T/actualizar"; return 2; }
    [ "$AL_DIA" = release ] || return 3
  done
  parsear_args --canal canario && [ "$(canal_actual)" = canario ] || return 4
  CANAL=""
  mkdir -p "$IDS_RAIZ/etc/ids-maat"
  echo "CANAL=pruebas" > "$IDS_RAIZ/etc/ids-maat/ids.conf"
  [ "$(canal_actual)" = pruebas ] || return 5      # una reinstalación conserva el que había
  return 0
}

p_al_dia_main_por_delante() {   # sin --version y main por delante: se actualiza a main
  al_dia_preparar "$SHA_MAIN"
  al_dia_con_main > "$T/salida_al_dia" 2>&1 || return 1
  [ "$(cat "$T/actualizar")" = "$SHA_MAIN install.sh" ] || { cat "$T/actualizar"; return 2; }
  [ "$AL_DIA" = main-1111111 ] || return 3
  ip() { echo "192.0.2.1 via 203.0.113.1 dev eth0 src 203.0.113.10 uid 0"; }
  parsear_args "${V[@]}" && validar_args || return 5
  orq_falso
  TS=20261011T120000Z PANEL_ESTADO=existente
  resumen_texto "" > "$T/resumen" 2>&1
  grep -qF "panel y orquestador main-1111111" "$T/resumen" || { cat "$T/resumen"; return 4; }
  return 0
}

p_al_dia_main_es_la_release() {   # main = commit de la etiqueta (anotada): nada que hacer
  al_dia_preparar "$SHA_TAG"
  al_dia_con_main > /dev/null 2>&1 || return 1
  [ -s "$T/actualizar" ] && return 2
  [ "$AL_DIA" = release ] || return 3
  return 0
}

p_al_dia_no_con_version_ni_solo_release_ni_lab() {
  al_dia_preparar "$SHA_MAIN"
  VERSION_DADA=1 al_dia_con_main || return 1
  VERSION_DADA=0 SOLO_RELEASE=1 al_dia_con_main || return 2
  SOLO_RELEASE=0 DEV=true al_dia_con_main || return 3
  [ -s "$T/actualizar" ] && { cat "$T/actualizar"; return 4; }
  parsear_args --solo-release && [ "$SOLO_RELEASE" = 1 ] || return 5
  parsear_args --version v0.1.0 && [ "$VERSION_DADA" = 1 ] || return 6
  return 0
}

p_al_dia_falla_no_rompe_la_instalacion() {   # el actualizador falla: aviso y queda en la release
  al_dia_preparar "$SHA_MAIN"
  ACT_RC=1 al_dia_con_main > "$T/salida_al_dia" 2>&1 || return 1
  [ "$AL_DIA" = release ] || return 2
  grep -qF "queda en la release v0.1.0" "$T/salida_al_dia" || { cat "$T/salida_al_dia"; return 3; }
  return 0
}

p_al_dia_sin_github_no_rompe() {   # ls-remote sin respuesta: aviso, sin llamar al actualizador
  al_dia_preparar "$SHA_MAIN"
  git() { return 128; }
  REINTENTOS=1
  al_dia_con_main > "$T/salida_al_dia" 2>&1 || return 1
  [ -s "$T/actualizar" ] && return 2
  grep -qF "no se pudo leer main" "$T/salida_al_dia" || { cat "$T/salida_al_dia"; return 3; }
  return 0
}

p_resumen_abierto() {
  ip() { echo "192.0.2.1 via 203.0.113.1 dev eth0 src 203.0.113.10 uid 0"; }
  parsear_args && validar_args || return 1
  orq_falso
  TS=20261011T120000Z PANEL_ESTADO=existente
  resumen_texto "" > "$T/resumen" 2>&1
  local r="$T/resumen"
  grep -qx "  nombre DNS        203.0.113.10   (la IP pública: sin --nombre)" "$r" || { cat "$r"; return 2; }
  grep -qx "  SSH (22/tcp)      abierto a cualquier IP" "$r" || { cat "$r"; return 3; }
  grep -qF "modo seguro       no (SSH abierto: no hay nada que revertir)" "$r" || return 4
  grep -qx "  URL               http://203.0.113.10:5637" "$r" || { cat "$r"; return 5; }   # sin «(o …)» repetido
  grep -qF "abierto a cualquier IP" "$r" || return 6
  grep -qF "AVISO: acceso ABIERTO (SSH y panel desde cualquier IP; fail2ban activo)" "$r" || { cat "$r"; return 7; }
  grep -qF -- "--gestion <redes de gestión> --panel <redes que abren el panel>" "$r" || return 8
  grep -qF "ssh -L" "$r" && return 9                                       # el panel abierto no necesita túnel
  grep -qx "  cifrado           NINGUNO: HTTP plano (la clave y la sesión viajan en claro por la red)" "$r" || { cat "$r"; return 11; }
  grep -qF "AVISO: el panel va SIN CIFRAR (HTTP)" "$r" || return 12          # F2/F3: dicho, no cerrado
  grep -qF -- "o entra por un túnel SSH" "$r" || return 13
  return 0
}

p_reinstalacion_mueve_proxy_ancho_a_panel() {
  mkdir -p "$IDS_RAIZ/etc/ids-maat"
  printf 'NOMBRE_DNS=ids.empresa.example\nREDES_GESTION=192.0.2.0/25\nREDES_PANEL=198.51.100.0/25,192.0.2.128/26\nIPS_PROXY=203.0.113.50\n' > "$IDS_RAIZ/etc/ids-maat/ids.conf"
  parsear_args && validar_args 2> "$T/avisos" || return 1
  [ "$PANEL" = "198.51.100.0/25,192.0.2.128/26,203.0.113.50" ] || return 2
  grep -qF "IPS_PROXY de ids.conf ya no se usa: 203.0.113.50 pasan a REDES_PANEL (abren el panel; sus cabeceras X-Forwarded-* ya no cuentan)" "$T/avisos" || return 3
  escribir_ids_conf || return 4
  grep -qx "REDES_PANEL=198.51.100.0/25,192.0.2.128/26,203.0.113.50" "$IDS_RAIZ/etc/ids-maat/ids.conf" || return 5
  grep -q '^IPS_PROXY=' "$IDS_RAIZ/etc/ids-maat/ids.conf" && return 6
  [ "$(panel_desde)" = "$PANEL" ] || return 7
  PANEL="" GESTION="" NOMBRE="" PANEL_ABIERTO=0
  parsear_args && validar_args 2> "$T/avisos" || return 8
  grep -qF "IPS_PROXY" "$T/avisos" && return 9
  printf 'NOMBRE_DNS=ids.empresa.example\nIPS_PROXY=198.51.100.0/25,192.0.2.128/26\n' > "$IDS_RAIZ/etc/ids-maat/ids.conf"
  PANEL="" GESTION="" NOMBRE="" PANEL_ABIERTO=0
  parsear_args && validar_args 2> "$T/avisos" || return 10
  [ "$PANEL" = "198.51.100.0/25,192.0.2.128/26" ] || return 11
  return 0
}

p_panel_cierra_lo_abierto() {
  mkdir -p "$IDS_RAIZ/etc/ids-maat"
  printf 'NOMBRE_DNS=203.0.113.10\nREDES_GESTION=0.0.0.0/0\nIPS_PROXY=0.0.0.0/0\n' > "$IDS_RAIZ/etc/ids-maat/ids.conf"
  parsear_args && validar_args 2> "$T/avisos" || return 1
  [ "$PANEL|$PANEL_ABIERTO" = "0.0.0.0/0|1" ] || return 2
  grep -qF "IPS_PROXY de ids.conf ya no se usa: 0.0.0.0/0" "$T/avisos" || return 3
  escribir_ids_conf || return 4
  grep -qx 'REDES_PANEL=0.0.0.0/0' "$IDS_RAIZ/etc/ids-maat/ids.conf" || return 5
  grep -q '^IPS_PROXY=' "$IDS_RAIZ/etc/ids-maat/ids.conf" && return 6
  printf 'NOMBRE_DNS=203.0.113.10\nREDES_GESTION=0.0.0.0/0\nIPS_PROXY=0.0.0.0/0\n' > "$IDS_RAIZ/etc/ids-maat/ids.conf"
  PANEL="" GESTION="" NOMBRE="" PANEL_ABIERTO=0 GESTION_ABIERTA=0
  parsear_args --gestion 198.51.100.0/25 --panel 198.51.100.0/25 && validar_args 2> "$T/avisos" || return 7
  [ "$PANEL|$PANEL_ABIERTO|$GESTION_ABIERTA" = "198.51.100.0/25|0|0" ] || return 8
  [ "$(panel_desde)" = "198.51.100.0/25" ] || return 9
  grep -qF "IPS_PROXY" "$T/avisos" && return 10
  printf 'NOMBRE_DNS=203.0.113.10\nIPS_PROXY=\nREDES_PANEL=203.0.113.50\n' > "$IDS_RAIZ/etc/ids-maat/ids.conf"
  PANEL="" GESTION="" NOMBRE="" PANEL_ABIERTO=0
  parsear_args && validar_args 2> "$T/avisos" || return 11
  [ "$PANEL" = "203.0.113.50" ] || return 12
  grep -qF "IPS_PROXY" "$T/avisos" && return 13
  return 0
}

p_resumen_panel_sin_proxy() {
  parsear_args --nombre ids.empresa.example --gestion 198.51.100.0/25 --panel 198.51.100.0/25,192.0.2.128/26 \
    && validar_args || return 1
  orq_falso
  ip() { return 1; }
  TS=20261011T120000Z PANEL_ESTADO=existente
  resumen_texto "" > "$T/resumen" 2>&1
  local r="$T/resumen"
  grep -qF "se abre desde las redes de --panel: 198.51.100.0/25,192.0.2.128/26" "$r" || { cat "$r"; return 2; }
  grep -qF "AVISO: acceso ABIERTO" "$r" && return 5
  grep -qF "AVISO: el panel va SIN CIFRAR (HTTP)" "$r" || { cat "$r"; return 6; }   # sin SSL propio: HTTP
  return 0
}

preparar_ssh() {   # claves presentes, sin SSH_CONNECTION heredada, sin /proc ni who reales
  parsear_args "${V[@]}" "$@" && validar_args || return 1
  mkdir -p "$IDS_RAIZ/root/.ssh"
  echo "ssh-ed25519 AAAA prueba" > "$IDS_RAIZ/root/.ssh/authorized_keys"
  sshd() { echo "passwordauthentication yes"; }
  who() { [ -f "$T/who" ] && cat "$T/who"; return 0; }
  rm -f "$T/who"
  unset SSH_CONNECTION
}

p_acceso_ssh() {
  preparar_ssh || return 1
  SSH_CONNECTION="198.51.100.7 51000 203.0.113.10 22" comprobar_acceso_ssh || return 2
  ( SSH_CONNECTION="203.0.113.99 51000 203.0.113.10 22" comprobar_acceso_ssh ) >/dev/null 2>&1 && return 3
  ( SSH_CONNECTION="2001:db8::5 51000 2001:db8::1 22" comprobar_acceso_ssh ) >/dev/null 2>&1 && return 4
  FORZAR_ACCESO=1 SSH_CONNECTION="203.0.113.99 51000 203.0.113.10 22" comprobar_acceso_ssh 2>/dev/null || return 5
  # sin claves y con contraseña: sigue (el SSH admite contraseña y clave, 2026-10-19)
  rm -f "$IDS_RAIZ/root/.ssh/authorized_keys"
  ( SSH_CONNECTION="198.51.100.7 51000 203.0.113.10 22" comprobar_acceso_ssh ) > "$T/sin_claves" 2>&1 \
    || { cat "$T/sin_claves"; return 7; }
  return 0
}

p_acceso_ssh_dueno_fuera_de_gestion() {
  # --dueno-ip solo va al ignoreip de fail2ban; el firewall solo deja entrar a --gestion
  preparar_ssh --dueno-ip 203.0.113.99 || return 1
  ( SSH_CONNECTION="203.0.113.99 51000 203.0.113.10 22" comprobar_acceso_ssh ) >/dev/null 2>&1 && return 2
  return 0
}

proc_simulado() {   # proc_simulado <ip SSH>: $$ -> 4321 (sudo, sin SSH_CONNECTION) -> 4000 (sshd-session)
  local pr="$IDS_RAIZ/proc"
  mkdir -p "$pr/$$" "$pr/4321" "$pr/4000"
  printf 'Name:\tbash\nPPid:\t4321\n' > "$pr/$$/status"
  printf 'Name:\tsudo\nPPid:\t4000\n' > "$pr/4321/status"
  printf 'HOME=/root\0USER=root\0' > "$pr/4321/environ"
  printf 'Name:\tbash\nPPid:\t1\n' > "$pr/4000/status"
  printf 'HOME=/home/admin\0SSH_CONNECTION=%s 51000 203.0.113.10 22\0SSH_TTY=/dev/pts/0\0' "$1" > "$pr/4000/environ"
}

p_acceso_ssh_sudo_i_proc() {   # sudo -i: SSH_CONNECTION solo en el entorno de un proceso padre
  preparar_ssh || return 1
  proc_simulado 198.51.100.7
  [ "$(ip_sesion_ssh)" = 198.51.100.7 ] || { echo "ip_sesion_ssh: $(ip_sesion_ssh)"; return 2; }
  comprobar_acceso_ssh 2>/dev/null || return 3
  proc_simulado 203.0.113.99                                # fuera de --gestion: no sigue
  ( comprobar_acceso_ssh ) >/dev/null 2>&1 && return 4
  return 0
}

p_acceso_ssh_who() {   # sin rastro en /proc: «who -m --ips»
  preparar_ssh || return 1
  echo "admin    pts/0        2026-10-11 09:00 (198.51.100.7)" > "$T/who"
  comprobar_acceso_ssh 2>/dev/null || return 2
  echo "admin    pts/0        2026-10-11 09:00 203.0.113.99" > "$T/who"
  ( comprobar_acceso_ssh ) >/dev/null 2>&1 && return 3
  echo "root     tty1         2026-10-11 09:00" > "$T/who"   # consola: la hora no es una IP
  ( comprobar_acceso_ssh ) >/dev/null 2>&1 && return 4
  return 0
}

p_acceso_ssh_ip_desconocida() {   # sin SSH_CONNECTION, /proc ni who: falla salvo con las opciones
  preparar_ssh || return 1
  ( comprobar_acceso_ssh ) >/dev/null 2>&1 && return 2
  FORZAR_ACCESO=1 comprobar_acceso_ssh 2>/dev/null || return 3
  SIN_REVERSION=1 comprobar_acceso_ssh 2>/dev/null || return 4
  return 0
}

p_paquetes_rechaza_ufw() {
  dpkg-query() { [ "${*: -1}" = ufw ] && echo "install ok installed"; return 0; }
  paquetes
  return 0
}

p_fail2ban() {
  HOST_DIR="$CHECKOUT" DUENO=203.0.113.20
  fail2ban-regex() {
    echo "fail2ban-regex $*" >> "$LLAMADAS"
    printf 'Results\n=======\nLines: 8 lines, 0 ignored, %s matched, 6 missed\n[processed in 0.00 sec]\n' "${COINCIDEN:-2}"
  }
  fail2ban-client() { return 0; }
  [ "$(casan /dev/null x)" = 2 ] || return 1
  mkdir -p "$IDS_RAIZ/root/ids-maat"
  fail2ban_jaulas >/dev/null || return 2
  local j="$IDS_RAIZ/etc/fail2ban/jail.d/10-ids.local"
  grep -qx "ignoreip   = 127.0.0.1/8 ::1 203.0.113.20" "$j" || return 3
  grep -q "192.0.2" "$j" && return 4                         # las redes de gestión nunca en ignoreip
  grep -qx "journalmatch = _SYSTEMD_UNIT=ssh.service" "$j" || return 5
  cmp -s "$CHECKOUT/host/fail2ban/filter.d/ids-vpn.conf" "$IDS_RAIZ/etc/fail2ban/filter.d/ids-vpn.conf" || return 6
  [ -f "$IDS_RAIZ/etc/fail2ban/filter.d/sshd.local" ] || return 7
  grep -q -- "-d {NONE}" "$LLAMADAS" || return 8
  grep -q "systemctl restart fail2ban" "$LLAMADAS" || return 9
  COINCIDEN=4                                                 # el filtro viejo (TLS Auth Error también)
  ( fail2ban_jaulas ) >/dev/null 2>&1 && return 10
  return 0
}

p_lineas_contrato() {
  diff <(lineas_ids_vpn) "$CHECKOUT/tests/fixtures/orq/ids-vpn.log"
}

p_journald() {   # VPN-15: el drop-in de journald se instala y journald se reinicia para leerlo
  HOST_DIR="$CHECKOUT"
  modprobe() { echo "modprobe $*" >> "$LLAMADAS"; }
  sysctl() { echo "sysctl $*" >> "$LLAMADAS"; }
  modulos_sysctl_hora >/dev/null 2>&1 || return 1
  cmp -s "$CHECKOUT/host/journald/90-ids.conf" "$IDS_RAIZ/etc/systemd/journald.conf.d/90-ids.conf" || return 2
  grep -qx "systemctl restart systemd-journald" "$LLAMADAS" || return 3
  # si journald no se reinicia, solo avisa (vale desde el próximo arranque): no tumba la instalación
  systemctl() { echo "systemctl $*" >> "$LLAMADAS"; [ "$*" != "restart systemd-journald" ]; }
  modulos_sysctl_hora >"$T/journald.out" 2>&1 || return 4
  grep -q "próximo arranque" "$T/journald.out" || return 5
  # y entra en el respaldo de la instalación
  TS=20261010T081600Z
  respaldo >/dev/null 2>&1 || return 6
  tar -tzf "$IDS_RAIZ/root/backups/ids-maat-install-$TS.tar.gz" | grep -qx "etc/systemd/journald.conf.d/90-ids.conf" || return 7
  return 0
}

p_daemon_json() {
  HOST_DIR="$CHECKOUT"
  mkdir -p "$IDS_RAIZ/etc/docker"
  echo '{"debug": true, "bip": "172.17.0.1/16", "live-restore": false}' > "$IDS_RAIZ/etc/docker/daemon.json"
  docker() { case "$1" in ps) return 0 ;; info) return 0 ;; esac; }
  update-alternatives() { echo "Value: /usr/sbin/iptables-nft"; }
  docker_daemon >/dev/null || return 1
  grep -q "systemctl restart docker" "$LLAMADAS" || return 2
  $PY - "$IDS_RAIZ/etc/docker/daemon.json" <<'PY' || return 3
import json, sys
d = json.load(open(sys.argv[1]))
assert d["debug"] is True, d
assert d["bip"] == "10.254.0.9/29", d
assert d["live-restore"] is True and d["userland-proxy"] is False, d
assert d["default-address-pools"] == [{"base": "10.254.0.16/28", "size": 29}], d
PY
  : > "$LLAMADAS"
  docker_daemon >/dev/null || return 4
  grep -q "systemctl restart docker" "$LLAMADAS" && return 5     # segunda vez: no cambia, no reinicia
  update-alternatives() { echo "Value: /usr/sbin/iptables-legacy"; }
  ( docker_daemon ) >/dev/null 2>&1 && return 6
  return 0
}

p_ajustar_docker0() {
  mkdir -p "$IDS_RAIZ/etc/docker"
  echo '{"live-restore": true, "bip": "10.254.0.9/29"}' > "$IDS_RAIZ/etc/docker/daemon.json"
  echo "10.254.0.9/29" > "$T/d0"
  sleep() { :; }
  esperar_socket_orq() { echo "socket" >> "$LLAMADAS"; }
  ip() {
    case "$*" in
      "-4 -o addr show dev docker0") echo "8: docker0    inet $(cat "$T/d0") brd x scope global docker0" ;;
      "link del docker0") echo "ip link del docker0" >> "$LLAMADAS" ;;
    esac
  }
  systemctl() {
    echo "systemctl $*" >> "$LLAMADAS"
    case "$*" in
      "stop docker.service docker.socket")
        grep -q '"live-restore": false' "$IDS_RAIZ/etc/docker/daemon.json" || echo "PARADA-CON-LIVE-RESTORE" >> "$LLAMADAS" ;;
      "start docker.socket docker.service") echo "10.254.0.9/29" > "$T/d0" ;;
    esac
    return 0
  }
  docker() {
    case "${1:-} ${2:-}" in
      "ps -q") printf 'c-vpn\nc-dns\nc-panel\n' ;;
      "ps --format") echo "Up 1 minute (healthy)" ;;
      "inspect -f")
        case "${3:-} ${4:-}" in
          "{{.HostConfig.NetworkMode}} c-dns") echo "container:c-vpn" ;;
          "{{.HostConfig.NetworkMode}} "*) echo "ids-p001_red" ;;
          *) echo false ;;
        esac ;;
      "start "*) echo "docker start $2" >> "$LLAMADAS" ;;
      "info "*) return 0 ;;
    esac
  }
  # 1. docker0 ya en el bip: no toca nada
  ajustar_docker0 >/dev/null 2>&1 || return 1
  [ ! -s "$LLAMADAS" ] || return 2
  # 2. docker0 en la red vieja: reinicio con live-restore apagado y vuelta atrás
  echo "10.210.254.1/24" > "$T/d0"
  ajustar_docker0 > "$T/d0.out" 2>&1 || { cat "$T/d0.out"; return 3; }
  grep -q PARADA-CON-LIVE-RESTORE "$LLAMADAS" && return 4
  $PY - "$IDS_RAIZ/etc/docker/daemon.json" <<'PY' || return 5
import json, sys
assert json.load(open(sys.argv[1]))["live-restore"] is True
PY
  [ -f "$IDS_RAIZ/etc/docker/daemon.json.antes-docker0" ] || return 6
  local esperado
  esperado=$(printf '%s\n' "systemctl stop docker.service docker.socket" "ip link del docker0" \
    "systemctl start docker.socket docker.service" "systemctl reload docker" \
    "docker start c-vpn" "docker start c-panel" "docker start c-dns" \
    "systemctl start ids-orq.service" "socket")
  [ "$(cat "$LLAMADAS")" = "$esperado" ] || { cat "$LLAMADAS"; return 7; }
  grep -q "docker0 en 10.254.0.9/29" "$T/d0.out" || return 8
  return 0
}

p_instalar_orquestador() {
  HOST_DIR="$CHECKOUT"
  mkdir -p "$IDS_RAIZ/etc/ids-maat"
  instalar_orquestador >/dev/null || return 1
  cmp -s "$CHECKOUT/orquestador/ids_orq.py" "$IDS_RAIZ/usr/local/lib/ids-orq/ids_orq.py" || return 2
  [ "$(ls "$IDS_RAIZ/usr/local/lib/ids-orq/plantillas" | wc -l)" -eq 4 ] || return 3
  cmp -s "$CHECKOUT/orquestador/plantillas/core.yml.tmpl" "$IDS_RAIZ/usr/local/lib/ids-orq/plantillas/core.yml.tmpl" || return 3
  grep -qx 'exec python3 /usr/local/lib/ids-orq/ids_orq.py "$@"' "$IDS_RAIZ/usr/local/bin/ids-orq" || return 4
  for u in ids-host-fw.service ids-orq.service ids-reglas.service ids-reglas.timer ids-logrotate.service ids-logrotate.timer \
           ids-actualizar.service; do
    [ -f "$IDS_RAIZ/etc/systemd/system/$u" ] || { echo "falta $u"; return 5; }
  done
  cmp -s "$CHECKOUT/host/logrotate/ids-maat.conf" "$IDS_RAIZ/etc/ids-maat/logrotate.conf" || return 6
  grep -q "systemctl daemon-reload" "$LLAMADAS" || return 7
  # el script del botón «Actualizar» del panel (lo arranca ids-actualizar.service)
  cmp -s "$CHECKOUT/orquestador/ids-actualizar.sh" "$IDS_RAIZ/usr/local/lib/ids-orq/ids-actualizar.sh" || return 8
  [ -x "$IDS_RAIZ/usr/local/lib/ids-orq/ids-actualizar.sh" ] || return 8
  return 0
}

p_imagenes_lab() {
  DEV=true VERSION=v0.1.0
  parsear_args "${LAB[@]}" --imagenes "$IMGS_CI" && validar_args || return 4
  mkdir -p "$IDS_RAIZ/etc/ids-maat"
  docker() { echo "docker $*" >> "$LLAMADAS"; [ "$1" = image ] && return 0; return 1; }
  imagenes >/dev/null || return 1
  grep -q "docker pull" "$LLAMADAS" && return 2               # ya están en local: no se descargan
  grep -q "docker image inspect ids-maat-panel:ci" "$LLAMADAS" || return 5
  grep -q "docker image inspect ids-maat-dns:ci" "$LLAMADAS" || return 6
  $PY - "$IDS_RAIZ/etc/ids-maat/imagenes.json" <<'PY' || return 3
import json, sys
d = json.load(open(sys.argv[1]))
assert d == {"v": 1, "version": "0.1.0", "dev": True,
             "imagenes": {"vpn": "ids-maat-vpn:ci", "suricata": "ids-maat-suricata:ci",
                          "panel": "ids-maat-panel:ci", "dns": "ids-maat-dns:ci"}}, d
PY
}

p_imagenes_produccion_descarga_las_cuatro() {
  DEV=false VERSION=v0.2.0
  IMG_VPN="ghcr.io/mtandazo35/ids-maat-vpn@sha256:$(printf '1%.0s' {1..64})"
  IMG_SUR="ghcr.io/mtandazo35/ids-maat-suricata@sha256:$(printf '2%.0s' {1..64})"
  IMG_PANEL="ghcr.io/mtandazo35/ids-maat-panel@sha256:$(printf '3%.0s' {1..64})"
  IMG_DNS="ghcr.io/mtandazo35/ids-maat-dns@sha256:$(printf '4%.0s' {1..64})"
  mkdir -p "$IDS_RAIZ/etc/ids-maat"
  docker() { echo "docker $*" >> "$LLAMADAS"; return 0; }
  imagenes >/dev/null || return 1
  for i in "$IMG_VPN" "$IMG_SUR" "$IMG_PANEL" "$IMG_DNS"; do
    grep -qx "docker pull -q $i" "$LLAMADAS" || { echo "no se descargó $i"; return 2; }
  done
  grep -q "\"panel\": \"$IMG_PANEL\"" "$IDS_RAIZ/etc/ids-maat/imagenes.json" || return 3
  grep -q "\"dns\": \"$IMG_DNS\"" "$IDS_RAIZ/etc/ids-maat/imagenes.json" || return 4
}

p_imagenes_sin_dns() {
  DEV=true VERSION=v0.1.0 IMG_VPN=vpn:ci IMG_SUR=suricata:ci IMG_PANEL=panel:ci IMG_DNS=""
  mkdir -p "$IDS_RAIZ/etc/ids-maat"
  docker() { echo "docker $*" >> "$LLAMADAS"; return 0; }
  imagenes >/dev/null || return 1
  $PY - "$IDS_RAIZ/etc/ids-maat/imagenes.json" <<'PY' || return 2
import json, sys
d = json.load(open(sys.argv[1]))
assert set(d["imagenes"]) == {"vpn", "suricata", "panel"}, d
PY
  [ "$(wc -l < "$LLAMADAS")" -eq 3 ] || return 3
  grep -qx 'docker image inspect panel:ci' "$LLAMADAS" || return 4
}

p_release_dns() {
  local modo="$1"
  VERSION=v0.1.0 DESDE_REPO=""
  $PY - "$T" "$modo" <<'PY' || return 1
import hashlib, json, pathlib, sys, tarfile
p, modo = pathlib.Path(sys.argv[1]), sys.argv[2]
tar = p / "ids-maat-host-0.1.0.tar.gz"
with tarfile.open(tar, "w:gz"):
    pass
imagenes = {k: "ghcr.io/mtandazo35/ids-maat-%s@sha256:%s" % (k, str(i) * 64)
            for i, k in enumerate(("vpn", "suricata", "panel"), 1)}
if modo != "sin":
    imagenes["dns"] = "ghcr.io/mtandazo35/ids-maat-dns@sha256:" + "4" * 64
if modo == "invalida":
    imagenes["dns"] = "dns:latest"
d = {"v": 1, "version": "0.1.0", "imagenes": imagenes,
     "host_tar": {"nombre": tar.name, "sha256": hashlib.sha256(tar.read_bytes()).hexdigest()}}
(p / "release-fixture.json").write_text(json.dumps(d), encoding="utf-8")
PY
  asegurar_cosign() { echo cosign-falso; }
  descargar() {
    case "$2" in
      */release.json) cp "$T/release-fixture.json" "$1" ;;
      */release.json.bundle) : > "$1" ;;
      *) cp "$T/ids-maat-host-0.1.0.tar.gz" "$1" ;;
    esac
  }
  con_reintentos() {
    echo "$*" >> "$LLAMADAS"
    case "$modo:$*" in firma-mala:*verify*ids-maat-dns*) return 1 ;; esac
    return 0
  }
  if [ "$modo" = invalida ] || [ "$modo" = firma-mala ]; then
    ( obtener_release ) >/dev/null 2>&1 && return 2
    return 0
  fi
  obtener_release >/dev/null || return 3
  [ -d "$HOST_DIR" ] || return 4
  [ "$(grep -c 'cosign-falso verify ' "$LLAMADAS")" -eq "$([ "$modo" = sin ] && echo 3 || echo 4)" ] || return 5
  if [ "$modo" = sin ]; then
    [ -z "$IMG_DNS" ] || return 6
  else
    grep -q 'cosign-falso verify .*ids-maat-dns@sha256:' "$LLAMADAS" || return 7
  fi
}

p_release_web() {
  local modo="$1"
  VERSION=v0.1.0 DESDE_REPO=""
  $PY - "$T" "$modo" <<'PY' || return 1
import hashlib, json, pathlib, sys, tarfile
p, modo = pathlib.Path(sys.argv[1]), sys.argv[2]
tar = p / "ids-maat-host-0.1.0.tar.gz"
with tarfile.open(tar, "w:gz"):
    pass
imagenes = {k: "ghcr.io/mtandazo35/ids-maat-%s@sha256:%s" % (k, str(i) * 64)
            for i, k in enumerate(("vpn", "suricata", "panel"), 1)}
if modo != "sin":
    imagenes["web"] = "web:latest" if modo == "invalida" else "ghcr.io/mtandazo35/ids-maat-web@sha256:" + "5" * 64
d = {"v": 1, "version": "0.1.0", "imagenes": imagenes,
     "host_tar": {"nombre": tar.name, "sha256": hashlib.sha256(tar.read_bytes()).hexdigest()}}
(p / "release-fixture.json").write_text(json.dumps(d), encoding="utf-8")
PY
  asegurar_cosign() { echo cosign-falso; }
  descargar() {
    case "$2" in
      */release.json) cp "$T/release-fixture.json" "$1" ;;
      */release.json.bundle) : > "$1" ;;
      *) cp "$T/ids-maat-host-0.1.0.tar.gz" "$1" ;;
    esac
  }
  con_reintentos() {
    echo "$*" >> "$LLAMADAS"
    case "$modo:$*" in firma-mala:*verify*ids-maat-web*) return 1 ;; esac
    return 0
  }
  if [ "$modo" = invalida ] || [ "$modo" = firma-mala ]; then
    ( obtener_release ) >/dev/null 2>&1 && return 2
    return 0
  fi
  obtener_release >/dev/null || return 3
  if [ "$modo" = sin ]; then
    [ -z "$IMG_WEB" ] || return 4
  else
    grep -q 'cosign-falso verify .*ids-maat-web@sha256:' "$LLAMADAS" || return 5
    mkdir -p "$IDS_RAIZ/etc/ids-maat"
    docker() { return 0; }
    imagenes >/dev/null || return 6
    grep -q "\"web\": \"$IMG_WEB\"" "$IDS_RAIZ/etc/ids-maat/imagenes.json" || return 7
  fi
}

p_imagen_privada_error_claro() {   # paquete de GHCR privado: el error dice qué hacer y dónde
  DEV=false VERSION=v0.2.0
  IMG_VPN="ghcr.io/mtandazo35/ids-maat-vpn@sha256:$(printf '1%.0s' {1..64})"
  IMG_SUR="ghcr.io/mtandazo35/ids-maat-suricata@sha256:$(printf '2%.0s' {1..64})"
  IMG_PANEL="ghcr.io/mtandazo35/ids-maat-panel@sha256:$(printf '3%.0s' {1..64})"
  IMG_DNS="ghcr.io/mtandazo35/ids-maat-dns@sha256:$(printf '4%.0s' {1..64})"
  mkdir -p "$IDS_RAIZ/etc/ids-maat"
  sleep() { echo "$1" >> "$T/esperas"; }
  : > "$T/esperas"
  docker() {
    echo "docker $*" >> "$LLAMADAS"
    case "$*" in
      *ids-maat-panel*) echo "Error response from daemon: Head \"https://ghcr.io/v2/mtandazo35/ids-maat-panel/manifests/sha256:333\": denied" >&2; return 1 ;;
    esac
    return 0
  }
  ( imagenes ) >"$T/priv" 2>&1 && return 1
  grep -q "ghcr.io/mtandazo35/ids-maat-panel es privado" "$T/priv" || { cat "$T/priv"; return 2; }
  grep -q "https://github.com/users/mtandazo35/packages/container/ids-maat-panel/settings" "$T/priv" || return 3
  # privado no se arregla reintentando: un solo intento y sin esperas
  [ "$(grep -c "pull -q $IMG_PANEL" "$LLAMADAS")" = 1 ] || { grep pull "$LLAMADAS"; return 7; }
  [ -s "$T/esperas" ] && return 8
  # otro fallo (sin red): se reintenta hasta REINTENTOS y se dice el motivo real, no «privado»
  : > "$LLAMADAS"
  docker() { echo "docker $*" >> "$LLAMADAS"; echo "Error response from daemon: Get \"https://ghcr.io/v2/\": dial tcp: lookup ghcr.io: no such host" >&2; return 1; }
  ( imagenes ) >"$T/priv" 2>&1 && return 4
  grep -q "privado" "$T/priv" && return 5
  grep -q "no such host" "$T/priv" || return 6
  [ "$(grep -c "pull -q $IMG_VPN" "$LLAMADAS")" = "$REINTENTOS" ] || { grep -c pull "$LLAMADAS"; return 9; }
  return 0
}

p_reintentos_red_inestable() {   # GitHub/ghcr cortan conexiones al azar (curl 35/56): se reintenta
  DEV=false VERSION=v0.2.0
  IMG_VPN="ghcr.io/mtandazo35/ids-maat-vpn@sha256:$(printf '1%.0s' {1..64})"
  IMG_SUR="ghcr.io/mtandazo35/ids-maat-suricata@sha256:$(printf '2%.0s' {1..64})"
  IMG_PANEL="ghcr.io/mtandazo35/ids-maat-panel@sha256:$(printf '3%.0s' {1..64})"
  IMG_DNS="ghcr.io/mtandazo35/ids-maat-dns@sha256:$(printf '4%.0s' {1..64})"
  mkdir -p "$IDS_RAIZ/etc/ids-maat"
  sleep() { echo "$1" >> "$T/esperas"; }
  : > "$T/esperas"
  # docker pull de la suricata falla 2 veces (TLS cortado) y a la tercera baja: la instalación sigue
  echo 0 > "$T/fallos"
  docker() {
    echo "docker $*" >> "$LLAMADAS"
    case "$*" in
      *ids-maat-suricata*)
        local f; f=$(cat "$T/fallos")
        if [ "$f" -lt 2 ]; then
          echo $((f + 1)) > "$T/fallos"
          echo "error pulling image configuration: download failed after attempts=6: unexpected EOF" >&2
          return 1
        fi ;;
    esac
    return 0
  }
  imagenes > "$T/inestable" 2>&1 || { cat "$T/inestable"; return 1; }
  [ "$(grep -c "pull -q $IMG_SUR" "$LLAMADAS")" = 3 ] || { grep pull "$LLAMADAS"; return 2; }
  [ "$(tr '\n' ' ' < "$T/esperas")" = "5 10 " ] || { cat "$T/esperas"; return 3; }
  grep -q "intento 1 de $REINTENTOS" "$T/inestable" || { cat "$T/inestable"; return 4; }
  # si nunca baja: REINTENTOS intentos, esperas crecientes con tope de 30 s y el código del último
  : > "$T/esperas"
  siempre_falla() { echo "curl: (35) TLS connect error" >&2; return 35; }
  con_reintentos siempre_falla > "$T/salida_ult" 2>/dev/null; rc=$?
  [ "$rc" = 35 ] || { echo "rc=$rc"; return 5; }
  grep -q "TLS connect error" "$T/salida_ult" || return 6
  [ "$(wc -l < "$T/esperas")" = $((REINTENTOS - 1)) ] || return 7
  [ "$(sort -n "$T/esperas" | tail -n1)" = 30 ] || { cat "$T/esperas"; return 8; }
  # las descargas de curl: reintentos de curl para cualquier error y corte de lo que se queda colgado
  curl() { echo "curl $*" >> "$LLAMADAS"; return 0; }
  descargar "$T/x" https://github.com/ejemplo || return 9
  grep "^curl " "$LLAMADAS" | grep -F -- "--retry $REINTENTOS" | grep -F -- "--retry-all-errors" \
    | grep -F -- "--speed-limit 1024 --speed-time 30" | grep -qF -- "-o $T/x https://github.com/ejemplo" \
    || { grep "^curl " "$LLAMADAS"; return 10; }
  return 0
}

p_obtener_release_lab() {
  DESDE_REPO="$CHECKOUT"
  obtener_release 2>/dev/null || return 1
  [ "$HOST_DIR" = "$CHECKOUT" ] || return 2
}

p_puertos_ajenos() {
  ss() { printf '%s\n' "LISTEN 0 4096 0.0.0.0:22 0.0.0.0:*" "LISTEN 0 511 0.0.0.0:80 0.0.0.0:*" \
                       "LISTEN 0 4096 127.0.0.1:631 0.0.0.0:*"; }
  docker() { printf '%s\n' "ids-p001-vpn|vpn|0.0.0.0:1194->1194/tcp" "nginx-viejo||0.0.0.0:8080->80/tcp" "sin-puertos||"; }
  ( comprobar_puertos_ajenos ) >/dev/null 2>&1 && return 1                  # nginx-viejo publica: no sigue
  # reinstalación: el panel del IDS publica el 5637 y no es ajeno (no lleva ids-maat.punto, sí
  # ids-maat.parte). El docker simulado contesta según la etiqueta que se le pida.
  docker() {
    case "$*" in
      *ids-maat.parte*) printf '%s\n' "ids-p001-vpn|vpn|0.0.0.0:1194->1194/tcp" \
                                      "ids-core-panel|panel|0.0.0.0:5637->5637/tcp" "sin-puertos||" ;;
      *) printf '%s\n' "ids-p001-vpn|p001|0.0.0.0:1194->1194/tcp" \
                       "ids-core-panel||0.0.0.0:5637->5637/tcp" "sin-puertos||" ;;
    esac
  }
  local avisos
  avisos=$(comprobar_puertos_ajenos 2>&1) || return 2
  grep -q "TCP 80:" <<<"$avisos" || { echo "$avisos"; return 3; }          # 80 avisado; 22 y 631 (local) no
  grep -q "631" <<<"$avisos" && return 4
  # los que publica el propio IDS (VPN 1194 y panel 5637) tampoco: el firewall no los cierra
  ss() { printf '%s\n' "LISTEN 0 4096 0.0.0.0:22 0.0.0.0:*" "LISTEN 0 511 0.0.0.0:80 0.0.0.0:*" \
                       "LISTEN 0 4096 0.0.0.0:1194 0.0.0.0:*" "LISTEN 0 4096 0.0.0.0:5637 0.0.0.0:*" \
                       "LISTEN 0 4096 0.0.0.0:5355 0.0.0.0:*"; }
  avisos=$(comprobar_puertos_ajenos 2>&1) || return 5
  grep -q "TCP 80 5355:" <<<"$avisos" || { echo "$avisos"; return 6; }
  grep -qE "1194|5637" <<<"$avisos" && { echo "$avisos"; return 7; }
  # instalación nueva, sin contenedores: con set -e del instalador no puede cortarse ahí
  docker() { :; }
  ( set -euo pipefail; comprobar_puertos_ajenos ) >/dev/null 2>&1 || return 8
  return 0
}

# ids-orq simulado en ${IDS_RAIZ}/usr/local/bin: registra las llamadas; «panel crear-admin» imprime
# CLAVE= y crea usuarios.json (como el contenedor de un solo uso), o sale con ORQ_CREAR_RC.
CLAVE_PRUEBA="Kq7-ZpD2_wX9mR4tLs8V"
orq_falso() {
  mkdir -p "$IDS_RAIZ/usr/local/bin" "$IDS_RAIZ/srv/ids/panel"
  cat > "$IDS_RAIZ/usr/local/bin/ids-orq" <<EOF
#!/bin/bash
echo "\$*" >> "$T/orq"
[ "\$*" != "redes migrar" ] || echo migrar >> "$T/orden-redes"
case "\$*" in
  "redes migrar") exit \${ORQ_MIGRAR_RC:-0} ;;
  "panel aplicar") exit \${ORQ_APLICAR_RC:-0} ;;
  "panel crear-admin --usuario admin")
    rc=\${ORQ_CREAR_RC:-0}
    [ "\$rc" = 0 ] || exit "\$rc"
    mkdir -p "$IDS_RAIZ/srv/ids/panel/conf"
    echo '{"admin": "pbkdf2_sha256\$600000\$x\$y"}' > "$IDS_RAIZ/srv/ids/panel/conf/usuarios.json"
    echo "CLAVE=$CLAVE_PRUEBA"
    echo "clave del usuario admin del panel: se muestra UNA sola vez" >&2
    exit 0 ;;
esac
exit 0
EOF
  chmod 0755 "$IDS_RAIZ/usr/local/bin/ids-orq"
  : > "$T/orq"
  ip() { echo "192.0.2.1 via 203.0.113.1 dev eth0 src 203.0.113.10 uid 0"; }
}

p_migracion_redes() {
  local paso anterior caso
  for paso in comprobar_sistema comprobar_tun_base comprobar_acceso_ssh respaldo paquetes zona_host \
              obtener_release docker_ce modulos_sysctl_hora usuario_y_arbol secretos pki \
              armar_reversion firewall fail2ban_jaulas esperar_confirmacion imagenes arrancar panel \
              ssl_propio al_dia_con_main limpiar_restos resumen; do
    eval "$paso() { :; }"
  done
  docker_daemon() { echo docker_daemon >> "$T/orden-redes"; }
  instalar_orquestador() { echo instalar_orquestador >> "$T/orden-redes"; orq_falso; }
  arrancar() { echo arrancar >> "$T/orden-redes"; migrar_redes; }
  panel() { echo panel >> "$T/orden-redes"; }
  escribir_ids_conf() { echo "POOL_DOCKER=$POOL_DOCKER" > "$IDS_RAIZ/etc/ids-maat/ids.conf"; }
  mkdir -p "$IDS_RAIZ/etc/ids-maat"
  for caso in anterior actual nueva; do
    case "$caso" in
      anterior) anterior=10.210.0.0/16 ;;
      actual) anterior=10.254.0.0/24 ;;
      nueva) anterior= ;;
    esac
    rm -f "$IDS_RAIZ/etc/ids-maat/ids.conf"
    [ -z "$anterior" ] || echo "POOL_DOCKER=$anterior" > "$IDS_RAIZ/etc/ids-maat/ids.conf"
    : > "$T/orden-redes"
    ( principal "${V[@]}" ) > "$T/migracion" 2>&1 || return 1
    if [ "$caso" = anterior ]; then
      grep -qx 'redes migrar' "$T/orq" || return 2
      grep -qF 'redes Docker: 10.210.0.0/16 -> 10.254.0.0/24' "$T/migracion" || return 3
      [ "$(cat "$T/orden-redes")" = "$(printf 'docker_daemon\ninstalar_orquestador\narrancar\nmigrar\npanel')" ] || return 7
    else
      [ ! -s "$T/orq" ] || return 4
    fi
  done
  echo 'POOL_DOCKER=10.210.0.0/16' > "$IDS_RAIZ/etc/ids-maat/ids.conf"
  ( export ORQ_MIGRAR_RC=1; principal "${V[@]}" ) > "$T/migracion" 2>&1 && return 5
  grep -qF '.antes-redes' "$T/migracion" || return 6
  return 0
}

preparar_resumen() {
  parsear_args "${V[@]}" "$@" && validar_args || return 1
  orq_falso
  TS=20261011T120000Z
  mkdir -p "$IDS_RAIZ/root/ids-maat"
  LOG_INSTALL="$IDS_RAIZ/root/ids-maat/install-$TS.log"
  : > "$LOG_INSTALL"
}

p_panel_nuevo_resumen_y_log_enmascarado() {
  preparar_resumen --panel 203.0.113.50 || return 1
  panel > "$T/panel" 2>&1 || { cat "$T/panel"; return 2; }
  [ "$(cat "$T/orq")" = "$(printf 'panel aplicar\npanel crear-admin --usuario admin')" ] || { cat "$T/orq"; return 3; }
  grep -qF "$CLAVE_PRUEBA" "$T/panel" && return 4                       # no antes del resumen
  resumen > "$T/resumen" 2>&1 || return 5
  local r="$T/resumen"
  grep -qF "URL               http://ids.empresa.example:5637   (o http://203.0.113.10:5637)" "$r" || { cat "$r"; return 6; }
  grep -qF "se abre desde las redes de --panel: 203.0.113.50" "$r" || return 7
  grep -qF "cifrado           NINGUNO: HTTP plano" "$r" || { cat "$r"; return 16; }
  grep -qF "SIN CIFRAR" "$r" || return 17
  grep -qF "ssh -L 5637:10.254.0.2:5637 root@ids.empresa.example" "$r" || return 8
  grep -qx "  usuario           admin" "$r" || return 9
  grep -qx "  clave             $CLAVE_PRUEBA" "$r" || return 10
  grep -qF "ids-orq panel restablecer admin" "$r" || return 11
  grep -qF "modo seguro       acceso confirmado" "$r" || return 12
  # el log: el resumen está, la clave no (enmascarada)
  grep -qF "$CLAVE_PRUEBA" "$LOG_INSTALL" && { echo "la clave quedó en el log"; return 13; }
  grep -qF "clave             ********" "$LOG_INSTALL" || { cat "$LOG_INSTALL"; return 14; }
  grep -qF "http://ids.empresa.example:5637" "$LOG_INSTALL" || return 15
  grep -qF "panel: usuario admin creado" "$LOG_INSTALL" || return 16
  [ -z "$CLAVE_PANEL" ] || return 17                                    # no queda en el entorno
  # en ningún fichero del árbol simulado (salvo el usuarios.json del panel, que guarda el hash)
  grep -rlF "$CLAVE_PRUEBA" "$IDS_RAIZ" 2>/dev/null | grep -v "/usr/local/bin/ids-orq$" && return 18
  return 0
}

p_panel_reinstalacion_conserva_la_clave() {
  preparar_resumen || return 1
  mkdir -p "$IDS_RAIZ/srv/ids/panel/conf"
  echo '{"admin": "hash"}' > "$IDS_RAIZ/srv/ids/panel/conf/usuarios.json"
  panel > "$T/panel" 2>&1 || { cat "$T/panel"; return 2; }
  [ "$(cat "$T/orq")" = "panel aplicar" ] || { cat "$T/orq"; return 3; }   # sin crear-admin
  [ "$(cat "$IDS_RAIZ/srv/ids/panel/conf/usuarios.json")" = '{"admin": "hash"}' ] || return 4
  resumen > "$T/resumen" 2>&1 || return 5
  grep -qF "clave             se conserva la existente" "$T/resumen" || { cat "$T/resumen"; return 6; }
  grep -qF "ids-orq panel restablecer admin" "$T/resumen" || return 7
  grep -qF "$CLAVE_PRUEBA" "$T/resumen" && return 8
  return 0
}

p_panel_admin_ya_existia() {   # crear-admin sale con 3 (carrera o usuarios.json en otro sitio)
  preparar_resumen || return 1
  export ORQ_CREAR_RC=3
  panel > "$T/panel" 2>&1 || { cat "$T/panel"; return 2; }
  [ "$PANEL_ESTADO" = existente ] || return 3
  resumen > "$T/resumen" 2>&1
  grep -qF "se conserva la existente" "$T/resumen" || return 4
  return 0
}

p_panel_falla_no_dice_instalado() {
  preparar_resumen || return 1
  export ORQ_APLICAR_RC=1
  ( panel ) > "$T/panel" 2>&1 && return 2
  grep -qF "el panel no quedó sano" "$T/panel" || { cat "$T/panel"; return 3; }
  grep -q "crear-admin" "$T/orq" && return 4
  export ORQ_APLICAR_RC=0 ORQ_CREAR_RC=1
  ( panel ) > "$T/panel" 2>&1 && return 5
  grep -qF "crear-admin falló" "$T/panel" || return 6
  return 0
}

p_sin_reversion_en_el_resumen() {
  preparar_resumen --sin-reversion || return 1
  ip() { return 1; }                                                    # sin ruta: solo el nombre
  PANEL_ESTADO=existente
  resumen > "$T/resumen" 2>&1
  grep -qF "modo seguro       no (--sin-reversion)" "$T/resumen" || return 2
  grep -qx "  URL               http://ids.empresa.example:5637" "$T/resumen" || { cat "$T/resumen"; return 3; }
  return 0
}

p_principal_completo_log_sin_clave() {
  # principal entero con los pasos del sistema simulados: crea el log del instalador, levanta el
  # panel, imprime la clave en la terminal y la deja enmascarada en el log.
  local paso log
  for paso in comprobar_sistema comprobar_tun_base comprobar_acceso_ssh respaldo paquetes zona_host \
              obtener_release docker_ce docker_daemon modulos_sysctl_hora usuario_y_arbol escribir_ids_conf \
              secretos pki instalar_orquestador armar_reversion firewall fail2ban_jaulas \
              esperar_confirmacion imagenes arrancar; do
    eval "$paso() { :; }"
  done
  orq_falso
  ( principal "${V[@]}" ) > "$T/principal" 2>&1 || { cat "$T/principal"; return 1; }
  grep -qx "  clave             $CLAVE_PRUEBA" "$T/principal" || { cat "$T/principal"; return 2; }
  log=$(ls "$IDS_RAIZ"/root/ids-maat/install-*.log) || return 3
  grep -qF "$CLAVE_PRUEBA" "$log" && return 4
  grep -qF "ids-maat v0.1.0 instalado" "$log" || { cat "$log"; return 5; }
  grep -qF "clave             ********" "$log" || return 6
  grep -qF "log del instalador: $log" "$T/principal" || return 7
  grep -qE "reload ssh|sshd" "$LLAMADAS" && { cat "$LLAMADAS"; return 9; }     # sshd no se toca
  if [ "$WINDOWS" = 0 ]; then [ "$(stat -c %a "$log")" = 600 ] || return 8; fi
  return 0
}

p_limpiar_restos() {
  # el VPS limpio (el user, 2026-12-26): con el acceso ya confirmado se van la copia del modo
  # seguro, su script y los logs de acceso; quedan los 3 últimos logs y los 2 últimos respaldos
  # del instalador; los diarios y los de «Actualizar» no se tocan
  local d="$IDS_RAIZ/root/ids-maat" b="$IDS_RAIZ/root/backups" n
  mkdir -p "$d/acceso-anterior-20260101T000000Z" "$b"
  : > "$d/revertir-acceso.sh"; : > "$d/acceso-20260101-000000.log"; : > "$d/acceso-confirmado"
  for n in 1 2 3 4 5; do
    : > "$d/install-2026010${n}T000000Z.log"; touch -d "2026-01-0${n}" "$d/install-2026010${n}T000000Z.log"
    : > "$b/ids-maat-install-2026010${n}T000000Z.tar.gz"; touch -d "2026-01-0${n}" "$b/ids-maat-install-2026010${n}T000000Z.tar.gz"
  done
  : > "$b/ids-maat-diario-20260101T000000Z.tar.gz"; : > "$b/ids-maat-actualizar-20260101T000000Z.tar.gz"
  systemctl() { return 1; }          # el timer de la reversión ya no está activo
  limpiar_restos || return 1
  [ ! -e "$d/acceso-anterior-20260101T000000Z" ] && [ ! -e "$d/revertir-acceso.sh" ] || return 2
  [ ! -e "$d/acceso-20260101-000000.log" ] && [ -e "$d/acceso-confirmado" ] || return 3
  [ "$(ls "$d"/install-*.log | wc -l)" = 3 ] && [ -e "$d/install-20260105T000000Z.log" ] || return 4
  [ "$(ls "$b"/ids-maat-install-*.tar.gz | wc -l)" = 2 ] || return 5
  [ -e "$b/ids-maat-install-20260105T000000Z.tar.gz" ] && [ -e "$b/ids-maat-install-20260104T000000Z.tar.gz" ] || return 6
  [ -e "$b/ids-maat-diario-20260101T000000Z.tar.gz" ] && [ -e "$b/ids-maat-actualizar-20260101T000000Z.tar.gz" ] || return 7
  # con la reversión aún armada, la copia del modo seguro se queda
  mkdir -p "$d/acceso-anterior-20260102T000000Z"
  systemctl() { case "$1" in is-active) return 0 ;; show) echo waiting ;; esac; return 0; }
  limpiar_restos || return 8
  [ -d "$d/acceso-anterior-20260102T000000Z" ] || return 9
  return 0
}

p_principal_zona_en_su_sitio() {
  # zona_host una vez: tras paquetes (tzdata), fuera de la ventana del modo seguro
  # (armar_reversion … esperar_confirmacion) y antes de arrancar (ids-orq nace con la zona)
  local paso n_paq n_zona n_armar n_esperar n_arrancar
  : > "$T/orden"
  for paso in comprobar_sistema comprobar_tun_base comprobar_acceso_ssh respaldo paquetes zona_host \
              obtener_release docker_ce docker_daemon modulos_sysctl_hora usuario_y_arbol escribir_ids_conf \
              secretos pki instalar_orquestador armar_reversion firewall fail2ban_jaulas \
              esperar_confirmacion imagenes arrancar panel resumen; do
    eval "$paso() { echo $paso >> \"\$T/orden\"; }"
  done
  ( principal "${V[@]}" ) > "$T/principal" 2>&1 || { cat "$T/principal"; return 1; }
  [ "$(grep -cx zona_host "$T/orden")" = 1 ] || { cat "$T/orden"; return 2; }
  n_paq=$(grep -nx paquetes "$T/orden" | cut -d: -f1)
  n_zona=$(grep -nx zona_host "$T/orden" | cut -d: -f1)
  n_armar=$(grep -nx armar_reversion "$T/orden" | cut -d: -f1)
  n_esperar=$(grep -nx esperar_confirmacion "$T/orden" | cut -d: -f1)
  n_arrancar=$(grep -nx arrancar "$T/orden" | cut -d: -f1)
  [ "$n_paq" -lt "$n_zona" ] || { cat "$T/orden"; return 3; }
  [ "$n_zona" -lt "$n_arrancar" ] || { cat "$T/orden"; return 4; }
  if [ "$n_armar" -lt "$n_zona" ] && [ "$n_zona" -lt "$n_esperar" ]; then cat "$T/orden"; return 5; fi
  return 0
}

echo "== install.sh: trozos con órdenes simuladas"
esperar 0 "migración del pool Docker al reinstalar"      en_instalador p_migracion_redes
esperar 0 "helpers de direcciones IPv4"                   en_instalador p_helpers
esperar 0 "PKI: la CA vale desde 2 días antes (openssl)"   en_instalador p_pki_ca_retrofechada
esperar 0 "árbol, ids.conf y secretos (idempotentes)"     en_instalador p_arbol_conf_secretos
esperar 1 "--tun-base distinta con puntos: rechazo"       en_instalador p_tun_base_con_puntos
esperar 0 "respaldo antes de tocar nada"                  en_instalador p_respaldo
esperar 0 "modo seguro: reversión armada y confirmación"  en_instalador p_reversion_y_confirmar
esperar 1 "modo seguro: sin confirmación, aborta"         en_instalador p_sin_confirmacion_falla
esperar 0 "modo seguro: la reversión marca antes de tocar" en_instalador p_revertir_escribe_marcador_primero
esperar 0 "modo seguro: --confirmar tras revertir falla"  en_instalador p_confirmar_tras_revertir_falla
esperar 0 "modo seguro: --confirmar sin timer falla"      en_instalador p_confirmar_sin_timer_falla
esperar 0 "modo seguro: --confirmar en carrera falla"     en_instalador p_confirmar_carrera_con_el_timer
esperar 0 "modo seguro: revertido gana a confirmado"      en_instalador p_esperar_revertido_aunque_confirmado
esperar 0 "modo seguro: plazo desde T0, no desde ahora"   en_instalador p_esperar_cuenta_desde_t0
esperar 0 "modo seguro: timer inactivo, falla enseguida"  en_instalador p_esperar_timer_inactivo_falla_ya
esperar 0 "modo seguro: revertido, no dice «instalado»"   en_instalador p_principal_revertido_no_dice_instalado
esperar 0 "acceso SSH: IP de gestión y claves"            en_instalador p_acceso_ssh
esperar 0 "acceso SSH: IP del dueño fuera de --gestion"   en_instalador p_acceso_ssh_dueno_fuera_de_gestion
esperar 0 "acceso SSH: sudo -i, IP desde /proc"           en_instalador p_acceso_ssh_sudo_i_proc
esperar 0 "acceso SSH: IP desde who -m --ips"             en_instalador p_acceso_ssh_who
esperar 0 "acceso SSH: IP desconocida falla sin opciones" en_instalador p_acceso_ssh_ip_desconocida
esperar 1 "ufw instalado: no sigue"                       en_instalador p_paquetes_rechaza_ufw
esperar 0 "fail2ban: jaulas y 2 coincidencias"            en_instalador p_fail2ban
esperar 0 "líneas de §5.13 = fixture de C"                en_instalador p_lineas_contrato
esperar 0 "journald: límites instalados y respaldados"    en_instalador p_journald
if [ -n "$PY" ]; then
  esperar 0 "daemon.json: fusión y comprobaciones"        en_instalador p_daemon_json
  esperar 0 "docker0: bip aplicado con live-restore apagado" en_instalador p_ajustar_docker0
  esperar 0 "imagenes.json de laboratorio (con panel)"    en_instalador p_imagenes_lab
  esperar 0 "imagenes.json sin DNS"                       en_instalador p_imagenes_sin_dns
  esperar 0 "release sin DNS"                             en_instalador p_release_dns sin
  esperar 0 "release con DNS y firma"                     en_instalador p_release_dns con
  esperar 0 "release rechaza DNS inválido"                en_instalador p_release_dns invalida
  esperar 0 "release rechaza firma DNS inválida"           en_instalador p_release_dns firma-mala
  esperar 0 "release sin web"                             en_instalador p_release_web sin
  esperar 0 "release con web y firma"                     en_instalador p_release_web con
  esperar 0 "release rechaza web inválida"                en_instalador p_release_web invalida
  esperar 0 "release rechaza firma web inválida"          en_instalador p_release_web firma-mala
else
  echo "  (sin Python: se omiten daemon.json e imagenes.json)"
fi
esperar 0 "imagenes.json de producción: las cuatro por digest" en_instalador p_imagenes_produccion_descarga_las_cuatro
esperar 0 "imagen privada en GHCR: error claro con enlace" en_instalador p_imagen_privada_error_claro
esperar 0 "red inestable con GitHub: se reintenta"        en_instalador p_reintentos_red_inestable
esperar 0 "ids.conf: ZONA_HORARIA siempre (o Ecuador)"    en_instalador p_zona_en_ids_conf
esperar 0 "zona del servidor: enlace, timezone, idempotente" en_instalador p_zona_host
esperar 0 "principal: zona tras paquetes, antes de arrancar" en_instalador p_principal_zona_en_su_sitio
esperar 0 "panel nuevo: URL, admin y clave; log sin clave" en_instalador p_panel_nuevo_resumen_y_log_enmascarado
esperar 0 "panel: reinstalación conserva la clave"        en_instalador p_panel_reinstalacion_conserva_la_clave
esperar 0 "panel: crear-admin dice que ya existía"        en_instalador p_panel_admin_ya_existia
esperar 0 "panel: si falla, no sigue"                     en_instalador p_panel_falla_no_dice_instalado
esperar 0 "acceso abierto sin --gestion ni --panel"      en_instalador p_acceso_abierto
esperar 0 "reinstalación: conserva acceso y nombre"      en_instalador p_reinstalacion_conserva_acceso_y_nombre
esperar 0 "sin --nombre: IP pública, la del NAT o la privada" en_instalador p_nombre_por_defecto_ip_publica
esperar 0 "versión del instalador = release = README"    en_instalador p_version_del_instalador_es_la_de_la_release
esperar 0 "al día con main: main por delante, se actualiza" en_instalador p_al_dia_main_por_delante
esperar 0 "al día con main: main = release, nada"         en_instalador p_al_dia_main_es_la_release
esperar 0 "al día con main: no con --version/--solo-release/lab" en_instalador p_al_dia_no_con_version_ni_solo_release_ni_lab
esperar 0 "al día con main: si falla, queda en la release" en_instalador p_al_dia_falla_no_rompe_la_instalacion
esperar 0 "al día con main: sin GitHub, aviso y sigue"    en_instalador p_al_dia_sin_github_no_rompe
esperar 0 "al día con main: solo en el canal de pruebas"  en_instalador p_al_dia_solo_en_el_canal_de_pruebas
esperar 0 "resumen con el acceso abierto"                en_instalador p_resumen_abierto
esperar 0 "reinstalación: IPS_PROXY ancho pasa a REDES_PANEL" en_instalador p_reinstalacion_mueve_proxy_ancho_a_panel
esperar 0 "--panel cierra un panel abierto"  en_instalador p_panel_cierra_lo_abierto
esperar 0 "resumen con --panel y sin proxy"              en_instalador p_resumen_panel_sin_proxy
esperar 0 "resumen sin modo seguro y sin IP de ruta"      en_instalador p_sin_reversion_en_el_resumen
esperar 0 "principal completo: clave en pantalla, no en el log" en_instalador p_principal_completo_log_sin_clave
esperar 0 "orquestador y unidades instalados"             en_instalador p_instalar_orquestador
esperar 0 "release de laboratorio = checkout"             en_instalador p_obtener_release_lab
esperar 0 "contenedores ajenos con puertos: no sigue"      en_instalador p_puertos_ajenos
esperar 0 "el VPS limpio: restos del instalador"         en_instalador p_limpiar_restos

echo
if [ "$FALLOS" -gt 0 ]; then
  echo "test_host_install.sh: $FALLOS fallos"
  exit 1
fi
echo "test_host_install.sh: todo bien"
exit 0
