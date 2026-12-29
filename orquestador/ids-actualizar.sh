#!/bin/bash
# ids-maat — actualización desde el panel (botón «Actualizar», docs/ACTUALIZACIONES.md §4).
#
#   ids-actualizar.sh --pedido           lo que hace ids-actualizar.service: lee el pedido que dejó
#                                        ids-orq (orden sistema.actualizar) en
#                                        /srv/ids/estado/actualizar-pedido.json
#   ids-actualizar.sh vX.Y.Z [quién]     instala esa versión publicada y firmada, a mano, como root
#   ids-actualizar.sh <commit> [quién]   lo mismo a mano, como root (la cola de ids-orq no se pausa:
#                                        mejor desde el panel o con `ids-orq actualizar <commit>`).
#                                        A mano sí se puede volver a un commit ANTERIOR al instalado;
#                                        con --pedido (el panel) no: solo se avanza (QA O-01).
#                                        Siempre exige el CI «ci» de GitHub en verde para el commit;
#                                        a mano, IDS_SIN_CI=1 lo salta (queda anotado; QA T-03)
#
# De dónde salen las actualizaciones lo dice CANAL en /etc/ids-maat/ids.conf (`ids-orq canal`, issue #34):
#   estable (por defecto)  solo versiones publicadas, firmadas por release.yml y ya aprobadas
#   canario                además, las firmadas que aún están a prueba («pre-release» en GitHub)
#   pruebas                además, cualquier commit de main con el CI en verde (laboratorio)
# Con una versión no se construye nada: se comprueba la firma de release.json y de cada imagen, se
# descargan por su digest y el orquestador sale del tar que nombra ese release.json. vpn y suricata
# quedan apuntadas para los puntos, que siguen con la suya hasta un `punto reconfigurar`.
#
# Con un commit (canal de pruebas) lleva el PANEL y el ORQUESTADOR a ese commit de la rama main:
#   1. descarga el commit en /root/ids-maat/actualizar/src y comprueba que es de main;
#   2. valida que trae lo necesario y que ids_orq.py arranca;
#   3. construye en este servidor SOLO las imágenes que cambiaron (ids-maat-<parte>:main-<sha7>, sin
#      firma): panel, dns y web son independientes. La que no cambió conserva la suya;
#   4. respaldo verificado en /root/backups (sin la clave maestra) y copia de lo instalado;
#   5. instala el orquestador de ese commit (plantillas, unidades, logrotate y este script);
#   6. reinicia ids-orq, solo si el orquestador cambió, y comprueba que contesta;
#   7. recrea el panel o la web, solo el que cambió, y espera a que estén sanos;
#   8. si se construyó la imagen dns o cambió el orquestador, `ids-orq dns reconciliar`: recrea SOLO
#      el contenedor dns de los puntos que lo tienen encendido y siguen con la imagen o el límite de
#      memoria de antes (con 128m, Unbound muere por OOM al recargar la zona grande).
# Repetir el commit ya instalado (reparar) lo rehace todo.
# Si 5, 6 o 7 fallan, vuelve a lo que había. Si falla 8, queda en el log y en el avance como aviso,
# pero la actualización NO se deshace (ids-orq lo reintenta al arrancar). Los puntos (vpn y suricata)
# no se tocan: siguen con su imagen y su configuración hasta un `punto reconfigurar`.
# El avance queda en /srv/ids/run/actualizacion.json (el panel lo lee), el detalle en
# /root/ids-maat/actualizar/<ts>.log y el resultado en /srv/ids/estado/orq.jsonl.
set -uo pipefail     # sin -e: cada paso comprueba lo suyo y decide si hay que volver atrás

R="${IDS_RAIZ:-}"    # prefijo de rutas: solo las pruebas lo cambian
REPO_URL="${IDS_REPO_URL:-https://github.com/mtandazo35/IDS_MAAT-Docker.git}"
API_RUNS="${IDS_API_RUNS:-https://api.github.com/repos/mtandazo35/IDS_MAAT-Docker/actions/runs}"
API_RELEASES="${IDS_API_RELEASES:-https://api.github.com/repos/mtandazo35/IDS_MAAT-Docker/releases}"
URL_RELEASES="${IDS_URL_RELEASES:-https://github.com/mtandazo35/IDS_MAAT-Docker/releases/download}"
COSIGN_VERSION=v2.6.5            # los mismos que install.sh y release.yml (test_ci_workflows)
COSIGN_SHA256=c3b4f5410e608af03a5eb0aaac84a4313d8da131248e08ff1759ac70c79d1644
RAMA=main
GUARDA="$R/root/ids-maat/actualizar"
SRC="$GUARDA/src"
LIB="$R/usr/local/lib/ids-orq"
ETC="$R/etc/ids-maat"
SD="$R/etc/systemd/system"
PEDIDO="$R/srv/ids/estado/actualizar-pedido.json"
AVANCE="$R/srv/ids/run/actualizacion.json"
DIARIO="$R/srv/ids/estado/orq.jsonl"
BACKUPS="$R/root/backups"
IDS_ORQ="${IDS_ORQ_BIN:-$R/usr/local/bin/ids-orq}"
ESPERA_ORQ_S="${IDS_ESPERA_ORQ_S:-45}"
GID_PANEL=10500
TS=$(date -u +%Y%m%dT%H%M%SZ)
LOG="$GUARDA/$TS.log"

NOMBRES=("descargar el commit" "validar" "construir las imágenes" "respaldo"
         "instalar el orquestador" "reiniciar el orquestador" "recrear el panel"
         "recrear el DNS de los puntos")
ESTADOS=(pendiente pendiente pendiente pendiente pendiente pendiente pendiente pendiente)
P=0
COMMIT="" QUIEN="" ID="" DESDE="" SHA7="" IMG="" IMG_ANTES="" IMG_DNS="" DNS_ANTES="" RESPALDO=""
VER="" CANAL="" IMG_VPN="" IMG_SUR=""      # VER: versión X.Y.Z pedida (vacía si se pide un commit)
IMG_WEB="" WEB_ANTES="" CONSTRUIR=() ORQ_CAMBIA=1 AVISO_DNS=""
INICIO=$(date +%s)

uso() { sed -n '2,/^[^#]/p' "$0" | sed '$d'; }

# QA T-03 (2026-11-14, decisión del dueño: «solo el CI de GitHub»): «Actualizar» instalaba cualquier
# commit de main sin mirar si el CI estaba en verde. Ahora exige que alguna ejecución del
# workflow ci.yml para ese commit haya terminado bien (como scripts/lab-actualizar.sh). Imprime
# «success», el estado («completed/failure», «in_progress/»...) o nada si no hay ejecución.
estado_ci() {   # $1 = sha completo
  curl -fsSL --max-time 20 -H "Accept: application/vnd.github+json" "$API_RUNS?head_sha=$1&per_page=100" \
    | python3 -c '
import json, sys
runs = [r for r in json.load(sys.stdin).get("workflow_runs") or []
        if r.get("path", "").split("@")[0] == ".github/workflows/ci.yml"]
# una ejecución en verde del MISMO commit basta, venga de la rama o de main (el user, 2026-12-26:
# al pasar la rama a main GitHub repite el CI del mismo commit y no hace falta esperarlo)
if any((r.get("status"), r.get("conclusion")) == ("completed", "success") for r in runs):
    print("success")
elif runs:
    r = max(runs, key=lambda r: (r.get("run_number") or 0, r.get("run_attempt") or 0))
    print("%s/%s" % (r.get("status"), r.get("conclusion") or ""))'
}

exigir_ci() {   # $1 = sha completo
  local estado
  if [ "$MODO" = manual ] && [ "${IDS_SIN_CI:-0}" = 1 ]; then
    log "AVISO: IDS_SIN_CI=1: se instala ${1:0:7} SIN comprobar el CI de GitHub"
    printf '%s %s %s sin-ci\n' "$TS" "$1" "$QUIEN" >> "$GUARDA/sin-ci.log"
    return 0
  fi
  estado=$(estado_ci "$1") \
    || abortar "no se pudo consultar el CI de ${1:0:7} en GitHub (¿sin salida a GitHub o límite de la API?); reintenta en unos minutos"
  case "$estado" in
    success) log "CI «ci» en verde para ${1:0:7}" ;;
    "") abortar "el commit ${1:0:7} no tiene ninguna ejecución del CI de GitHub; reintenta cuando haya pasado" ;;
    in_progress/*|queued/*|waiting/*|pending/*|requested/*)
        abortar "el CI de GitHub de ${1:0:7} todavía está en marcha ($estado); reintenta en unos minutos" ;;
    *) abortar "el CI de GitHub de ${1:0:7} no está en verde ($estado): no se instala" ;;
  esac
}

leer_canal() {
  local c
  c=$(sed -n 's/^CANAL=//p' "$ETC/ids.conf" 2>/dev/null | head -n1 | tr -d '[:space:]')
  printf '%s' "${c:-estable}"
}

# ¿$1 es una versión anterior a $2? (X.Y.Z)
es_anterior() { [ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n1)" = "$1" ]; }

bajar() {   # bajar <destino> <url>
  curl -fsSL --connect-timeout 20 --speed-limit 1024 --speed-time 30 --retry 5 --retry-delay 3 \
    --retry-all-errors -o "$1" "$2" 2>>"$LOG"
}

buscar_cosign() {   # imprime la ruta de cosign; lo descarga (con su sha256) si no está
  local bin="$R/root/ids-maat/bin/cosign-$COSIGN_VERSION"
  if [ -n "$R" ] && [ -n "${IDS_COSIGN_BIN:-}" ]; then echo "$IDS_COSIGN_BIN"; return 0; fi   # solo pruebas
  if [ -x "$bin" ] && echo "$COSIGN_SHA256  $bin" | sha256sum -c --status 2>/dev/null; then echo "$bin"; return 0; fi
  install -d -m 0700 "${bin%/*}" || return 1
  bajar "$bin.tmp" "https://github.com/sigstore/cosign/releases/download/$COSIGN_VERSION/cosign-linux-amd64" || return 1
  echo "$COSIGN_SHA256  $bin.tmp" | sha256sum -c --status || { rm -f "$bin.tmp"; return 1; }
  chmod 0755 "$bin.tmp" && mv -f "$bin.tmp" "$bin" && echo "$bin"
}

# Paso 1 con una versión: aprobada para este canal, firmada, compatible y, desde el panel, nunca más
# vieja que lo instalado. Deja en SRC el orquestador y en IMG_* las imágenes por digest. Nada de lo
# descargado se usa antes de comprobarlo.
descargar_version() {
  local d="$GUARDA/version" base="$URL_RELEASES/v$VER" cosign id iss estado datos commit tar_n tar_s img
  local anterior
  estado=$(curl -fsSL --max-time 20 -H "Accept: application/vnd.github+json" "$API_RELEASES/tags/v$VER" 2>>"$LOG" \
    | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["tag_name"] == sys.argv[1]
print("borrador" if d.get("draft") is not False else "prueba" if d.get("prerelease") is not False else "aprobada")' "v$VER" 2>>"$LOG") \
    || abortar "no se pudo consultar la versión v$VER en GitHub (¿existe?, ¿sin salida a GitHub o límite de la API?)"
  case "$estado:$CANAL" in
    aprobada:*|prueba:canario|prueba:pruebas) log "v$VER ($estado), canal $CANAL" ;;
    prueba:*) abortar "la versión v$VER todavía está a prueba: este servidor es del canal $CANAL y solo instala las aprobadas" ;;
    *) abortar "la versión v$VER no está publicada" ;;
  esac
  cosign=$(buscar_cosign) || abortar "no se pudo preparar cosign, que comprueba las firmas"
  rm -rf "$d" && install -d -m 0700 "$d" || abortar "no se pudo preparar $d"
  bajar "$d/release.json" "$base/release.json" && bajar "$d/release.json.bundle" "$base/release.json.bundle" \
    || abortar "no se pudo descargar release.json de la versión v$VER"
  # la identidad lleva la etiqueta exacta: el release.json de otra versión no vale para esta
  id="https://github.com/mtandazo35/IDS_MAAT-Docker/.github/workflows/release.yml@refs/tags/v$VER"
  iss="https://token.actions.githubusercontent.com"
  "$cosign" verify-blob --bundle "$d/release.json.bundle" --certificate-identity "$id" \
    --certificate-oidc-issuer "$iss" "$d/release.json" >>"$LOG" 2>&1 \
    || abortar "la firma de la versión v$VER no es válida: no se instala"
  datos=$(python3 - "$d/release.json" "$VER" 2>>"$LOG" <<'PY'
import json, re, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
if d.get("v") != 1 or d.get("migraciones"):
    print("incompatible")
    raise SystemExit
assert d["version"] == sys.argv[2]
refs = [d["imagenes"][p] for p in ("panel", "dns", "web", "vpn", "suricata")]
for p, ref in zip(("panel", "dns", "web", "vpn", "suricata"), refs):
    assert re.fullmatch(r"ghcr\.io/mtandazo35/ids-maat-%s@sha256:[0-9a-f]{64}" % p, ref), ref
t = d["host_tar"]
assert t["nombre"] == "ids-maat-host-%s.tar.gz" % sys.argv[2] and re.fullmatch(r"[0-9a-f]{64}", t["sha256"])
commit = d.get("commit") or "-"
assert commit == "-" or re.fullmatch(r"[0-9a-f]{40}", commit)
print(commit, t["nombre"], t["sha256"], *refs)
PY
  ) || abortar "release.json de v$VER no tiene el formato esperado"
  [ "$datos" != incompatible ] || abortar "la versión v$VER necesita pasos que este actualizador no conoce: instálala desde la consola con install.sh --version v$VER"
  read -r commit tar_n tar_s IMG IMG_DNS IMG_WEB IMG_VPN IMG_SUR <<<"$datos"
  # solo se avanza (como con los commits, QA O-01); volver atrás, a mano en la consola
  if [ "$MODO" = pedido ]; then
    anterior="la versión v$VER es anterior a lo instalado (${DESDE:0:12}): desde el panel solo se avanza; para volver atrás, en la consola del servidor: ids-actualizar.sh v$VER"
    if [[ "$DESDE" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
      ! es_anterior "$VER" "$DESDE" || abortar "$anterior"
    elif [[ "$DESDE" =~ ^[0-9a-f]{7,40}$ ]]; then
      # instalado un commit de main: la versión tiene que llevarlo dentro
      [ "$commit" != - ] || abortar "$anterior"
      preparar_repo
      git -C "$SRC" merge-base --is-ancestor "$DESDE" "$commit" 2>>"$LOG" || abortar "$anterior"
    fi
  fi
  bajar "$d/$tar_n" "$base/$tar_n" || abortar "no se pudo descargar $tar_n"
  echo "$tar_s  $d/$tar_n" | sha256sum -c --status || abortar "$tar_n no es el que firmó la versión v$VER"
  for img in "$IMG" "$IMG_DNS" "$IMG_WEB" "$IMG_VPN" "$IMG_SUR"; do
    "$cosign" verify --certificate-identity "$id" --certificate-oidc-issuer "$iss" "$img" >>"$LOG" 2>&1 \
      || abortar "la firma de la imagen ${img%%@*} de v$VER no es válida: no se instala"
  done
  install -d -m 0700 "$d/host" && tar -xzf "$d/$tar_n" -C "$d/host" --no-same-owner 2>>"$LOG" \
    || abortar "no se pudo abrir $tar_n"
  SRC="$d/host"
  COMMIT="v$VER"
  log "v$VER: firma de la versión y de las 5 imágenes comprobadas (commit ${commit:0:7})"
}

preparar_repo() {   # el repositorio en SRC con main al día
  if [ ! -d "$SRC/.git" ]; then
    rm -rf "$SRC"
    git clone -q --no-checkout "$REPO_URL" "$SRC" >>"$LOG" 2>&1 || abortar "no se pudo clonar $REPO_URL (¿sin salida a GitHub?)"
  fi
  git -C "$SRC" fetch -q --prune origin "+refs/heads/$RAMA:refs/remotes/origin/$RAMA" >>"$LOG" 2>&1 \
    || abortar "no se pudo descargar la rama $RAMA de GitHub"
}

log() {
  printf '%s\n' "$*"
  printf '%s %s\n' "$(date '+%F %T')" "$*" >> "$LOG" 2>/dev/null || true
}

escribir_avance() {   # $1 = en_curso | ok | revertida | fallo ; $2 = mensaje
  local i args=()
  for i in "${!NOMBRES[@]}"; do args+=("${NOMBRES[$i]}" "${ESTADOS[$i]}"); done
  python3 - "$AVANCE" "$1" "$2" "$ID" "$QUIEN" "$DESDE" "$COMMIT" "$INICIO" "$RESPALDO" "$GID_PANEL" \
      "${args[@]}" <<'PY' || log "aviso: no se pudo escribir el avance en $AVANCE"
import json, os, sys, time
ruta, estado, mensaje, ident, quien, desde, a, inicio, respaldo, gid = sys.argv[1:11]
pasos = [{"nombre": n, "estado": e} for n, e in zip(sys.argv[11::2], sys.argv[12::2])]
d = {"v": 1, "id": ident, "estado": estado, "mensaje": mensaje, "quien": quien, "desde": desde,
     "a": a, "inicio": int(inicio), "ts": int(time.time()), "respaldo": respaldo, "pasos": pasos}
if estado != "en_curso":
    d["fin"] = d["ts"]
os.makedirs(os.path.dirname(ruta), exist_ok=True)
tmp = ruta + ".tmp"
with open(tmp, "w", encoding="utf-8") as f:
    json.dump(d, f, ensure_ascii=False)
os.chmod(tmp, 0o640)
try:
    os.chown(tmp, 0, int(gid))       # /srv/ids/run es root:ids-panel 0750: el panel lo lee
except OSError:
    pass                             # pruebas sin root
os.replace(tmp, ruta)
PY
}

diario() {   # $1 = OK | REVERTIDA | FALLO ; $2 = mensaje
  local i args=()
  for i in "${!NOMBRES[@]}"; do args+=("${NOMBRES[$i]}:${ESTADOS[$i]}"); done
  python3 - "$DIARIO" "$1" "$2" "$ID" "$QUIEN" "$DESDE" "$COMMIT" "${args[@]}" <<'PY' || true
import json, sys, time
ruta, codigo, mensaje, ident, quien, desde, a = sys.argv[1:8]
linea = {"ts": int(time.time()), "op_id": ident, "quien": quien, "orden": "sistema.actualizar",
         "pid": None, "pasos": sys.argv[8:], "codigo": codigo, "mensaje": mensaje, "desde": desde, "a": a}
with open(ruta, "a", encoding="utf-8") as f:
    f.write(json.dumps(linea, ensure_ascii=False) + "\n")
PY
}

empezar() {   # $1 = índice del paso
  P=$1
  ESTADOS[$P]=en_curso
  log "== ${NOMBRES[$P]}"
  escribir_avance en_curso "${NOMBRES[$P]}…"
}

hecho() { ESTADOS[$P]=ok; }

abortar() {   # falló antes de tocar nada del sistema: no hay nada que deshacer
  ESTADOS[$P]=fallo
  log "FALLO en «${NOMBRES[$P]}»: $1 (no se cambió nada)"
  escribir_avance fallo "Falló «${NOMBRES[$P]}»: $1. No se cambió nada."
  diario FALLO "$1"
  exit 1
}

revertir() {   # falló después de tocar el sistema: vuelve a lo guardado en «anterior»
  local i motivo="$1"
  ESTADOS[$P]=fallo
  log "FALLO en «${NOMBRES[$P]}»: $motivo; volviendo a lo anterior"
  escribir_avance en_curso "Falló «${NOMBRES[$P]}»: $motivo. Volviendo a la versión anterior…"
  if restaurar_anterior; then
    for i in "${!ESTADOS[@]}"; do
      [ "$i" -ge 4 ] && [ "${ESTADOS[$i]}" = ok ] && ESTADOS[$i]=revertido
    done
    log "vuelta atrás hecha"
    escribir_avance revertida "Falló «${NOMBRES[$P]}»: $motivo. Se volvió a la versión anterior."
    diario REVERTIDA "$motivo"
    exit 1
  fi
  log "LA VUELTA ATRÁS TAMBIÉN FALLÓ: restaura $RESPALDO desde la consola"
  escribir_avance fallo "Falló «${NOMBRES[$P]}»: $motivo, y la vuelta atrás también falló. Restaura el respaldo $RESPALDO desde la consola del servidor."
  diario FALLO "$motivo; la vuelta atrás también falló"
  exit 2
}

leer_pedido() {
  local salida
  [ -f "$PEDIDO" ] || { echo "no hay pedido en $PEDIDO" >&2; exit 2; }
  salida=$(python3 - "$PEDIDO" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
print(d.get("commit", ""))
print(d.get("quien", "") or "panel")
print(d.get("op_id", ""))
PY
  ) || { echo "pedido ilegible: $PEDIDO" >&2; exit 2; }
  COMMIT=$(sed -n 1p <<<"$salida")
  QUIEN=$(sed -n 2p <<<"$salida")
  ID=$(sed -n 3p <<<"$salida")
  rm -f "$PEDIDO"
}

lo_instalado() {   # commit (o versión) que hay ahora, para el «de X a Y» del panel
  python3 - "$ETC/imagenes.json" <<'PY' 2>/dev/null || true
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
print(d.get("commit") or d.get("version") or "")
PY
}

panel_instalado() {
  python3 - "$ETC/imagenes.json" <<'PY' 2>/dev/null || true
import json, sys
print((json.load(open(sys.argv[1], encoding="utf-8")).get("imagenes") or {}).get("panel", ""))
PY
}

dns_instalado() {
  python3 - "$ETC/imagenes.json" <<'PY' 2>/dev/null || true
import json, sys
print((json.load(open(sys.argv[1], encoding="utf-8")).get("imagenes") or {}).get("dns", ""))
PY
}

web_instalado() {
  python3 - "$ETC/imagenes.json" <<'PY' 2>/dev/null || true
import json, sys
print((json.load(open(sys.argv[1], encoding="utf-8")).get("imagenes") or {}).get("web", ""))
PY
}

# ¿Hay que construir esta parte? La etiqueta main-<sha7> de la imagen instalada dice de qué commit
# salió: si entre ese commit y el pedido no cambió nada de lo que entra en ella, vale la que hay. Se
# compara con el commit de CADA imagen, no con el instalado: tras varias actualizaciones parciales son
# distintos. Ante la duda (release firmada, commit desconocido, imagen que ya no está) se construye.
hay_que_construir() {   # $1 = panel | dns | web ; $2 = referencia instalada
  local origen rutas=("images/$1" images/base.env images/build.sh)
  if [ -n "$VER" ]; then   # versión publicada: cambia si el digest es otro (o se repite la instalada)
    [ "$DESDE" != "$VER" ] || return 0
    case "$1" in panel) [ "$2" != "$IMG" ] ;; dns) [ "$2" != "$IMG_DNS" ] ;; web) [ "$2" != "$IMG_WEB" ] ;; esac
    return
  fi
  [ "$1" = web ] && rutas+=(frontend)
  [ "$DESDE" != "$COMMIT" ] || return 0
  [[ "$2" =~ ^ids-maat-$1:main-([0-9a-f]{7})$ ]] || return 0
  origen=$(git -C "$SRC" rev-parse -q --verify "${BASH_REMATCH[1]}^{commit}" 2>/dev/null) || return 0
  docker image inspect "$2" >/dev/null 2>&1 || return 0
  ! git -C "$SRC" diff --quiet "$origen" "$COMMIT" -- "${rutas[@]}" 2>>"$LOG"
}

# ¿Cambia algo de lo que ids-orq carga (él, sus plantillas o su unidad)? Se comparan los ficheros
# instalados, no los commits. Los demás ficheros se instalan igual, pero no piden reiniciarlo.
orq_cambia() {
  local f
  [ "$DESDE" != "${VER:-$COMMIT}" ] || return 0
  cmp -s "$SRC/orquestador/ids_orq.py" "$LIB/ids_orq.py" || return 0
  cmp -s "$SRC/host/systemd/ids-orq.service" "$SD/ids-orq.service" || return 0
  for f in "$SRC"/orquestador/plantillas/*.tmpl; do
    cmp -s "$f" "$LIB/plantillas/${f##*/}" || return 0
  done
  return 1
}

se_construye() { [[ " ${CONSTRUIR[*]} " == *" $1 "* ]]; }

decidir_partes() {   # fija CONSTRUIR, las referencias que se instalan y los nombres de los pasos
  local parte lista
  CONSTRUIR=()
  if hay_que_construir panel "$IMG_ANTES"; then CONSTRUIR+=(panel); else IMG="$IMG_ANTES"; fi
  if hay_que_construir dns "$DNS_ANTES"; then CONSTRUIR+=(dns); else IMG_DNS="$DNS_ANTES"; fi
  if hay_que_construir web "$WEB_ANTES"; then CONSTRUIR+=(web); else IMG_WEB="$WEB_ANTES"; fi
  if orq_cambia; then ORQ_CAMBIA=1; else ORQ_CAMBIA=0; fi
  for parte in panel dns web; do
    se_construye "$parte" && log "$parte: cambió, imagen nueva" || log "$parte: sin cambios, sigue con su imagen"
  done
  lista="${CONSTRUIR[*]}"
  if [ -n "$lista" ]; then NOMBRES[2]="construir solo lo que cambió: ${lista// /, }"
  else NOMBRES[2]="construir: nada, las imágenes no cambian"; fi
  [ "$lista" = "panel dns web" ] && NOMBRES[2]="construir las imágenes: panel, dns, web"
  [ -z "$VER" ] || NOMBRES[2]="descargar las imágenes firmadas"
  if [ "$ORQ_CAMBIA" = 0 ]; then
    NOMBRES[4]="instalar los ficheros (el orquestador no cambia)"
    NOMBRES[5]="orquestador sin cambios: no se reinicia"
  fi
  if se_construye panel && se_construye web; then NOMBRES[6]="recrear el panel y la web"
  elif se_construye panel; then NOMBRES[6]="recrear el panel"
  elif se_construye web; then NOMBRES[6]="recrear la web"
  else NOMBRES[6]="comprobar el panel y la web"; fi
  dns_toca || NOMBRES[7]="DNS de los puntos: sin cambios"
}

# ¿Hay que recrear el dns de los puntos? Si cambia su imagen o el orquestador (que fija su compose,
# p. ej. el límite de memoria). Lo que haya que recrear lo decide ids-orq contenedor a contenedor.
dns_toca() { se_construye dns || [ "$ORQ_CAMBIA" = 1 ]; }

reconciliar_dns() {
  "$IDS_ORQ" dns reconciliar >>"$LOG" 2>&1
}

respaldar() {
  local f="$BACKUPS/ids-maat-actualizar-${TS}.tar.gz" rutas=() r
  install -d -m 0700 "$BACKUPS" || return 1
  # del panel, su configuración y sus registros (lo que una versión nueva podría reescribir); no
  # los informes, los feeds ni la GeoIP, que se regeneran solos
  for r in "$ETC" "$LIB" "$R/srv/ids/panel/conf" "$R/srv/ids/panel/estado" "$R/srv/ids/estado" "$R/srv/ids/pki" \
           "$R/srv/ids/puntos" "$R/srv/ids/fw" "$R/srv/ids/core" "$R/usr/local/bin/ids-orq"; do
    [ -e "$r" ] && rutas+=("$r")
  done
  ls "$SD"/ids-* >/dev/null 2>&1 && rutas+=("$SD"/ids-*)
  # la clave maestra NO va en el mismo tar que los secretos que cifra (OPERACION §3, B-06)
  # 1 = algún fichero cambió mientras se leía (panel y orquestador en marcha): vale, se comprueba abajo
  local rc=0
  (umask 077; tar -czf "$f" --exclude=ids-maat/master.key "${rutas[@]}" 2>>"$LOG") || rc=$?
  [ "$rc" -le 1 ] || return 1
  tar -tzf "$f" >/dev/null 2>&1 || return 1
  if tar -tzf "$f" | grep -E '(^|/)master\.key$' >/dev/null; then
    rm -f "$f"
    log "el respaldo llevaba la clave maestra: borrado"
    return 1
  fi
  RESPALDO="$f"
  log "respaldo: $f ($(du -h "$f" | cut -f1), sha256 $(sha256sum "$f" | cut -c1-16)…)"
  # se guardan los 3 últimos de esta herramienta (el VPS limpio, el user 2026-12-26); los demás
  # respaldos no se tocan
  ls -1t "$BACKUPS"/ids-maat-actualizar-*.tar.gz 2>/dev/null | tail -n +4 | xargs -r rm -f --
}

guardar_anterior() {
  local d="$GUARDA/anterior"
  rm -rf "$d" && install -d -m 0700 "$d" "$d/systemd" || return 1
  cp -a "$ETC/imagenes.json" "$d/" || return 1
  cp -a "$LIB" "$d/ids-orq" || return 1
  cp -a "$SD"/ids-* "$d/systemd/" 2>/dev/null || true
  [ -f "$ETC/logrotate.conf" ] && { cp -a "$ETC/logrotate.conf" "$d/" || return 1; }
  return 0
}

instalar_fichero() {   # $1 = origen, $2 = destino, $3 = modo; con rename: el script en marcha no se pisa
  install -m "$3" "$1" "$2.nuevo" && mv -f "$2.nuevo" "$2"
}

poner_imagenes() {
  python3 - "$ETC/imagenes.json" "$SHA7" "$COMMIT" "$IMG" "$IMG_DNS" "$IMG_WEB" "$VER" "$IMG_VPN" "$IMG_SUR" <<'PY'
import json, os, sys
p, sha7, commit, panel, dns, web, ver, vpn, suricata = sys.argv[1:10]
d = json.load(open(p, encoding="utf-8"))
if ver:                          # versión firmada: todas las imágenes son suyas
    d["dev"] = False
    d["version"] = ver
    d.pop("commit", None)
    d.setdefault("imagenes", {}).update(vpn=vpn, suricata=suricata)
else:
    d["dev"] = True              # imagen del panel construida aquí, sin firma
    d["version"] = "main-" + sha7
    d["commit"] = commit
d.setdefault("imagenes", {})["panel"] = panel
d["imagenes"]["dns"] = dns
d["imagenes"]["web"] = web
t = p + ".tmp"
with open(t, "w", encoding="utf-8") as f:
    json.dump(d, f, indent=1)
os.chmod(t, 0o644)
os.replace(t, p)
PY
}

instalar_commit() {
  local u
  install -d -m 0755 "$LIB" "$LIB/plantillas" "$SD" || return 1
  instalar_fichero "$SRC/orquestador/ids_orq.py" "$LIB/ids_orq.py" 0755 || return 1
  instalar_fichero "$SRC/orquestador/ids-actualizar.sh" "$LIB/ids-actualizar.sh" 0755 || return 1
  if [ -f "$SRC/orquestador/ids-respaldo.sh" ]; then
    instalar_fichero "$SRC/orquestador/ids-respaldo.sh" "$LIB/ids-respaldo.sh" 0755 || return 1
  fi
  install -m 0644 "$SRC"/orquestador/plantillas/*.tmpl "$LIB/plantillas/" || return 1
  for u in "$SRC"/host/systemd/*; do install -m 0644 "$u" "$SD/" || return 1; done
  install -m 0644 "$SRC/host/logrotate/ids-maat.conf" "$ETC/logrotate.conf" || return 1
  poner_imagenes >>"$LOG" 2>&1 || return 1
  systemctl daemon-reload >>"$LOG" 2>&1 || return 1
  # el respaldo diario (QA D-16) llega también a los servidores ya instalados; un fallo aquí no
  # tumba la actualización, solo queda en el log
  if [ -f "$SD/ids-respaldo.timer" ]; then
    systemctl enable --now ids-respaldo.timer >>"$LOG" 2>&1 || log "aviso: no se pudo activar ids-respaldo.timer"
  fi
}

reiniciar_orq() {
  local i
  systemctl restart ids-orq >>"$LOG" 2>&1 || return 1
  for ((i = 0; i < ESPERA_ORQ_S; i++)); do
    "$IDS_ORQ" estado >/dev/null 2>>"$LOG" && return 0
    sleep 1
  done
  return 1
}

aplicar_panel() {
  "$IDS_ORQ" panel aplicar >>"$LOG" 2>&1 || return 1
  [ -z "$(web_instalado)" ] || "$IDS_ORQ" web aplicar >>"$LOG" 2>&1
}

restaurar_anterior() {
  local d="$GUARDA/anterior"
  [ -d "$d/ids-orq" ] && [ -f "$d/imagenes.json" ] || return 1
  cp -a "$d/imagenes.json" "$ETC/imagenes.json.nuevo" && mv -f "$ETC/imagenes.json.nuevo" "$ETC/imagenes.json" || return 1
  # el directorio entero se cambia con rename: este script, si es el de $LIB, sigue leyendo el viejo
  rm -rf "$LIB.nuevo" && cp -a "$d/ids-orq" "$LIB.nuevo" || return 1
  rm -rf "$LIB" && mv "$LIB.nuevo" "$LIB" || return 1
  cp -a "$d/systemd/." "$SD/" 2>>"$LOG" || return 1
  if [ -f "$d/logrotate.conf" ]; then cp -a "$d/logrotate.conf" "$ETC/logrotate.conf" || return 1; fi
  systemctl daemon-reload >>"$LOG" 2>&1 || return 1
  reiniciar_orq || return 1
  aplicar_panel || return 1
}

# Lo del host que instala install.sh y este botón NO toca (fail2ban, journald, sysctl, módulos):
# si el commit lo trae distinto de lo instalado, se avisa al terminar (revisión 2026-10-15, R1).
# Solo compara lo que el commit trae. Imprime los nombres separados por «, » (nada = al día).
host_pendiente() {
  local dueno c=() IFS
  dueno=$(sed -n 's/^IGNOREIP_DUENO=//p' "$ETC/ids.conf" 2>/dev/null | head -n1)
  distinto() { [ -f "$1" ] && ! cmp -s "$1" "$2"; }
  if { [ -f "$SRC/host/fail2ban/jail.d/10-ids.local.tmpl" ] \
         && ! sed "s|@@IGNOREIP_DUENO@@|${dueno}|" "$SRC/host/fail2ban/jail.d/10-ids.local.tmpl" \
              | cmp -s - "$R/etc/fail2ban/jail.d/10-ids.local"; } \
     || distinto "$SRC/host/fail2ban/filter.d/ids-vpn.conf" "$R/etc/fail2ban/filter.d/ids-vpn.conf" \
     || distinto "$SRC/host/fail2ban/filter.d/sshd.local.tmpl" "$R/etc/fail2ban/filter.d/sshd.local"; then
    c+=(fail2ban)
  fi
  distinto "$SRC/host/journald/90-ids.conf" "$R/etc/systemd/journald.conf.d/90-ids.conf" && c+=(journald)
  distinto "$SRC/host/sysctl/90-ids.conf" "$R/etc/sysctl.d/90-ids.conf" && c+=(sysctl)
  distinto "$SRC/host/modules/ids.conf" "$R/etc/modules-load.d/ids.conf" && c+=("módulos del kernel")
  IFS=,
  printf '%s' "${c[*]}" | sed 's/,/, /g'
}

podar_imagenes() {   # quedan la imagen nueva y la anterior (para volver atrás a mano)
  local img parte nueva anterior
  for parte in panel dns web; do
    se_construye "$parte" || continue   # sin cambios: se deja también la anterior
    case "$parte" in
      panel) nueva="$IMG"; anterior="$IMG_ANTES" ;;
      dns) nueva="$IMG_DNS"; anterior="$DNS_ANTES" ;;
      web) nueva="$IMG_WEB"; anterior="$WEB_ANTES" ;;
    esac
    docker image ls "ids-maat-$parte" --format '{{.Repository}}:{{.Tag}}' 2>/dev/null | grep ':main-' \
    | while read -r img; do
        [ "$img" = "$nueva" ] || [ "$img" = "$anterior" ] && continue
        docker image rm "$img" >>"$LOG" 2>&1 && log "imagen vieja borrada: $img"
      done
  done
  # los 3 últimos logs, como los respaldos (el VPS limpio, el user 2026-12-26)
  ls -1t "$GUARDA"/*.log 2>/dev/null | tail -n +4 | xargs -r rm -f --
  return 0
}

# ---- argumentos ------------------------------------------------------------------------------
case "${1:-}" in
  ""|-h|--help) uso; exit 0 ;;
  --pedido) leer_pedido; MODO=pedido ;;
  *) COMMIT="$1"; QUIEN="${2:-root}"; ID="manual-$TS"; MODO=manual ;;
esac
if [[ "$COMMIT" =~ ^v([0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4})$ ]]; then
  VER="${BASH_REMATCH[1]}"
  NOMBRES[0]="descargar y comprobar la firma"
elif ! [[ "$COMMIT" =~ ^[0-9a-f]{7,40}$ ]]; then
  echo "versión o commit inválido: '$COMMIT' (vX.Y.Z, o 7 a 40 hex en minúsculas)" >&2; exit 2
fi
QUIEN=$(printf '%s' "$QUIEN" | tr -c 'A-Za-z0-9_:.@-' '_' | cut -c1-64)
[ "$(id -u)" = 0 ] || [ -n "$R" ] || { echo "hay que ser root" >&2; exit 2; }
command -v git >/dev/null || { echo "falta git (apt-get install git)" >&2; exit 2; }

install -d -m 0700 "$GUARDA" || exit 2
exec 9>"$GUARDA/.cerrojo"
flock -n 9 || { echo "ya hay una actualización en curso" >&2; exit 1; }
DESDE=$(lo_instalado)
IMG_ANTES=$(panel_instalado)
DNS_ANTES=$(dns_instalado)
WEB_ANTES=$(web_instalado)
log "actualización $ID pedida por $QUIEN: ${DESDE:-?} -> $COMMIT"
escribir_avance en_curso "Empezando…"
CANAL=$(leer_canal)

# 1. descargar ------------------------------------------------------------------------------
empezar 0
case "$CANAL" in
  estable|canario|pruebas) ;;
  *) abortar "CANAL=$CANAL en ids.conf no es estable, canario ni pruebas (ids-orq canal estable)" ;;
esac
if [ -n "$VER" ]; then
  descargar_version
else
# La puerta de verdad está aquí, no en el panel: un panel comprometido no puede colar código sin firmar
[ "$CANAL" = pruebas ] || abortar "este servidor es del canal $CANAL y solo instala versiones firmadas (vX.Y.Z); para instalar commits de main, en la consola: ids-orq canal pruebas"
preparar_repo
COMPLETO=$(git -C "$SRC" rev-parse -q --verify "$COMMIT^{commit}" 2>>"$LOG") || abortar "el commit $COMMIT no está en GitHub"
git -C "$SRC" merge-base --is-ancestor "$COMPLETO" "origin/$RAMA" 2>>"$LOG" || abortar "el commit $COMMIT no es de la rama $RAMA"
# QA O-01 (2026-11-14): lo que pide el panel solo AVANZA. Un panel comprometido (o un pedido viejo)
# podía llevar el servidor a un commit de main anterior al instalado, con los fallos que ya se
# arreglaron. Reinstalar el mismo commit sí vale (reparar); volver atrás, solo a mano en la consola.
# Con una release instalada (sin commit) o un commit que ya no está en la historia no se puede
# comparar y se deja pasar, como antes.
if [ "$MODO" = pedido ] && [[ "$DESDE" =~ ^[0-9a-f]{7,40}$ ]]; then
  INSTALADO=$(git -C "$SRC" rev-parse -q --verify "$DESDE^{commit}" 2>/dev/null) || INSTALADO=""
  if [ -n "$INSTALADO" ] && [ "$INSTALADO" != "$COMPLETO" ] \
     && git -C "$SRC" merge-base --is-ancestor "$COMPLETO" "$INSTALADO" 2>>"$LOG"; then
    abortar "el commit ${COMPLETO:0:7} es anterior al instalado (${INSTALADO:0:7}): desde el panel solo se avanza; para volver atrás, en la consola del servidor: ids-actualizar.sh ${COMPLETO:0:7}"
  fi
fi
exigir_ci "$COMPLETO"
git -C "$SRC" checkout -q --force --detach "$COMPLETO" >>"$LOG" 2>&1 || abortar "no se pudo preparar el commit"
git -C "$SRC" clean -q -fdx >>"$LOG" 2>&1 || true
COMMIT="$COMPLETO"
SHA7="${COMMIT:0:7}"
IMG="ids-maat-panel:main-$SHA7"
IMG_DNS="ids-maat-dns:main-$SHA7"
IMG_WEB="ids-maat-web:main-$SHA7"
log "commit $SHA7: $(git -C "$SRC" log -1 --format=%s | cut -c1-100)"
fi
SHA7="${SHA7:-$COMMIT}"          # de aquí en adelante, lo que se enseña: sha corto o vX.Y.Z
hecho

# 2. validar --------------------------------------------------------------------------------
empezar 1
FICHEROS=(orquestador/ids_orq.py orquestador/ids-actualizar.sh host/logrotate/ids-maat.conf
          host/systemd/ids-orq.service host/systemd/ids-actualizar.service)
[ -n "$VER" ] || FICHEROS+=(images/build.sh images/panel/Dockerfile images/dns/Dockerfile images/web/Dockerfile)
for f in "${FICHEROS[@]}"; do
  [ -f "$SRC/$f" ] || abortar "al commit le falta $f"
done
ls "$SRC"/orquestador/plantillas/*.tmpl >/dev/null 2>&1 || abortar "al commit le faltan las plantillas del orquestador"
python3 "$SRC/orquestador/ids_orq.py" --help >/dev/null 2>>"$LOG" || abortar "el ids_orq.py del commit no arranca"
bash -n "$SRC/orquestador/ids-actualizar.sh" 2>>"$LOG" || abortar "el ids-actualizar.sh del commit tiene errores de sintaxis"
decidir_partes
hecho

# 3. construir ------------------------------------------------------------------------------
empezar 2
if [ -n "$VER" ]; then
  for img in "$IMG" "$IMG_DNS" "$IMG_WEB" "$IMG_VPN" "$IMG_SUR"; do
    docker pull -q "$img" >>"$LOG" 2>&1 || abortar "no se pudo descargar la imagen ${img%%@*} de v$VER (detalle en $LOG)"
  done
else
for parte in ${CONSTRUIR[@]+"${CONSTRUIR[@]}"}; do
  log "construyendo ids-maat-$parte:main-$SHA7"
  VERSION="main-$SHA7" bash "$SRC/images/build.sh" "$parte" "main-$SHA7" >>"$LOG" 2>&1 \
    || abortar "falló la construcción de la imagen $parte (detalle en $LOG)"
done
fi
hecho

# 4. respaldo -------------------------------------------------------------------------------
empezar 3
respaldar || abortar "no se pudo hacer el respaldo"
guardar_anterior || abortar "no se pudo guardar una copia de lo instalado"
hecho

# 5-7. instalar, reiniciar y recrear (con vuelta atrás) -------------------------------------
empezar 4
instalar_commit || revertir "no se pudo instalar el orquestador nuevo"
hecho
empezar 5
[ "$ORQ_CAMBIA" = 0 ] || reiniciar_orq || revertir "ids-orq no contesta con el orquestador nuevo"
hecho
empezar 6
aplicar_panel || revertir "el panel o la web no quedaron sanos"
hecho

# 8. DNS de los puntos: sin vuelta atrás (el panel y el orquestador nuevos ya están bien) --------
empezar 7
if dns_toca && ! reconciliar_dns; then
  ESTADOS[7]=fallo
  AVISO_DNS="no se pudo recrear el DNS de algún punto (detalle en $LOG); ids-orq lo reintenta al arrancar o a mano con «ids-orq dns reconciliar»"
  log "AVISO: $AVISO_DNS"
else
  hecho
fi

podar_imagenes
# «anterior» solo sirve para volver atrás DURANTE esta actualización: ya terminó bien, fuera
# (el user, 2026-12-26: el VPS limpio). La siguiente la vuelve a crear al empezar.
PEND=$(host_pendiente || true)
rm -rf -- "$GUARDA/anterior" "$GUARDA/version"
log "listo: panel y orquestador en $SHA7"
MSG="Actualizado a $SHA7." DMSG="actualizado a $SHA7"
if [ -n "$AVISO_DNS" ]; then
  MSG="$MSG Aviso: $AVISO_DNS."
  DMSG="$DMSG; $AVISO_DNS"
fi
if [ -n "$PEND" ]; then
  log "AVISO: host sin actualizar ($PEND): este botón no lo toca; vuelve a ejecutar install.sh"
  MSG="$MSG Aviso: host sin actualizar ($PEND): vuelve a ejecutar install.sh."
  DMSG="$DMSG; host sin actualizar ($PEND): vuelve a ejecutar install.sh"
fi
escribir_avance ok "$MSG"
diario OK "$DMSG"
exit 0
