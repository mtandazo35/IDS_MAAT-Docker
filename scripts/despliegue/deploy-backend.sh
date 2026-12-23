#!/bin/bash
# Despliegue independiente de las imágenes del núcleo.
set -euo pipefail

R="${IDS_RAIZ:-}"
ETC="$R/etc/ids-maat"
ACTUAL="$ETC/imagenes.json"
ANTERIOR="$ETC/imagenes.anterior.json"
SRC="$R/root/IDS_MAAT-Docker"
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ACCION="$(basename "$0")"

fallar() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
log() { printf '%s\n' "$*"; }

[ "$(id -u)" = 0 ] || [ -n "$R" ] || fallar "hay que ser root"
mkdir -p "$R/root/ids-maat" "$ETC"
exec > >(tee -a "$R/root/ids-maat/despliegue-$(date +%Y%m%d).log") 2>&1

leer_ref() {
  python3 -c 'import json,sys; d=json.load(open(sys.argv[1], encoding="utf-8")); v=d.get("imagenes", {}).get(sys.argv[2], ""); print(v if isinstance(v,str) else "")' "$ACTUAL" "$1"
}
leer_anterior() {
  [ -f "$ANTERIOR" ] || return 0
  python3 -c 'import json,sys; d=json.load(open(sys.argv[1], encoding="utf-8")); v=d.get(sys.argv[2], ""); print(v if isinstance(v,str) else "")' "$ANTERIOR" "$1"
}
etiqueta() {
  local valor
  valor=$(docker image inspect -f "{{ index .Config.Labels \"ids-maat.$2\" }}" "$1") || return 1
  [[ "$valor" =~ ^[0-9]+$ ]] || { log "Etiqueta ids-maat.$2 ausente o inválida en $1"; return 1; }
  printf '%s\n' "$valor"
}
compatible() {
  local panel="$1" web="$2" api minimo requerida
  [ -n "$panel" ] && [ -n "$web" ] || { log "Falta la imagen del panel o de la web"; return 1; }
  api=$(etiqueta "$panel" api) || return 1
  minimo=$(etiqueta "$panel" api-min) || return 1
  requerida=$(docker run --rm --network none --entrypoint cat "$web" /usr/share/ids-web/ids-web.json | python3 -c 'import json,sys; v=json.load(sys.stdin)["api_requerida"]; assert type(v) is int and v >= 0; print(v)') || return 1
  if (( 10#$minimo > 10#$api || 10#$requerida < 10#$minimo || 10#$requerida > 10#$api )); then
    log "API incompatible: web requiere $requerida; panel admite $minimo a $api"
    return 1
  fi
  log "API compatible: web $requerida, panel $minimo a $api"
}
preparar_imagen() {
  local ref="$1"
  [[ "$ref" =~ ^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}$ ]] || fallar "referencia de imagen inválida"
  docker image inspect "$ref" >/dev/null 2>&1 || docker pull "$ref" || fallar "no se pudo obtener $ref"
}
guardar_y_aplicar() {
  local parte="$1" ref="$2" previa="$3" datos_actuales datos_previos
  python3 -c '
import json, os, sys
p, parte, ref = sys.argv[1:]
d = json.load(open(p, encoding="utf-8")) if os.path.exists(p) else {}
if ref: d[parte] = ref
else: d.pop(parte, None)
with open(p + ".nuevo", "w", encoding="utf-8") as f: json.dump(d, f, indent=1); f.write("\n")
os.chmod(p + ".nuevo", 0o644)
os.replace(p + ".nuevo", p)
' "$ANTERIOR" "$parte" "$previa"
  cp -p "$ACTUAL" "$ACTUAL.copia"
  python3 -c '
import json, os, sys
p, parte, ref = sys.argv[1:]
d = json.load(open(p, encoding="utf-8")); d["imagenes"][parte] = ref
with open(p + ".nuevo", "w", encoding="utf-8") as f: json.dump(d, f, indent=1); f.write("\n")
os.chmod(p + ".nuevo", 0o644)
os.replace(p + ".nuevo", p)
' "$ACTUAL" "$parte" "$ref"
  if ! ids-orq "$parte" aplicar; then
    if [ "$parte" = panel ]; then
      datos_actuales=$(etiqueta "$ref" datos) || fallar "falló el panel y no se conoce su formato de datos; no se restaura automáticamente"
      datos_previos=$(etiqueta "$previa" datos) || fallar "falló el panel y no se conoce el formato anterior; no se restaura automáticamente"
      if (( 10#$datos_previos < 10#$datos_actuales )); then
        fallar "falló el panel tras un posible cambio de datos; no se restaura automáticamente"
      fi
    fi
    cp -p "$ACTUAL.copia" "$ACTUAL.nuevo"
    mv -f "$ACTUAL.nuevo" "$ACTUAL"
    ids-orq "$parte" aplicar || log "No se pudo reaplicar la imagen anterior"
    fallar "falló la aplicación de $parte; se restauró imagenes.json"
  fi
  log "$parte aplicado: $ref"
}
construir() {
  local parte="$1" commit="$2" completo corto tmp ref
  [[ "$commit" =~ ^[0-9a-fA-F]{7,40}$ ]] || fallar "el commit debe ser un SHA hexadecimal"
  completo=$(git -C "$SRC" rev-parse --verify "$commit^{commit}") || fallar "commit desconocido"
  corto="${completo:0:12}"
  ref="ids-maat-$parte:despliegue-$corto"
  tmp=$(mktemp -d "$R/root/ids-maat/codigo.XXXXXXXX")
  if ! git -C "$SRC" archive "$completo" | tar -x -C "$tmp"; then
    rm -rf "$tmp"; fallar "no se pudo extraer el commit"
  fi
  if ! VERSION="despliegue-$corto" bash "$tmp/images/build.sh" "$parte" "despliegue-$corto" >&2; then
    rm -rf "$tmp"; fallar "falló la construcción de $parte"
  fi
  rm -rf "$tmp"
  printf '%s\n' "$ref"
}
desplegar() {
  local parte="$1" modo="${2:-}" valor="${3:-}" ref actual panel web
  if [ "$#" -eq 1 ]; then
    modo=--commit
    valor=$(git -C "$SRC" rev-parse --verify 'HEAD^{commit}') || fallar "no se pudo leer el commit instalado"
    set -- "$parte" "$modo" "$valor"
  fi
  [ "$#" -eq 3 ] || fallar "uso: $ACCION --commit <sha> | --imagen <ref>"
  case "$modo" in
    --commit) ref=$(construir "$parte" "$valor") ;;
    --imagen) ref="$valor"; preparar_imagen "$ref" ;;
    *) fallar "uso: $ACCION --commit <sha> | --imagen <ref>" ;;
  esac
  actual=$(leer_ref "$parte")
  panel=$(leer_ref panel); web=$(leer_ref web)
  if [ "$parte" = panel ]; then panel="$ref"; else web="$ref"; fi
  compatible "$panel" "$web" || fallar "despliegue rechazado por compatibilidad"
  guardar_y_aplicar "$parte" "$ref" "$actual"
}
revertir() {
  local parte="$1" forzar="${2:-}" previa actual panel web datos_nuevos datos_viejos
  [ "$#" -le 2 ] && { [ -z "$forzar" ] || { [ "$parte" = panel ] && [ "$forzar" = --forzar ]; }; } || fallar "opción de rollback inválida"
  previa=$(leer_anterior "$parte")
  [ -n "$previa" ] || fallar "no hay referencia anterior para $parte"
  preparar_imagen "$previa"
  actual=$(leer_ref "$parte")
  panel=$(leer_ref panel); web=$(leer_ref web)
  if [ "$parte" = panel ]; then
    panel="$previa"
    datos_nuevos=$(etiqueta "$actual" datos) || fallar "no se conoce el formato de datos instalado"
    datos_viejos=$(etiqueta "$previa" datos) || fallar "no se conoce el formato de datos anterior"
    if (( 10#$datos_viejos < 10#$datos_nuevos )) && [ "$forzar" != --forzar ]; then
      fallar "el formato de datos anterior es menor; use --forzar solo si acepta el riesgo"
    fi
  else
    web="$previa"
  fi
  compatible "$panel" "$web" || fallar "rollback rechazado por compatibilidad"
  guardar_y_aplicar "$parte" "$previa" "$actual"
}
salud() {
  local puerto esquema url panel web fallo=0
  puerto=$(python3 -c 'import re,sys; s=open(sys.argv[1], encoding="utf-8").read(); m=re.search(r"(?m)^PUERTO_PANEL=(\d+)$",s); print(m.group(1) if m else "5637")' "$ETC/ids.conf") || fallar "no se pudo leer ids.conf"
  esquema=http
  if [ -f "$R/srv/ids/tls/cert.pem" ] && [ -f "$R/srv/ids/tls/key.pem" ]; then esquema=https; fi
  url="$esquema://127.0.0.1:$puerto"
  if curl -ksSf --max-time 10 "$url/app/" >/dev/null; then log "Nginx: responde"; else log "Nginx: no responde"; fallo=1; fi
  if curl -ksSf --max-time 10 "$url/api/v1/salud" | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(d.get("ok") is not True)' ; then
    log "API: responde"
  else log "API: no responde"; fallo=1; fi
  panel=$(leer_ref panel); web=$(leer_ref web)
  compatible "$panel" "$web" || fallo=1
  return "$fallo"
}

case "$ACCION" in
  deploy-all.sh)
    [ "$#" -eq 0 ] || { [ "$#" -eq 2 ] && [ "$1" = --commit ]; } || fallar "uso: deploy-all.sh [--commit <sha>]"
    if [ "$#" -eq 0 ]; then
      commit=$(git -C "$SRC" rev-parse --verify 'HEAD^{commit}') || fallar "no se pudo leer el commit instalado"
      set -- --commit "$commit"
    fi
    bash "$DIR/deploy-backend.sh" "$@"
    bash "$DIR/deploy-frontend.sh" "$@"
    ;;
  healthcheck.sh) [ "$#" -eq 0 ] || fallar "healthcheck no acepta opciones"; salud ;;
  *)
    [ -f "$ACTUAL" ] || fallar "no existe $ACTUAL"
    exec 9>"$ETC/.despliegue.lock"
    flock -n 9 || fallar "hay otro despliegue en curso"
    case "$ACCION" in
      deploy-backend.sh) desplegar panel "$@" ;;
      deploy-frontend.sh) desplegar web "$@" ;;
      rollback-backend.sh) revertir panel "$@" ;;
      rollback-frontend.sh) revertir web "$@" ;;
      *) fallar "acción desconocida" ;;
    esac
    ;;
esac
