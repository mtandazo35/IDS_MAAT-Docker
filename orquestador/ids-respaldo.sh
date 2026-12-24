#!/bin/bash
# ids-maat — respaldo diario (QA D-16, 2026-12-21). Lo lanza ids-respaldo.timer cada día.
#
#   ids-respaldo.sh            un respaldo ahora (lo que hace la unidad)
#   ids-respaldo.sh --help
#
# Antes solo se respaldaba al pulsar «Actualizar»: si se perdía el disco, se perdían el histórico de
# cada punto, la configuración, los usuarios y la PKI. Deja en /root/backups/ un
# ids-maat-diario-<fecha>.tar.gz (0600) con:
#   - /etc/ids-maat SIN master.key (la clave va aparte: el mismo tar no lleva los secretos y la llave);
#   - conf/ y estado/ del panel, y el historial.db de cada punto;
#   - /srv/ids/estado (orq.db incluida), pki, puntos, fw y core; las unidades ids-*.
# Las bases SQLite se copian con la API de respaldo de SQLite (nunca con cp: en WAL saldrían a
# medias) y como el USUARIO DUEÑO de cada base: si root abriera una base del panel, los -wal/-shm
# que se crearan serían de root y el panel dejaría de poder escribir (DATOS §1.1).
# No guarda los eve.json (se reconstruyen solos en el historial y ocupan mucho).
#
# Variables (en /etc/ids-maat/respaldo.env, opcional):
#   IDS_RESPALDO_DIAS=7        cuántos diarios se guardan
#   IDS_RESPALDO_LIBRE_MB=2048 espacio que tiene que quedar libre DESPUÉS del respaldo; si no, no
#                              se hace (se anota y se intenta mañana): un respaldo no puede llenar
#                              el disco de un servidor que analiza tráfico
#   IDS_RESPALDO_DIR=/root/backups
# El resultado (ok/fallo, tamaño, motivo) va a /srv/ids/estado/orq.jsonl como «sistema.respaldo».
set -uo pipefail

R="${IDS_RAIZ:-}"    # prefijo de rutas: solo las pruebas lo cambian
CONF_ENV="$R/etc/ids-maat/respaldo.env"
# shellcheck disable=SC1090
[ -f "$CONF_ENV" ] && . "$CONF_ENV"
DIAS="${IDS_RESPALDO_DIAS:-7}"
LIBRE_MB="${IDS_RESPALDO_LIBRE_MB:-2048}"
DIR="${IDS_RESPALDO_DIR:-$R/root/backups}"
DIARIO="$R/srv/ids/estado/orq.jsonl"
ETC="$R/etc/ids-maat"
SD="$R/etc/systemd/system"
TS=$(date -u +%Y%m%dT%H%M%SZ)
NOMBRE="ids-maat-diario-$TS.tar.gz"

case "${1:-}" in
  -h|--help) sed -n '2,25p' "$0"; exit 0 ;;
  "") ;;
  *) echo "uso: $0 [--help]" >&2; exit 2 ;;
esac

anotar() {   # $1 = OK | FALLO, $2 = mensaje
  install -d -m 0700 "$(dirname "$DIARIO")" 2>/dev/null || true
  python3 - "$DIARIO" "$1" "$2" <<'PY' 2>/dev/null || true
import json, sys, time
p, codigo, msg = sys.argv[1:4]
with open(p, "a", encoding="utf-8") as f:
    f.write(json.dumps({"ts": int(time.time()), "orden": "sistema.respaldo", "codigo": codigo,
                        "mensaje": msg, "quien": "ids-respaldo.timer"}, ensure_ascii=False) + "\n")
PY
  echo "$2"
}

fallar() { anotar FALLO "$1"; rm -rf "${TMP:-}"; exit 1; }

[[ "$DIAS" =~ ^[0-9]+$ ]] && [ "$DIAS" -ge 1 ] || fallar "IDS_RESPALDO_DIAS no válido: '$DIAS'"
[[ "$LIBRE_MB" =~ ^[0-9]+$ ]] || fallar "IDS_RESPALDO_LIBRE_MB no válido: '$LIBRE_MB'"
install -d -m 0700 "$DIR" || fallar "no se pudo crear $DIR"

# --- espacio: lo que se va a copiar, comprimido a ojo a la mitad, más el margen ----------------
bases=()
while IFS= read -r -d '' b; do bases+=("$b"); done < <(find "$R/srv/ids/panel/nodos" "$R/srv/ids/estado" \
  -maxdepth 2 -name '*.db' -type f -print0 2>/dev/null)
estimado_kb=$(du -sck "${bases[@]}" "$R/srv/ids/panel/conf" "$R/srv/ids/panel/estado" 2>/dev/null | tail -1 | cut -f1)
estimado_mb=$(( (${estimado_kb:-0} / 1024) / 2 + 1 ))
libre_mb=$(df -Pm "$DIR" | awk 'NR==2 {print $4}')
if [ $(( libre_mb - 2 * estimado_mb )) -lt "$LIBRE_MB" ]; then
  fallar "no se hizo el respaldo diario: quedan ${libre_mb} MB libres en $DIR y harían falta unos $(( 2 * estimado_mb )) MB más el margen de ${LIBRE_MB} MB"
fi

# El temporal NO puede ir en $DIR: cada base se copia como su dueño (ids-panel) y /root es 0700, así que
# ese usuario no llega y SQLite da «unable to open database file» (el diario no se hizo nunca hasta
# el 2026-12-24). /var/tmp está en disco, no en RAM; lo de dentro solo lo lee el dueño de cada base.
TMPB="$R/var/tmp"
install -d -m 1777 "$TMPB" || fallar "no se pudo crear $TMPB"
libre_mb=$(df -Pm "$TMPB" | awk 'NR==2 {print $4}')
if [ $(( libre_mb - 2 * estimado_mb )) -lt "$LIBRE_MB" ]; then
  fallar "no se hizo el respaldo diario: quedan ${libre_mb} MB libres en $TMPB para las copias"
fi
TMP=$(mktemp -d "$TMPB/ids-respaldo-XXXXXX") || fallar "no se pudo crear el temporal en $TMPB"
chmod 0711 "$TMP"

# --- bases SQLite: API de respaldo, como su dueño ----------------------------------------------
copiar_base() {   # $1 = base; la copia va a $TMP/bd/<ruta sin la raíz>
  local b="$1" rel dst uid gid
  rel="${b#"$R"/}"
  dst="$TMP/bd/$rel"
  uid=$(stat -c %u "$b") && gid=$(stat -c %g "$b") || return 1
  install -d -o "$uid" -g "$gid" -m 0700 "$(dirname "$dst")" || return 1
  local py='import sqlite3, sys
src = sqlite3.connect("file:%s?mode=ro" % sys.argv[1], uri=True, timeout=60)
dst = sqlite3.connect(sys.argv[2])
with dst:
    src.backup(dst)
ok = dst.execute("PRAGMA quick_check").fetchone()[0]
dst.close(); src.close()
sys.exit(0 if ok == "ok" else 3)'
  if [ "$uid" = "$(id -u)" ]; then
    nice -n 15 python3 -c "$py" "$b" "$dst"
  else
    nice -n 15 setpriv --reuid="$uid" --regid="$gid" --clear-groups python3 -c "$py" "$b" "$dst"
  fi
}
for b in "${bases[@]}"; do
  copiar_base "$b" || fallar "no se pudo copiar la base $b (o la copia no pasó PRAGMA quick_check)"
done

# --- el resto, como en el respaldo de «Actualizar», sin las bases (van copiadas arriba) ---------
rutas=()
for r in "$ETC" "$R/srv/ids/panel/conf" "$R/srv/ids/panel/estado" "$R/srv/ids/estado" "$R/srv/ids/pki" \
         "$R/srv/ids/puntos" "$R/srv/ids/fw" "$R/srv/ids/core" "$R/usr/local/lib/ids-orq"; do
  [ -e "$r" ] && rutas+=("$r")
done
ls "$SD"/ids-* >/dev/null 2>&1 && rutas+=("$SD"/ids-*)
f="$DIR/$NOMBRE"
# en dos pasos: los ficheros SIN las bases vivas (el *.db de un exclude también taparía las copias
# buenas de bd/), y luego bd/ con las copias hechas por SQLite
umask 077
# tar sale con 1 si un fichero cambió mientras lo leía (normal en estado/: se escribe a menudo); solo
# 2 o más es un fallo
nice -n 15 tar -cf "$f.tar" --exclude=ids-maat/master.key --exclude='*.db' --exclude='*.db-wal' \
    --exclude='*.db-shm' "${rutas[@]}" 2>/dev/null
[ $? -le 1 ] || { rm -f "$f.tar"; fallar "falló el tar del respaldo"; }
nice -n 15 tar -rf "$f.tar" -C "$TMP" bd && nice -n 15 gzip -c "$f.tar" > "$f.parcial" \
  || { rm -f "$f.tar" "$f.parcial"; fallar "falló el tar del respaldo"; }
rm -f "$f.tar"
tar -tzf "$f.parcial" >/dev/null 2>&1 || { rm -f "$f.parcial"; fallar "el tar del respaldo no se puede leer"; }
if tar -tzf "$f.parcial" | grep -E '(^|/)master\.key$' >/dev/null; then
  rm -f "$f.parcial"
  fallar "el respaldo llevaba la clave maestra: borrado"
fi
mv -f "$f.parcial" "$f"
rm -rf "$TMP"; TMP=""

# --- retención: solo los diarios de esta herramienta ------------------------------------------
ls -1t "$DIR"/ids-maat-diario-*.tar.gz 2>/dev/null | tail -n +"$(( DIAS + 1 ))" | xargs -r rm -f --

anotar OK "respaldo diario $f ($(du -h "$f" | cut -f1), ${#bases[@]} bases, sha256 $(sha256sum "$f" | cut -c1-16)…); se guardan $DIAS"
