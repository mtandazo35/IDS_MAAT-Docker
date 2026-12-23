#!/bin/bash
# Pruebas de despliegue con imágenes y orquestador simulados.
set -euo pipefail
cd "$(dirname "$0")/.."
REPO="$PWD"
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
export IDS_RAIZ="$T/raiz" LLAMADAS="$T/llamadas" PATH="$T/bin:$PATH"
export MOCK_SRC="$T/codigo"
mkdir -p "$T/bin" "$IDS_RAIZ/etc/ids-maat" "$IDS_RAIZ/root/ids-maat"
mkdir -p "$MOCK_SRC/images" "$IDS_RAIZ/root/IDS_MAAT-Docker"
printf 'PUERTO_PANEL=5637\n' > "$IDS_RAIZ/etc/ids-maat/ids.conf"

cat > "$T/bin/docker" <<'SH'
#!/bin/bash
set -euo pipefail
echo "docker $*" >> "$LLAMADAS"
case "$1 $2" in
  'image inspect')
    if [ "${3:-}" = -f ]; then
      case "$4:$5" in
        *ids-maat.api-min*) case "$5" in panel:incompatible) echo 2 ;; *) echo 1 ;; esac ;;
        *ids-maat.api*) case "$5" in panel:incompatible) echo 2 ;; *) echo 1 ;; esac ;;
        *ids-maat.datos*) case "$5" in panel:nuevo) echo 2 ;; *) echo 1 ;; esac ;;
      esac
    fi
    ;;
  'run --rm')
    case "$*" in *web:incompatible*) echo '{"api_requerida":3}' ;; *) echo '{"api_requerida":1}' ;; esac
    ;;
  *) echo "docker falso: llamada inesperada $*" >&2; exit 1 ;;
esac
SH
cat > "$T/bin/ids-orq" <<'SH'
#!/bin/bash
echo "orq $*" >> "$LLAMADAS"
exit "${ORQ_RC:-0}"
SH
cat > "$T/bin/curl" <<'SH'
#!/bin/bash
case "$*" in
  */api/v1/salud) [ "${API_CAIDA:-0}" = 0 ] || exit 22; echo '{"ok":true}' ;;
  */app/) echo 'interfaz' ;;
  *) exit 1 ;;
esac
SH
cat > "$T/bin/git" <<'SH'
#!/bin/bash
case "$3" in
  rev-parse) echo 1111111111111111111111111111111111111111 ;;
  archive) tar -c -C "$MOCK_SRC" . ;;
  *) exit 1 ;;
esac
SH
cat > "$MOCK_SRC/images/build.sh" <<'SH'
#!/bin/bash
exit 0
SH
chmod +x "$T/bin/docker" "$T/bin/ids-orq" "$T/bin/curl" "$T/bin/git"

reiniciar() {
  printf '%s\n' '{"v":1,"imagenes":{"panel":"panel:viejo","web":"web:vieja"}}' > "$IDS_RAIZ/etc/ids-maat/imagenes.json"
  rm -f "$IDS_RAIZ/etc/ids-maat/imagenes.anterior.json"
  : > "$LLAMADAS"
}
valor() {
  python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["imagenes"][sys.argv[2]])' "$IDS_RAIZ/etc/ids-maat/imagenes.json" "$1"
}
ejecutar() { local s="$1"; shift; bash "$REPO/scripts/despliegue/$s" "$@"; }
exigir() { "$@" || { echo "FALLÓ: $*" >&2; exit 1; }; }

reiniciar
ejecutar deploy-frontend.sh --imagen web:nueva
exigir test "$(valor panel)" = panel:viejo
exigir test "$(valor web)" = web:nueva
exigir grep -qx 'orq web aplicar' "$LLAMADAS"
if grep -q 'orq panel aplicar' "$LLAMADAS"; then echo 'FALLÓ: web tocó panel' >&2; exit 1; fi
ejecutar rollback-frontend.sh
exigir test "$(valor web)" = web:vieja
echo 'PASÓ: despliegue y rollback de web sin tocar panel'

reiniciar
ejecutar deploy-backend.sh --imagen panel:nuevo
exigir test "$(valor web)" = web:vieja
exigir test "$(valor panel)" = panel:nuevo
exigir grep -qx 'orq panel aplicar' "$LLAMADAS"
if grep -q 'orq web aplicar' "$LLAMADAS"; then echo 'FALLÓ: panel tocó web' >&2; exit 1; fi
if ejecutar rollback-backend.sh; then echo 'FALLÓ: aceptó datos anteriores' >&2; exit 1; fi
exigir test "$(valor panel)" = panel:nuevo
ejecutar rollback-backend.sh --forzar
exigir test "$(valor panel)" = panel:viejo
echo 'PASÓ: panel independiente y protección de datos en rollback'

reiniciar
if ejecutar deploy-frontend.sh --imagen web:incompatible; then echo 'FALLÓ: aceptó API incompatible' >&2; exit 1; fi
exigir test "$(valor web)" = web:vieja
if grep -q 'orq ' "$LLAMADAS"; then echo 'FALLÓ: aplicó una imagen incompatible' >&2; exit 1; fi
if ejecutar rollback-frontend.sh; then echo 'FALLÓ: aceptó rollback sin anterior' >&2; exit 1; fi
echo 'PASÓ: incompatibilidad y ausencia de referencia anterior'

reiniciar
if ejecutar deploy-backend.sh --imagen panel:incompatible; then echo 'FALLÓ: aceptó panel incompatible' >&2; exit 1; fi
exigir test "$(valor panel)" = panel:viejo
if grep -q 'orq ' "$LLAMADAS"; then echo 'FALLÓ: aplicó panel incompatible' >&2; exit 1; fi
echo 'PASÓ: panel incompatible no se aplica'

reiniciar
if ORQ_RC=1 ejecutar deploy-frontend.sh --imagen web:nueva; then echo 'FALLÓ: ignoró error del orquestador' >&2; exit 1; fi
exigir test "$(valor web)" = web:vieja
echo 'PASÓ: fallo del orquestador restaura la referencia'

reiniciar
ejecutar healthcheck.sh
if API_CAIDA=1 ejecutar healthcheck.sh; then echo 'FALLÓ: API caída pasó salud' >&2; exit 1; fi
echo 'PASÓ: salud detecta backend caído'

reiniciar
if ORQ_RC=1 ejecutar deploy-all.sh --commit 1111111; then echo 'FALLÓ: deploy-all continuó tras fallar el backend' >&2; exit 1; fi
if grep -q 'orq web aplicar' "$LLAMADAS"; then echo 'FALLÓ: deploy-all aplicó web' >&2; exit 1; fi
echo 'PASÓ: deploy-all se detiene al fallar el backend'
