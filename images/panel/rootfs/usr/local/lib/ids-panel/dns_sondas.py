"""Sondas activas al DNS de cada punto (issue #15): lo que publica el orquestador y los avisos.

El orquestador pregunta al Unbound de cada punto cada 30 s (A por UDP y TCP, AAAA, un nombre
inexistente, DNSSEC válido y roto, un dominio de la RPZ) y deja el resultado en
/srv/ids/run/dns-sondas.json. Aquí se lee para la sección DNS y se avisa por Telegram al caer y al
recuperarse (el orquestador ya aplica la histéresis de 3 fallos / 3 aciertos)."""

import json
import os
import threading
import time
from pathlib import Path

ARCHIVO = Path(os.environ.get("IDS_DNS_SONDAS", "/srv/ids/run/dns-sondas.json"))
VIEJA_S = 120                 # sin ronda en 2 min: el orquestador no está sondeando ese punto
REINTENTO_S = 300             # un aviso que no llegó a Telegram se reintenta cada 5 min como mucho
NOMBRES = {"udp": "A por UDP", "tcp": "A por TCP", "aaaa": "AAAA", "nxdomain": "Nombre inexistente",
           "dnssec": "DNSSEC válido", "dnssec_roto": "DNSSEC roto", "rpz": "Bloqueo RPZ"}
_cache = {"clave": None, "datos": {}}
_lock = threading.Lock()


def leer():
    """dns-sondas.json cacheado por (mtime, tamaño)."""
    try:
        st = os.stat(ARCHIVO)
    except OSError:
        return {}
    clave = (str(ARCHIVO), st.st_mtime_ns, st.st_size)
    with _lock:
        if _cache["clave"] == clave:
            return _cache["datos"]
    try:
        datos = json.loads(ARCHIVO.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(datos, dict):
        datos = {}
    with _lock:
        _cache.update(clave=clave, datos=datos)
    return datos


def fila(pid, datos=None, ahora=None):
    """Lo que ve la sección DNS de un punto, o None si no hay sondas de él (DNS apagado o sin ronda
    todavía). `estado`: ok | caido | desconocido | sin-datos (ronda vieja)."""
    datos = leer() if datos is None else datos
    r = (datos.get("puntos") or {}).get(pid)
    if not isinstance(r, dict):
        return None
    ahora = int(time.time()) if ahora is None else ahora
    estado = r.get("estado") or "desconocido"
    if ahora - int(r.get("ts") or 0) > VIEJA_S:
        estado = "sin-datos"
    pruebas = []
    for clave, nombre in NOMBRES.items():
        p = (r.get("pruebas") or {}).get(clave)
        if isinstance(p, dict):
            pruebas.append({"clave": clave, "nombre": nombre, "r": str(p.get("r") or ""),
                            "detalle": str(p.get("detalle") or "")[:120], "ms": p.get("ms")})
    return {"estado": estado, "desde": r.get("desde"), "ultimo_acierto": r.get("ultimo_acierto"),
            "p50_ms": r.get("p50_ms"), "p95_ms": r.get("p95_ms"), "lenta": r.get("lenta") or "",
            "fallidas": [NOMBRES.get(x, x) for x in r.get("fallidas") or []],
            "ts": r.get("ts"), "pruebas": pruebas,
            "p95_aviso_ms": datos.get("p95_aviso_ms"), "p95_critico_ms": datos.get("p95_critico_ms")}


def _texto(pid, nombre, host, r, recuperado):
    donde = "%s / %s" % (host, nombre)
    if recuperado:
        return "✅ DNS [%s]: el resolutor vuelve a responder (3 aciertos seguidos)" % donde
    fallos = ", ".join("%s: %s" % (NOMBRES.get(k, k), (v or {}).get("detalle") or "fallo")
                       for k, v in (r.get("pruebas") or {}).items() if (v or {}).get("r") == "fallo")
    return ("⛔ DNS [%s]: el resolutor no responde (3 fallos seguidos)" % donde
            + (" — " + fallos[:600] if fallos else ""))


def avisar(ruta_estado, enviar_global, enviar_punto, nombre_de, host, datos=None, ahora=None):
    """Avisa por Telegram de cada cambio caído/recuperado. Recuerda en `ruta_estado` lo ya avisado; un
    aviso que no llega a ningún canal se reintenta (como mucho cada REINTENTO_S). Devuelve los textos
    enviados."""
    datos = leer() if datos is None else datos
    ahora = int(time.time()) if ahora is None else ahora
    try:
        with open(ruta_estado, encoding="utf-8") as f:
            avisado = json.load(f)
        if not isinstance(avisado, dict):
            avisado = {}
    except (OSError, ValueError):
        avisado = {}
    enviados, cambiado = [], False
    puntos = datos.get("puntos") or {}
    for pid, r in puntos.items():
        if not isinstance(r, dict) or ahora - int(r.get("ts") or 0) > VIEJA_S:
            continue
        estado = r.get("estado")
        prev = avisado.get(pid) or {}
        ya = prev.get("estado") or ("ok" if estado == "ok" else "")
        if estado not in ("ok", "caido") or estado == ya:
            if not prev and estado in ("ok", "caido"):
                avisado[pid] = {"estado": estado if estado == "ok" else "", "fallido": 0}
                cambiado = True
            continue
        if estado == "ok" and ya != "caido":
            avisado[pid] = {"estado": "ok", "fallido": 0}
            cambiado = True
            continue
        if prev.get("fallido") and ahora - prev["fallido"] < REINTENTO_S:
            continue
        texto = _texto(pid, nombre_de(pid), host, r, estado == "ok")
        rg, rp = enviar_global(texto), enviar_punto(pid, texto)
        if rg or rp or (rg is None and rp is None):
            avisado[pid] = {"estado": estado, "fallido": 0}
            enviados.append(texto)
        else:
            avisado[pid] = dict(prev, fallido=ahora)
        cambiado = True
    for pid in [p for p in avisado if p not in puntos]:
        del avisado[pid]
        cambiado = True
    if cambiado:
        try:
            os.makedirs(os.path.dirname(ruta_estado) or ".", exist_ok=True)
            tmp = "%s.%d.tmp" % (ruta_estado, os.getpid())
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(avisado, f)
            os.replace(tmp, ruta_estado)
        except OSError:
            pass
    return enviados
