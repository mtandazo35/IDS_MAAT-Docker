"""Estadísticas del DNS de los puntos visibles."""

import json
import os
import threading
import time
from pathlib import Path

import dns_sondas
from api_v1 import Ruta


ARCHIVO = Path("/srv/ids/run/dns-stats.json")
# una muestra de la serie (la escribe el orquestador, ids_orq.DNS_CAMPOS):
# [ts, qps, bloqueadas, nxdomain, consultas, hits, segundos, descartadas, alto]
TS, QPS, BLOQ, NXD, CONS, HITS, SEG, DESC = range(8)
VIEJA_S = 180            # sin muestra en 3 min: el orquestador no lee ese DNS («sin-datos»)
_cache = {"clave": None, "datos": {}}
_cache_lock = threading.Lock()


def _leer():
    """dns-stats.json cacheado por (mtime, tamaño): son ~1440 muestras por punto y la pantalla
    se refresca cada 30 s, el archivo cambia cada 60."""
    try:
        st = os.stat(ARCHIVO)
    except OSError:
        return {}
    clave = (str(ARCHIVO), st.st_mtime_ns, st.st_size)
    with _cache_lock:
        if _cache["clave"] == clave:
            return _cache["datos"]
    try:
        datos = json.loads(Path(ARCHIVO).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(datos, dict):
        datos = {}
    with _cache_lock:
        _cache.update(clave=clave, datos=datos)
    return datos


def _muestra(x):
    """Lista compacta; tolera el formato viejo (dict) hasta que el orquestador reescriba el archivo."""
    if isinstance(x, dict):
        return [x.get("ts", 0), x.get("qps", 0), x.get("bloqueadas", 0), x.get("nxdomain", 0),
                x.get("consultas", 0), x.get("hits", 0), x.get("segundos", 0) or 60, x.get("descartadas", 0)]
    return x if isinstance(x, list) and len(x) >= 8 else None


def _tipos(registro, muestras_viejas, desde):
    """Top 6 de tipos de consulta en 24 h: cubos por hora del orquestador (y, del formato viejo,
    los que venían dentro de cada muestra)."""
    tipos = {}
    for hora, cubo in (registro.get("tipos") or {}).items():
        if str(hora).isdigit() and int(hora) + 3600 > desde and isinstance(cubo, dict):
            for tipo, n in cubo.items():
                tipos[tipo] = tipos.get(tipo, 0) + int(n)
    for m in muestras_viejas:
        if m.get("ts", 0) > desde:
            for tipo, n in (m.get("tipos") or {}).items():
                tipos[tipo] = tipos.get(tipo, 0) + int(n)
    return sorted(([k, v] for k, v in tipos.items()), key=lambda x: (-x[1], x[0]))[:6]


def estado(pet):
    ahora = int(time.time())
    desde = ahora - 86400
    datos = _leer()
    registros = datos.get("puntos") or {}
    filas = []
    puntos = [p for p in pet.d._dns_ids_puntos() if pet.d.nodos.puede_ver(p["pid"])]
    sondas = dns_sondas.leer()
    for punto in puntos:
        pid = punto["pid"]
        if not pet.d.nodos.puede_ver(pid) or (not pet.d.nodos.es_todos(pet.nodo) and pet.nodo != pid):
            continue
        registro = registros.get(pid) or {}
        crudas = registro.get("muestras") or []
        muestras = [m for m in map(_muestra, crudas) if m and m[TS] > desde]
        ultima = registro.get("ultima") or {}
        contadores = ultima.get("contadores") or {}
        consultas = sum(x[CONS] for x in muestras)
        estado_dns = registro.get("estado", "sin-datos") if punto["dns"] is not False else "apagado"
        actual = muestras[-1] if muestras and estado_dns == "encendido" else None
        if estado_dns == "encendido" and (actual is None or ahora - actual[TS] > VIEJA_S):
            estado_dns, actual = "sin-datos", None
        filas.append({"pid": pid, "nombre": punto["nombre"], "ip": punto["sensor"],
                      "estado": estado_dns,
                      "uptime_s": int(contadores["time.up"]) if "time.up" in contadores else None,
                      "qps": actual[QPS] if actual else 0,
                      "qps_max_24h": max((x[QPS] for x in muestras), default=0),
                      "peticiones_24h": int(consultas), "peticiones_total": int(contadores.get("total.num.queries", 0)),
                      "bloqueadas_24h": int(sum(x[BLOQ] for x in muestras)),
                      "nxdomain_24h": int(sum(x[NXD] for x in muestras)),
                      "cache_pct": round(100 * sum(x[HITS] for x in muestras) / consultas, 1) if consultas else 0,
                      "tiempo_medio_ms": (contadores["total.recursion.time.avg"] * 1000
                                          if "total.recursion.time.avg" in contadores else None),
                      "descartadas_24h": int(sum(x[DESC] for x in muestras)),
                      "ataque": ((registro.get("ataque") if estado_dns == "encendido" else None)
                                 or {"activo": False, "desde": None, "motivo": ""}),
                      "tipos": _tipos(registro, [m for m in crudas if isinstance(m, dict)], desde),
                      "serie": [[x[TS], x[QPS], round(x[BLOQ] / x[SEG], 3) if x[SEG] else 0,
                                 round(x[NXD] / x[SEG], 3) if x[SEG] else 0,
                                 round(100 * x[HITS] / x[CONS], 1) if x[CONS] else 0] for x in muestras],
                      # sondas activas (issue #15): null con el DNS apagado o sin ronda todavía
                      "sondas": dns_sondas.fila(pid, sondas, ahora) if estado_dns != "apagado" else None})
    # null si el estado del DNS de algún punto no se sabe (orquestador sin respuesta)
    activo = None if any(p.get("dns") is None for p in puntos) else any(p["dns"] is True for p in puntos)
    return 200, {"ok": True, "activo": activo,
                 "generado": int(datos.get("generado", ahora)), "puntos": filas}


RUTAS = [Ruta("GET", "/api/v1/dns/estado", "dns.ver", estado)]
