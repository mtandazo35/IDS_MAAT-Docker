"""Estadísticas del DNS de los puntos visibles."""

import json
import time
from pathlib import Path

from api_v1 import Ruta


ARCHIVO = Path("/srv/ids/run/dns-stats.json")


def estado(pet):
    ahora = int(time.time())
    try:
        datos = json.loads(ARCHIVO.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        datos = {}
    registros = datos.get("puntos") or {}
    filas = []
    puntos = [p for p in pet.d._dns_ids_puntos() if pet.d.nodos.puede_ver(p["pid"])]
    for punto in puntos:
        pid = punto["pid"]
        if not pet.d.nodos.puede_ver(pid) or (not pet.d.nodos.es_todos(pet.nodo) and pet.nodo != pid):
            continue
        registro = registros.get(pid) or {}
        muestras = [x for x in registro.get("muestras", []) if x["ts"] > ahora - 86400]
        ultima = registro.get("ultima") or {}
        contadores = ultima.get("contadores") or {}
        consultas = sum(x["consultas"] for x in muestras)
        tipos = {}
        for muestra in muestras:
            for tipo, cantidad in muestra["tipos"].items():
                tipos[tipo] = tipos.get(tipo, 0) + cantidad
        actual = muestras[-1] if muestras and registro.get("estado") == "encendido" else None
        filas.append({"pid": pid, "nombre": punto["nombre"], "ip": punto["sensor"],
                      "estado": registro.get("estado", "sin-datos") if punto["dns"] is not False else "apagado",
                      "uptime_s": int(contadores["time.up"]) if "time.up" in contadores else None,
                      "qps": actual["qps"] if actual else 0,
                      "qps_max_24h": max((x["qps"] for x in muestras), default=0),
                      "peticiones_24h": int(consultas), "peticiones_total": int(contadores.get("total.num.queries", 0)),
                      "bloqueadas_24h": int(sum(x["bloqueadas"] for x in muestras)),
                      "nxdomain_24h": int(sum(x["nxdomain"] for x in muestras)),
                      "cache_pct": 100 * sum(x["hits"] for x in muestras) / consultas if consultas else 0,
                      "tiempo_medio_ms": contadores["total.recursion.time.avg"] * 1000 if "total.recursion.time.avg" in contadores else None,
                      "descartadas_24h": int(sum(x["descartadas"] for x in muestras)),
                      "ataque": registro.get("ataque") or {"activo": False, "desde": None, "motivo": ""},
                      "tipos": sorted(tipos.items(), key=lambda x: (-x[1], x[0]))[:6],
                      "serie": [[x["ts"], x["qps"], x["bloqueadas"] / x["segundos"],
                                 x["nxdomain"] / x["segundos"], x["cache"]] for x in muestras]})
    return 200, {"ok": True, "activo": any(p["dns"] is True for p in puntos),
                 "generado": int(datos.get("generado", ahora)), "puntos": filas}


RUTAS = [Ruta("GET", "/api/v1/dns/estado", "dns.ver", estado)]
