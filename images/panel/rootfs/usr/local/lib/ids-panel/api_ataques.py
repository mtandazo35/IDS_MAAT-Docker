"""Análisis de los ataques que llegan de internet: lista de atacantes, novedades y ficha de cada uno."""

import ipaddress
import time
from datetime import datetime

from api_v1 import ErrorApi, Ruta

MAX_FILAS = 200
HORAS = (24, 72, 168)
MAX_EVENTOS = 2000            # los más recientes de esa IP; de sobra para saber cómo actúa
DUENO_ESPERA_S = 3.0


def _dia(ts):
    return time.strftime("%Y-%m-%d", time.localtime(ts))      # como lo guarda hist_ingerir


def _origenes(d):
    """entrantes.json de lo que se mira, con números de verdad."""
    return {ip: x for ip, x in d.cargar_entrantes().items() if isinstance(x, dict)}


def _feeds(d, ip, meta):
    """Las listas públicas en las que está, sin contar las que son solo contexto (salidas de Tor, listas
    de listas): esas se enseñan pero no suman riesgo."""
    todas = [d.datos_feed_ip(k, meta) for k in d.rep_fuentes(ip)]
    return todas, sum(1 for f in todas if not f["contexto"])


def _lista_negra(d):
    """Cómo está el corte automático en los puntos que se miran."""
    nodo, activos, enviados, va = d.atacantes_router_contexto()
    pids = list(d.nodos.pids()) if d.nodos.es_todos(nodo) else [nodo]
    return {"puntos": len(pids), "activos": len(activos),
            "auto": sum(1 for p in activos if d.atacantes_modo(p) == "auto"),
            "en_router": len({k.split("|", 1)[1] for k in enviados if k.split("|", 1)[0] in activos}),
            "lista": d.BL_LISTA}, (activos, enviados, va)


def _novedades(d, nodo):
    """Lo nuevo de cada punto, junto: la misma regla en dos puntos es una fila con los dos."""
    juntas = {"entrantes": {}, "salientes": {}, "suben": {}}
    faltan = []
    for pid in d.nodos.nodos_de(nodo):
        c = d._hist_con(pid)
        try:
            n = d.ataques.novedades(c, time.time(), _dia)
        finally:
            c.close()
        if n["aprendiendo"]:
            faltan.append({"pid": pid, "dias": n["aprendiendo"]})
        for grupo, filas in juntas.items():
            for x in n[grupo]:
                if x.get("clase") != "puerto" and (d.cd_es_ruido(x["clave"]) or x["clave"].startswith("SURICATA ")):
                    continue
                k = (x.get("clase", "firma"), x["clave"])
                y = filas.get(k)
                if y is None:
                    filas[k] = dict(x, puntos=[pid])
                    continue
                y["puntos"].append(pid)
                for campo in ("n", "hoy", "normal"):
                    if campo in x:
                        y[campo] += x[campo]
                if "primera" in x:
                    y["primera"], y["ultima"] = min(y["primera"], x["primera"]), max(y["ultima"], x["ultima"])
                if "veces" in x:
                    y["veces"] = round(y["hoy"] / y["normal"], 1)
    out = {"aprendiendo": faltan}
    for grupo, filas in juntas.items():
        out[grupo] = [_explicada(d, x) for x in filas.values()]
    return out


def _explicada(d, x):
    if x.get("clase") == "puerto":
        fila = d.ataques._fila_puerto(x["clave"], x["n"])
        return dict(x, servicio=fila["servicio"], busca=fila["busca"])
    return dict(x, **d.ataques.explicar(d.ataques.tipo(x["clave"], d.traducir(x["clave"]))))


def ataques(pet):
    d = pet.d
    a = d.ataques
    lista, (activos, enviados, va) = _lista_negra(d)
    meta = d.cargar_feeds_meta().get("sources") or {}
    filas = []
    for ip, x in _origenes(d).items():
        try:
            if not ipaddress.ip_address(ip).is_global:
                continue
        except ValueError:
            continue
        firma = str(x.get("firma") or "")
        clave = a.tipo(firma, d.traducir(firma) if firma else "")
        n, obj = int(x.get("alertas") or 0), int(x.get("destinos") or 0)
        _todas, feeds = _feeds(d, ip, meta)
        p = a.puntuar(n, obj, clave, feeds)
        filas.append({"ip": ip, "alertas": n, "objetivos": obj, "firma": firma, "tipo": clave,
                      "titulo": a.TIPOS[clave][0], "puertos": [str(k) for k in (x.get("puertos") or [])][:10],
                      "pais": x.get("pais") or "", "ultima": int(x.get("ultima") or 0),
                      "puntos_riesgo": p["puntos"], "nivel": p["nivel"], "feeds": feeds})
    filas.sort(key=lambda f: (-f["puntos_riesgo"], -f["alertas"], f["ip"]))
    niveles = {k: sum(1 for f in filas if f["nivel"] == k) for k in ("alto", "medio", "bajo")}
    visibles = filas[:MAX_FILAS]
    for f in visibles:
        g = d.geo_ciudad.ubicar(f["ip"])
        f["ciudad"], f["red"] = g.get("ciudad", ""), g.get("red", "")
        f["pais"] = f["pais"] or g.get("pais", "")
        f["en_router"] = d.atacante_en_router(f["ip"], activos, enviados, va)
    return 200, {"ok": True, "filas": visibles, "total": len(filas), "niveles": niveles, "lista_negra": lista,
                 "novedades": _novedades(d, pet.nodo), "bases": d.geo_ciudad.disponible()}


def _ip(pet):
    try:
        ip = ipaddress.ip_address((pet.params["ip"] or "").strip())
    except ValueError:
        raise ErrorApi(422, "DATOS_INVALIDOS", "La dirección IP no es válida.", {"ip": "No es una IP."})
    if not ip.is_global:
        raise ErrorApi(422, "DATOS_INVALIDOS", "Solo se analizan direcciones de internet.",
                       {"ip": "No es una IP de internet."})
    return str(ip)


def _eventos(pet, ip, horas):
    """([(ts, pid, evento)], motivo si no se pudo leer todo)."""
    ev = pet.d.eventos_web
    if not ev._CONSULTAS.acquire(timeout=ev.ESPERA_OCUPADO):
        raise ErrorApi(503, "NO_DISPONIBLE", "El buscador de eventos está ocupado. Prueba en unos segundos.")
    try:
        f = ev.filtros({"ip": [ip], "tipo": ["todos"], "por": ["todos"]})
        f["desde_us"] = f["hasta_us"] - horas * 3600 * 1000000
        f["por"] = MAX_EVENTOS
        r = ev.buscar(f, pet.nodo)
    finally:
        ev._CONSULTAS.release()
    corte = r["motivo"] or ("solo los %d más recientes" % MAX_EVENTOS if r["siguiente"] else "")
    return [(x["ts_us"], x["pid"], ev.ocultar_credenciales(x["ev"])) for x in r["filas"]], corte


def ficha(pet):
    d, a = pet.d, pet.d.ataques
    ip = _ip(pet)
    try:
        horas = int(pet.q("horas", "24"))
    except (ValueError, TypeError):
        horas = 24
    if horas not in HORAS:
        horas = 24
    propias = {}

    def es_propia(x, pid):
        k = (pid, x)
        if k not in propias:
            with d.nodos.contexto(pid):
                propias[k] = d.es_mi_cpe(x)
        return propias[k]

    pids = d.nodos.nodos_de(pet.nodo)
    if any(es_propia(ip, p) for p in pids):
        raise ErrorApi(422, "DATOS_INVALIDOS", "Esa dirección es de tu red, no de un atacante.",
                       {"ip": "Es de tu red."})
    eventos, corte = _eventos(pet, ip, horas)
    p = a.perfil(ip, eventos, es_propia, d.traducir)
    por_hora = [0] * 24
    for ts in p.pop("marcas"):
        por_hora[datetime.fromtimestamp(ts / 1000000, d.TZ_EC).hour] += 1

    dias, primera, nuevas = 0, None, set()
    for pid in pids:
        c = d._hist_con(pid)
        try:
            v = a.dias_vista(c, ip)
            nuevas |= {x["clave"] for x in a.novedades(c, time.time(), _dia)["entrantes"] if x["clase"] == "firma"}
        finally:
            c.close()
        dias = max(dias, v["dias"])
        primera = min(x for x in (primera, v["primera"]) if x) if primera or v["primera"] else None
    for f in p["firmas"]:
        f["nueva"] = f["firma"][:90] in nuevas

    listas, feeds = _feeds(d, ip, d.cargar_feeds_meta().get("sources") or {})
    lista, (activos, enviados, va) = _lista_negra(d)
    en_router = d.atacante_en_router(ip, activos, enviados, va)
    nunca = any(d.nunca_bloquear(ip, x) for x in pids)
    dueno = d.duenos.resolver([ip], espera=DUENO_ESPERA_S).get(ip) or {}
    geo = d.geo_ciudad.ubicar(ip)
    if not geo.get("pais"):
        geo["pais"] = (_origenes(d).get(ip) or {}).get("pais") or ""
    riesgo = a.puntuar(p["alertas"], p["total_objetivos"], p["tipo"], feeds, p["severidad"],
                       len(p["salientes"]), dias)
    return 200, {
        "ok": True, "ip": ip, "horas": horas, "corte": corte, **p, "por_hora": por_hora,
        "explicacion": a.explicar(p["tipo"], [x["puerto"] for x in p["puertos"]]), "riesgo": riesgo,
        "ubicacion": geo, "dueno": {"org": dueno.get("org", ""), "conocido": bool(dueno.get("legit"))},
        "historia": {"dias": dias, "primera": primera},
        "listas": listas,
        "lista_negra": dict(lista, en_router=en_router, nunca=nunca),
        "parecidos": a.parecidos(ip, _origenes(d)),
        "recomendaciones": a.recomendar(p, bool(dueno.get("legit")), en_router, len(activos), nunca)}


RUTAS = [
    Ruta("GET", "/api/v1/ataques", "resumen.ver", ataques),
    Ruta("GET", "/api/v1/ataques/{ip}", "resumen.eventos", ficha),
]
