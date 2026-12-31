"""Datos de lectura y acciones de las pantallas de resumen."""

import base64
import binascii
import json
import os
import re
import sqlite3
import threading
import time
from datetime import datetime
from urllib.parse import parse_qs, urlencode

from api_v1 import Binario, ErrorApi, Ruta


def _reporte(pet):
    ruta = pet.d.newest_report()
    if not ruta:
        return None
    try:
        with open(ruta[:-5] + ".json", encoding="utf-8") as archivo:
            return json.load(archivo)
    except FileNotFoundError:
        return None


def resumen(pet):
    version, _ = pet.d.version_resumen()
    datos = _reporte(pet)
    if datos is None:
        return 200, {"ok": True, "pendiente": True}
    return 200, {"ok": True, "pendiente": False, "version": version,
                 "generado": datos["generado"], "ventana_min": datos["ventana_min"],
                 "punto": datos["punto"], "nombre": datos["nombre"], "cobertura": datos["cobertura"],
                 "estado": pet.d.estado_ventana(), "ventana": pet.d.ventana_actual(),
                 "resumen": datos["resumen"]}


def top(pet):
    datos = _reporte(pet)
    if datos is None:
        return 200, {"ok": True, "pendiente": True}
    return 200, {"ok": True, "pendiente": False, "filas": datos["top"],
                 "destinos": datos["top_destinos"], "dominios": datos["dominios"],
                 "entrantes": datos["entrantes"], "resolutores": datos["resolutores"]}


def detalle(pet):
    datos = _reporte(pet)
    if datos is None:
        return 200, {"ok": True, "pendiente": True}
    destino, origen, punto = pet.q("destino", ""), pet.q("origen", ""), pet.q("punto", "")
    if not destino and not origen:
        return 200, {"ok": True, "pendiente": False, "filas": datos["detalle"]}
    # filtro exacto por IP sobre el top 500 mas los flujos guardados de las IPs de los rankings
    filas = [f for f in datos["detalle"] + datos.get("detalle_extra", [])
             if (not destino or f["destino"] == destino) and (not origen or f["origen"] == origen)
             and (not punto or f["nombre_punto"] == punto)]
    filas.sort(key=lambda f: f["alertas"], reverse=True)
    totales = datos.get("detalle_totales", {})
    if destino:
        total = totales.get("destino", {}).get(destino, 0)
    else:
        total = sum(n for clave, n in totales.get("origen", {}).items()
                    if clave.split("|", 1)[0] == origen and (not punto or clave == f"{origen}|{punto}"))
    return 200, {"ok": True, "pendiente": False, "filas": filas, "total": max(total, len(filas)),
                 "cobertura": datos.get("cobertura", "")}


def duenos(pet):
    return 200, {"ok": True, "duenos": pet.d.datos_duenos(pet.query.get("ip", []))}


def conducta(pet):
    victimas = pet.d.victimas_phishing_visibles()
    try:
        pagina = int(pet.q("p", "1"))
    except (ValueError, TypeError):
        pagina = 1
    datos = pet.d.datos_conducta(pet.q("q", ""), pagina, pet.q("n", ""))
    if datos["pendiente"]:
        return 200, {"ok": True, "pendiente": True, "victimas_phishing": victimas}
    reporte = {k: v for k, v in datos["reporte"].items() if k != "filas"}
    return 200, {"ok": True, "pendiente": False, "victimas_phishing": victimas, "reporte": reporte, "q": datos["q"],
                 "filas": datos["trozo"], "categorias": datos["orden"],
                 "por_categoria": {k: len(v) for k, v in datos["porcat"].items()},
                 "alertas": datos["alertas"], "graves": datos["graves"],
                 "firmas_ruidosas": datos["firmas_ruidosas"], "actividad": datos["actividad"],
                 "total": datos["total_n"], "pagina": datos["pag"],
                 "paginas": datos["paginas"], "por_pagina": datos["por"]}


# --- Rangos largos (2, 7 y 30 días): SOLO CONSULTA ---------------------------------------------
# Salen del historial de cada punto (historial.db), nunca de los eve.json: no cambian la ventana del
# panel ni nada de lo que actúa con ella (cuarentena, envíos, avisos, informes).
RANGOS_DIAS = (2, 7, 30)
RANGO_CACHE_S = 300
_RANGO_CACHE = {}                 # (puntos, días) -> (cuándo, respuesta)
_RANGO_LOCK = threading.Lock()    # una sola lectura grande a la vez


def _dia(ts):
    return time.strftime("%Y-%m-%d", time.localtime(ts))


def _mayores(acum, n=10):
    return sorted(acum.items(), key=lambda kv: (-kv[1], str(kv[0])))[:n]


def datos_rango(d, pids, dias_n):
    """Lo que el historial guarda de los últimos `dias_n` días (hoy incluido) de esos puntos."""
    ahora = time.time()
    # mediodía de cada día: un cambio de hora no repite ni salta ninguno
    hoy = time.localtime(ahora)
    mediodia = time.mktime((hoy.tm_year, hoy.tm_mon, hoy.tm_mday, 12, 0, 0, 0, 0, -1))
    pedidos = [_dia(mediodia - i * 86400) for i in range(dias_n - 1, -1, -1)]
    corte = d.hist_desde(dias_n - 1, ahora)
    medidos, serie, firmas, origenes, dominios, entrantes, puertos = set(), {}, {}, {}, {}, {}, {}
    equipos, sin_historial, primeros = set(), [], []
    for pid in pids:
        nombre = (d.nodos.punto(pid) or {}).get("nombre") or pid
        ruta = d.nodos.salida(d.HIST_DB, pid)
        if not os.path.isfile(ruta):
            sin_historial.append(nombre)
            continue
        c = sqlite3.connect(ruta, timeout=20)
        try:
            c.execute("PRAGMA query_only=ON")
            primero = c.execute("SELECT MIN(hora) FROM resumen").fetchone()[0]
            if primero is None:
                sin_historial.append(nombre)
                continue
            primeros.append(_dia(primero))
            medidos.update(f[0] for f in c.execute(
                "SELECT DISTINCT date(hora,'unixepoch','localtime') FROM resumen WHERE hora >= ?", (corte,)))
            for dia, cpe, firma, n in c.execute(
                    "SELECT dia, cpe, clave, n FROM detalle WHERE dia >= ? AND tipo = 'firma'", (pedidos[0],)):
                if d.cd_es_ruido(firma):
                    continue
                serie[dia] = serie.get(dia, 0) + n
                firmas[firma] = firmas.get(firma, 0) + n
                origenes[(cpe, nombre)] = origenes.get((cpe, nombre), 0) + n
                equipos.add((pid, cpe))
            for dominio, n in c.execute(
                    "SELECT clave, SUM(n) FROM detalle WHERE dia >= ? AND tipo = 'malo' GROUP BY clave",
                    (pedidos[0],)):
                dominios[dominio] = dominios.get(dominio, 0) + n
            try:
                for tipo, clave, n in c.execute(
                        "SELECT tipo, clave, SUM(n) FROM entrante WHERE dia >= ? AND tipo IN ('ip','puerto') "
                        "GROUP BY tipo, clave", (pedidos[0],)):
                    destino = entrantes if tipo == "ip" else puertos
                    destino[clave] = destino.get(clave, 0) + n
            except sqlite3.OperationalError:
                pass                      # base de antes de anotar lo que llega de internet
        finally:
            c.close()
    datos_desde = min(primeros) if primeros else None
    return {"dias": dias_n, "desde": pedidos[0], "hasta": pedidos[-1], "datos_desde": datos_desde,
            "generado": int(ahora),
            # None = ese día no se midió (antes de instalar o sin tráfico): no es un cero
            "serie": [{"dia": x, "alertas": serie.get(x, 0) if x in medidos or x in serie else None}
                      for x in pedidos],
            "total": sum(serie.values()), "equipos": len(equipos), "firmas_distintas": len(firmas),
            "firmas": [{"firma": k, "nombre": d.traducir(k), "alertas": n} for k, n in _mayores(firmas)],
            "origenes": [{"ip": ip, "punto": punto, "alertas": n} for (ip, punto), n in _mayores(origenes)],
            "dominios": [{"dominio": k, "veces": n} for k, n in _mayores(dominios)],
            "entrantes": [{"ip": k, "alertas": n} for k, n in _mayores(entrantes)],
            "puertos_entrantes": [{"puerto": k, "alertas": n} for k, n in _mayores(puertos)],
            "sin_historial": sin_historial}


def rango(pet):
    try:
        dias = int(pet.q("dias", "7"))
    except (ValueError, TypeError):
        dias = 0
    if dias not in RANGOS_DIAS:
        raise ErrorApi(400, "PETICION_INVALIDA", "El rango debe ser de 2, 7 o 30 días.")
    d = pet.d
    nodo = d.nodos.nodo_actual()
    pids = list(d.nodos.pids()) if d.nodos.es_todos(nodo) else [d.nodos.exigir_pid(nodo)]
    clave = (tuple(pids), dias)
    with _RANGO_LOCK:
        hecho = _RANGO_CACHE.get(clave)
        if not hecho or time.time() - hecho[0] >= RANGO_CACHE_S:
            for vieja in [k for k, v in _RANGO_CACHE.items() if time.time() - v[0] >= RANGO_CACHE_S]:
                del _RANGO_CACHE[vieja]
            hecho = (time.time(), datos_rango(d, pids, dias))
            _RANGO_CACHE[clave] = hecho
    return 200, {"ok": True, **hecho[1]}


def puntos_atacados(d, nodo):
    """{ip: [{"pid", "alertas"}]}: a qué puntos atacó cada IP, de más a menos alertas. Sale del
    entrantes.json de cada punto que se mira; `pids()` ya deja fuera los que el usuario no ve."""
    nodos = d.nodos
    out = {}
    for pid in (list(nodos.pids()) if nodos.es_todos(nodo) else [nodo]):
        with nodos.contexto(pid):
            origenes = d.cargar_entrantes()
        for ip, x in origenes.items():
            out.setdefault(ip, []).append({"pid": pid, "alertas": int(x.get("alertas") or 0)})
    for lista in out.values():
        lista.sort(key=lambda p: (-p["alertas"], p["pid"]))
    return out


def historico(pet):
    try:
        dias = int(pet.q("d", "7"))
    except (ValueError, TypeError):
        dias = 7
    if dias not in (7, 30, 90, 365):
        dias = 7
    d = pet.d
    datos = d.datos_historico(dias)
    salida = {k: v for k, v in datos.items() if not k.startswith("_")}
    # la columna «En el router», la explicación de cada feed debajo de la tabla y el modo de los
    # puntos que se miran: lo mismo que pinta la página vieja (atacantes_router_contexto)
    atacantes = datos.get("atacantes") or []
    nodo, activos, enviados, va = d.atacantes_router_contexto()
    atacados = puntos_atacados(d, nodo) if atacantes else {}
    salida["atacantes"] = [dict(x, en_router=d.atacante_en_router(x["ip"], activos, enviados, va),
                                puntos=atacados.get(x["ip"], []))
                           for x in atacantes]
    meta = d.cargar_feeds_meta().get("sources") or {}
    usados = list(dict.fromkeys(k for x in atacantes
                                for k in (x.get("fuentes") or ([x["fuente"]] if x.get("fuente") else []))))
    salida["cortar"] = {"activos": len(activos),
                        "auto": sum(1 for p in activos if d.atacantes_modo(p) == "auto"),
                        "lista": d.BL_LISTA, "min_alertas": d.BL_MIN_ALERTAS,
                        "min_destinos": d.BL_MIN_DESTINOS,
                        "feeds": [d.datos_feed_ip(k, meta) for k in usados]}
    return 200, {"ok": True, **salida}


def registro(pet):
    tipo = pet.q("tipo", "log")
    if tipo not in ("accesos", "auditoria", "log"):
        raise ErrorApi(400, "PETICION_INVALIDA", "El tipo de registro no es válido.")
    cursor = pet.q("cursor", "")
    try:
        inicio = int(base64.b64decode(cursor.encode("ascii"), altchars=b"-_", validate=True)) if cursor else 0
        if inicio < 0:
            raise ValueError
    except (ValueError, UnicodeEncodeError, binascii.Error):
        raise ErrorApi(400, "PETICION_INVALIDA", "El cursor no es válido.")
    try:
        limite = int(pet.q("limite", "50"))
        if not 1 <= limite <= 100:
            raise ValueError
    except (ValueError, TypeError):
        raise ErrorApi(400, "PETICION_INVALIDA", "El límite debe estar entre 1 y 100.")
    filas = pet.d.registro_eventos(con_origen=True)
    if tipo != "log":
        filas = [f for f in filas if f["origen"] == tipo]
    fin = inicio + limite
    siguiente = base64.urlsafe_b64encode(str(fin).encode("ascii")).decode("ascii") if fin < len(filas) else None
    pagina = []
    for fila in filas[inicio : fin]:
        entrada = dict(fila)
        try:
            entrada["fecha"] = datetime.strptime(entrada.get("ts", ""), "%Y-%m-%d %H:%M:%S").replace(
                tzinfo=pet.d.TZ_EC).isoformat()
        except ValueError:
            entrada["fecha"] = None
        pagina.append(entrada)
    return 200, {"ok": True, "filas": pagina, "siguiente": siguiente}


def estado(pet):
    return 200, {"ok": True, **pet.d.estado_ventana()}


def ventana(pet):
    valor = pet.cuerpo.get("min")
    try:
        if isinstance(valor, bool) or isinstance(valor, float):
            raise ValueError
        minutos = int(valor)
    except (ValueError, TypeError):
        raise ErrorApi(422, "DATOS_INVALIDOS", "La ventana no es válida.",
                       {"min": "Seleccione una ventana válida."})
    if minutos not in [v for v, _ in pet.d.VENTANAS]:
        raise ErrorApi(422, "DATOS_INVALIDOS", "La ventana no es válida.",
                       {"min": "Seleccione una ventana válida."})
    # «nodo»: lo que mira quien cambia la ventana; se genera antes que lo demas. Solo un orden: si no
    # es un punto suyo (o «Todos» que puede ver) se ignora y se genera en el orden de siempre.
    primero = pet.cuerpo.get("nodo")
    if not isinstance(primero, str) or primero not in pet.d.pids_activos() + (
            [pet.d.nodos.TODOS] if pet.d.nodos.todos_visible() else []):
        primero = None
    pet.d.accion_ventana(minutos, primero)
    return 200, {"ok": True}


def eventos(pet):
    ev = pet.d.eventos_web
    ev.nodos.nodos_de(pet.nodo)
    if not ev._CONSULTAS.acquire(timeout=ev.ESPERA_OCUPADO):
        raise ErrorApi(503, "NO_DISPONIBLE", "El buscador de eventos está ocupado.")
    try:
        try:
            filtros = ev.filtros(pet.query)
            resultado = ev.buscar(filtros, pet.nodo)
        except ev.FiltroInvalido as exc:
            raise ErrorApi(400, "PETICION_INVALIDA", str(exc))
        # «Eventos disponibles desde» (retención efectiva de cada punto), como arriba de la página vieja
        retencion = [{"pid": pid, "desde": datetime.fromtimestamp(us / 1000000, pet.d.TZ_EC).isoformat()
                      if us else None} for pid, us in ev.datos_retencion(ev.nodos.nodos_de(pet.nodo))]
    finally:
        ev._CONSULTAS.release()
    filas = []
    for fila in resultado["filas"]:
        ref = ev.ref(fila["pid"], fila["fichero"], fila["offset"], fila["huella"])
        fecha = datetime.fromtimestamp(fila["ts_us"] / 1000000, pet.d.TZ_EC).isoformat()
        filas.append({"pid": fila["pid"], "fecha": fecha, "fecha_us": fila["ts_us"],
                      "evento": ev.ocultar_credenciales(fila["ev"]), "ref": urlencode(ref)})
    datos = dict(resultado)
    datos["filas"] = filas
    datos["siguiente"] = ev.cursor_txt(resultado["siguiente"]) if resultado["siguiente"] else None
    datos["disponible_desde"] = retencion
    return 200, {"ok": True, **datos}


def evento_detalle(pet):
    ev = pet.d.eventos_web
    consulta = parse_qs(pet.q("ref", ""), keep_blank_values=True)
    ev.nodos.nodos_de(pet.nodo)
    if not ev._CONSULTAS.acquire(timeout=ev.ESPERA_OCUPADO):
        raise ErrorApi(503, "NO_DISPONIBLE", "El buscador de eventos está ocupado.")
    try:
        try:
            pid, nombre, offset, linea = ev.leer_evento(consulta, pet.nodo)
        except ev.RefInvalida:
            raise ErrorApi(404, "NO_EXISTE", "La referencia del evento no es válida.")
    finally:
        ev._CONSULTAS.release()
    try:
        datos = json.loads(linea.decode("utf-8", "replace"))
    except (ValueError, RecursionError):
        raise ErrorApi(422, "DATOS_INVALIDOS", "El evento no contiene JSON válido.")
    return 200, {"ok": True, "pid": pid, "fichero": nombre, "offset": offset,
                 "evento": ev.ocultar_credenciales(datos)}


def conducta_csv(pet):
    d = pet.d
    nombre = "conducta-%s-%s.csv" % (d.nodos.nodo_actual().strip("_"), time.strftime("%Y%m%d"))
    return Binario(200, d.conducta_csv(d.cargar_conducta()), "text/csv; charset=utf-8", nombre)


def conducta_regenerar(pet):
    pet.d.accion_conducta_regenerar()
    return 200, {"ok": True}


def informe_pdf(pet):
    d = pet.d
    if d.informe_pdf is None:
        raise ErrorApi(503, "NO_DISPONIBLE", "Falta reportlab para generar el PDF.")
    try:
        dias = int(pet.q("dias", str(d.CONDUCTA_DIAS)))
    except (ValueError, TypeError):
        dias = d.CONDUCTA_DIAS
    tipo = d.informe_pdf.tipo_valido(pet.q("tipo", ""))
    cuerpo = d.informe_pdf.segun(tipo, d.informe_datos(dias, getattr(d.CTX, "user", "") or ""))
    nodo = "todos" if d.nodos.es_todos() else re.sub(r"[^a-z0-9]", "", d.nodos.nodo_actual())
    nombre = d.informe_pdf.nombre_archivo(tipo, nodo, dias if dias in d.INFORME_DIAS else d.CONDUCTA_DIAS)
    return Binario(200, cuerpo, "application/pdf", nombre)


RUTAS = [
    Ruta("GET", "/api/v1/resumen", "resumen.ver", resumen),
    Ruta("GET", "/api/v1/resumen/estado", "resumen.ver", estado),
    Ruta("PUT", "/api/v1/resumen/ventana", "ajustes.ventana", ventana),
    Ruta("GET", "/api/v1/resumen/rango", "resumen.historico", rango),
    Ruta("GET", "/api/v1/top", "resumen.ver", top),
    Ruta("GET", "/api/v1/detalle", "resumen.ver", detalle),
    Ruta("GET", "/api/v1/duenos", "resumen.ver", duenos),
    Ruta("GET", "/api/v1/eventos", "resumen.eventos", eventos),
    Ruta("GET", "/api/v1/eventos/detalle", "resumen.eventos", evento_detalle),
    Ruta("GET", "/api/v1/conducta", "resumen.conducta", conducta),
    Ruta("GET", "/api/v1/conducta.csv", "resumen.conducta", conducta_csv),
    Ruta("POST", "/api/v1/conducta/regenerar", "resumen.conducta_generar", conducta_regenerar),
    Ruta("GET", "/api/v1/informe.pdf", "resumen.informe", informe_pdf),
    Ruta("GET", "/api/v1/historico", "resumen.historico", historico),
    Ruta("GET", "/api/v1/registro", "ajustes.bitacora", registro),
]
