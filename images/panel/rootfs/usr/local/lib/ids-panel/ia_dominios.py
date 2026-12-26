"""Revisión consultiva de dominios y caché local de veredictos."""
import json
import http.client
import os
import tempfile
import threading
import time
import urllib.error
import urllib.request

import dns_ids

SISTEMA = ("Eres experto en seguridad de un ISP. Los dominios son consultas DNS de abonados del "
           "ISP que una firma de Suricata marcó como sospechosas; muchas firmas saltan con "
           "servicios normales. Para cada dominio decide: «legitimo» si es un servicio legítimo "
           "conocido, como bancos, plataformas, CDN, IPTV y streaming, telemetría de TV, cajas y "
           "aplicaciones, o actualizaciones de sistemas y equipos; «malicioso» solo con indicios "
           "claros de malware (también el de cajas de TV Android), servidores de mando y control "
           "(C2), phishing o adware; en cualquier otro caso, «dudoso». Si no estás seguro usa "
           "dudoso y no inventes. Responde solo "
           'JSON: {"dominios": {"<dom>": {"veredicto": "malicioso|legitimo|dudoso", '
           '"motivo": "explicación en español"}}}.')
_CACHE_LOCK = threading.RLock()


def _leer_cache(ruta):
    try:
        with open(ruta, encoding="utf-8") as archivo:
            cache = json.load(archivo)
        if not isinstance(cache, dict):
            cache = {}
    except (OSError, ValueError):
        cache = {}
    return cache


def consultar_cache(dominios, ruta):
    """Lee los veredictos vigentes sin modificar el archivo."""
    with _CACHE_LOCK:
        cache = _leer_cache(ruta)
    ahora = int(time.time())
    pedidos = list(dict.fromkeys(d for d in dominios if dns_ids.dominio_valido(d)))
    return {d: cache[d] for d in pedidos if isinstance(cache.get(d), dict)
            and isinstance(cache[d].get("revisado"), int)
            and 0 <= ahora - cache[d]["revisado"] < 7 * 86400}


def intentos_recientes(dominios, ruta):
    with _CACHE_LOCK:
        cache = _leer_cache(ruta)
    ahora = int(time.time())
    return {d for d in dominios if isinstance(cache.get(d), dict)
            and isinstance(cache[d].get("intento"), int)
            and 0 <= ahora - cache[d]["intento"] < 6 * 3600}


def _guardar_cache(ruta, nuevos):
    if not nuevos:
        return
    with _CACHE_LOCK:
        cache = _leer_cache(ruta)
        for dominio, dato in nuevos.items():
            if "veredicto" in dato:
                cache[dominio] = dato
            else:
                cache[dominio] = {**(cache.get(dominio) if isinstance(cache.get(dominio), dict) else {}), **dato}
        ahora = int(time.time())
        depurada = {}
        for dominio, dato in cache.items():
            if not isinstance(dato, dict):
                continue
            revisado, intento = dato.get("revisado"), dato.get("intento")
            vigente = isinstance(revisado, int) and 0 <= ahora - revisado < 7 * 86400
            reciente = isinstance(intento, int) and 0 <= ahora - intento < 6 * 3600
            if vigente:
                depurada[dominio] = {k: v for k, v in dato.items() if k != "intento" or reciente}
            elif reciente:
                depurada[dominio] = {"intento": intento}
        cache = depurada
        try:
            os.makedirs(os.path.dirname(ruta), mode=0o700, exist_ok=True)
            fd, temporal = tempfile.mkstemp(prefix=".ia-dominios-", dir=os.path.dirname(ruta))
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as archivo:
                    json.dump(cache, archivo, ensure_ascii=False)
                os.replace(temporal, ruta)
            finally:
                if os.path.exists(temporal):
                    os.unlink(temporal)
        except OSError:
            return


def revisar(dominios, contexto, *, key, modelo, ruta, url, timeout, reservar):
    """Consulta lotes y conserva siete días los resultados válidos."""
    pedidos = list(dict.fromkeys(d for d in dominios if dns_ids.dominio_valido(d)))
    resultado = consultar_cache(pedidos, ruta)
    recientes = intentos_recientes(pedidos, ruta)
    pendientes = [d for d in pedidos if d not in resultado and d not in recientes]
    for pos in range(0, len(pendientes), 20):
        lote = pendientes[pos:pos + 20]
        if not key or not modelo or not reservar():
            break
        cuerpo = json.dumps({"model": modelo, "temperature": 0, "max_tokens": 2000,
                             "response_format": {"type": "json_object"},
                             "messages": [{"role": "system", "content": SISTEMA},
                                          {"role": "user", "content": json.dumps({"contexto": contexto, "dominios": lote}, ensure_ascii=False)}]}).encode("utf-8")
        req = urllib.request.Request(url + "/chat/completions", data=cuerpo,
                                     headers={"Authorization": "Bearer " + key, "Content-Type": "application/json",
                                              # sin él, el cortafuegos de Groq da 403 «error code: 1010»
                                              "User-Agent": "suricata-panel/1.0"})
        nuevos = {dominio: {"intento": int(time.time())} for dominio in lote}
        try:
            with urllib.request.urlopen(req, timeout=timeout) as respuesta:
                contenido = json.load(respuesta)["choices"][0]["message"]["content"]
            datos = json.loads(contenido)["dominios"]
            if not isinstance(datos, dict):
                raise ValueError("Dominios inválidos")
            for dominio in lote:
                dato = datos.get(dominio)
                if (not isinstance(dato, dict) or dato.get("veredicto") not in ("malicioso", "legitimo", "dudoso")
                        or not isinstance(dato.get("motivo"), str)):
                    continue
                nuevos[dominio] = {"veredicto": dato["veredicto"], "motivo": " ".join(dato["motivo"].split())[:200],
                                   "revisado": int(time.time()), "modelo": modelo}
        except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError, ValueError, KeyError, IndexError, TypeError, UnicodeError):
            nuevos = {dominio: {"intento": int(time.time())} for dominio in lote}
        resultado.update({d: dato for d, dato in nuevos.items() if "veredicto" in dato})
        _guardar_cache(ruta, nuevos)
    return resultado
