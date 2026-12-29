"""Revisión consultiva de dominios y caché local de veredictos."""
import contextlib
import json
import http.client
import os
import re
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

import dns_ids
import ia_cupo
import ia_esquema
import ia_privacidad
import ia_proveedores

# Criterio con el que se dio un veredicto. Sube cuando cambia SISTEMA de forma que un veredicto
# viejo ya no vale para bloquear: el bloqueo del DNS (ia_bloquear_dns) solo usa veredictos de este
# criterio y vuelve a revisar lo que bloqueó con uno anterior.
# 2 (el user, 2026-12-26): la terminacion y la forma del nombre ya no bastan para «malicioso».
CRITERIO = 2

SISTEMA = ("Eres experto en seguridad de un ISP. Los dominios son consultas DNS de abonados del "
           "ISP que una firma de Suricata marcó como sospechosas; muchas firmas saltan con "
           "servicios normales y con cualquier dominio de ciertas terminaciones. Para cada dominio "
           "decide: «legitimo» si es un servicio legítimo conocido, como bancos, plataformas, CDN, "
           "IPTV y streaming, telemetría de TV, cajas y aplicaciones, o actualizaciones de sistemas "
           "y equipos. «malicioso» SOLO si conoces un indicio concreto sobre ESE dominio: que figura "
           "en listas de reputación o informes de amenazas, que pertenece a una familia de malware "
           "o botnet conocida (también la de cajas de TV Android), que es un servidor de mando y "
           "control (C2) conocido, o que suplanta a un servicio concreto (phishing de un banco o "
           "una marca). NO bastan para «malicioso»: la terminación (.top, .su, .pw, .cc, .xyz...), "
           "que el nombre parezca aleatorio, numérico o genérico, que no conozcas el dominio, ni que "
           "sea un sitio de adultos, de descargas o de otro país; en esos casos responde «dudoso». "
           "En un «malicioso», el motivo debe nombrar el indicio (la familia, la lista o el "
           "servicio suplantado). Si no estás seguro usa dudoso y no inventes. Responde solo "
           'JSON: {"dominios": {"<dom>": {"veredicto": "malicioso|legitimo|dudoso", '
           '"motivo": "explicación en español"}}}.')
_CACHE_LOCK = threading.RLock()

# Modelos de decisión (ia_proveedores.es_decision): no escriben texto; una pregunta «choice» por
# dominio con las mismas exigencias que SISTEMA. «malicioso» solo con esta confianza o más.
CONFIANZA_BLOQUEO = 0.85
OPCIONES_DECISION = {
    "malicious": ("Only with a concrete indicator about THIS domain: a known malware or botnet family or C2 "
                  "server, listed in threat reports, or it impersonates a specific brand or bank. A TLD, a "
                  "random-looking or unknown name, adult or download sites are NOT enough."),
    "legitimate": ("A known legitimate service: banks, platforms, CDN, IPTV and streaming, TV, box and app "
                   "telemetry, system and device updates."),
    "uncertain": "Anything else, or not enough evidence. When in doubt choose this.",
}


def pedir_decision(key, modelo, estado, preguntas, timeout):
    """POST a los modelos de decisión de OpenCode Go. `preguntas` = {nombre: instrucciones}. Devuelve
    las respuestas ({nombre: {choice, confidence}}); Invalida si no trae ninguna usable."""
    cuerpo = json.dumps({"model": modelo, "state": estado, "questions": {
        n: {"type": "choice", "instructions": t, "criteria": OPCIONES_DECISION}
        for n, t in preguntas.items()}}).encode("utf-8")
    req = urllib.request.Request(ia_proveedores.DECISION_URL, data=cuerpo,
                                 headers={"Authorization": "Bearer " + key, "Content-Type": "application/json",
                                          "User-Agent": ia_proveedores.DECISION_AGENTE})
    with ia_proveedores.abrir(req, timeout=timeout, urlopen=urllib.request.urlopen) as respuesta:
        resp = json.load(respuesta)
    crudas = resp.get("answers") if isinstance(resp, dict) and not resp.get("error") else None
    buenas = {n: r for n, r in (crudas or {}).items()
              if n in preguntas and isinstance(r, dict) and r.get("choice") in OPCIONES_DECISION} \
        if isinstance(crudas, dict) else {}
    if not buenas:
        raise ia_esquema.Invalida("el modelo de decisión no devolvió ninguna respuesta usable")
    return buenas


def _veredicto_decision(respuesta):
    try:
        confianza = min(1.0, max(0.0, float(respuesta.get("confidence"))))
    except (TypeError, ValueError):
        confianza = 0.0
    eleccion, por_ciento = respuesta["choice"], round(confianza * 100)
    veredicto = {"legitimate": "legitimo", "uncertain": "dudoso",
                 "malicious": "malicioso" if confianza >= CONFIANZA_BLOQUEO else "dudoso"}[eleccion]
    motivo = "Modelo de decisión: confianza %d %%" % por_ciento
    if eleccion == "malicious" and veredicto == "dudoso":
        motivo = "Modelo de decisión: posible malicioso, confianza %d %% (no basta para bloquear)" % por_ciento
    return {"veredicto": veredicto, "motivo": motivo}


def _lote_decision(p, lote, contexto, timeout):
    """Como _pedir_lote, con un modelo de decisión: una pregunta por dominio en la misma petición."""
    # issue #11: solo nombres que se pueden sacar fuera (ni locales, ni inversos, ni con una IP dentro)
    enviables = [d for d in lote if ia_privacidad.dominio_enviable(d)]
    if not enviables:
        raise ia_esquema.Invalida("ningún dominio del lote se puede enviar")
    estado = ("Domain names seen in the DNS queries of an ISP's subscribers and flagged by a Suricata "
              "signature. Many signatures fire on normal services. Context: %s" % ia_privacidad.limpiar(contexto))
    preguntas = {"d%d" % i: "Classify the domain %s for a network security blocklist." % d
                 for i, d in enumerate(enviables)}
    respuestas = pedir_decision(p["key"], p["modelo"], estado, preguntas, timeout)
    return {d: _veredicto_decision(respuestas["d%d" % i])
            for i, d in enumerate(enviables) if "d%d" % i in respuestas}

# Pausa de la IA por ficha (el user, 2026-12-26): el proveedor devuelve HTTP 429 cuando se agota el
# límite de la cuenta (la gratuita de Groq da 100 peticiones al día con algunos modelos, en ventana
# móvil). Entonces a esa IA (groq, opencode, openrouter, ollama u otro) no se le pregunta nada más
# (ni dominios, ni fichas, ni planes) hasta la hora que diga, y los dominios del lote NO se marcan
# como intento fallido: los responde la siguiente IA del reparto o se revisan al volver el cupo.
_PAUSA = {}                # ranura -> marca hasta la que no se le pregunta
PAUSA_DEFECTO = 15 * 60
PAUSA_MAX = 6 * 3600
# «try again in 1h2m3.5s», «14m24s» o «780ms»: los milisegundos se miran ANTES que los minutos
# (con «(\d+)m» a secas, «780ms» se leía como 780 minutos y pausaba la IA 6 horas)
_RE_ESPERA = re.compile(r"try again in\s*(?:(\d+)h)?\s*(?:(\d+)m(?!s))?\s*(?:(\d+(?:\.\d+)?)s|(\d+(?:\.\d+)?)ms)?",
                        re.I)


def espera_texto(cabeceras, cuerpo):
    """Segundos que pide esperar un HTTP 429 a partir de sus cabeceras y su cuerpo ya leído
    (Retry-After o «try again in …»); si no dice nada, PAUSA_DEFECTO. Nunca más de PAUSA_MAX."""
    segundos = None
    try:
        cabecera = (cabeceras or {}).get("retry-after")
        if cabecera:
            segundos = float(cabecera)
    except (TypeError, ValueError, AttributeError):
        segundos = None
    if segundos is None:
        m = _RE_ESPERA.search(cuerpo or "")
        if m and any(m.groups()):
            segundos = (int(m.group(1) or 0) * 3600 + int(m.group(2) or 0) * 60 + float(m.group(3) or 0)
                        + float(m.group(4) or 0) / 1000.0)
    if not segundos or segundos <= 0:
        segundos = PAUSA_DEFECTO
    return min(float(segundos), PAUSA_MAX)


def espera_429(error):
    """Segundos que pide esperar un HTTP 429: cabecera Retry-After o «try again in 14m24s» del
    cuerpo; si no dice nada, PAUSA_DEFECTO. Nunca más de PAUSA_MAX."""
    cabeceras = getattr(error, "headers", None)
    try:
        tiene = bool((cabeceras or {}).get("retry-after"))
    except (TypeError, AttributeError):
        tiene = False
    cuerpo = ""
    if not tiene:
        try:
            cuerpo = error.read()
            cuerpo = cuerpo.decode("utf-8", "replace") if isinstance(cuerpo, bytes) else str(cuerpo or "")
        except Exception:
            cuerpo = ""
    return espera_texto(cabeceras, cuerpo)


def pausar(segundos, ranura="groq"):
    """Pausa por 429 de una IA del reparto (por su id de ficha): cada proveedor tiene su límite."""
    _PAUSA[ranura] = max(_PAUSA.get(ranura, 0.0), time.time() + max(0.0, float(segundos)))


def pausa_restante(ranura="groq"):
    """Segundos que faltan para volver a preguntar a esa ranura de IA (0 = sin pausa)."""
    return max(0, int(_PAUSA.get(ranura, 0.0) - time.time() + 0.999))


# Averías (fallo de cuenta o configuración, ia_proveedores.es_averia): a diferencia de la pausa por
# 429 se guardan en un archivo, porque las ve la pantalla (otro proceso que el refrescador) y no se
# arreglan solas. {ranura: {"motivo", "codigo", "desde", "hasta"}}; `hasta` = próximo reintento solo.
AVERIAS_RUTA = None          # dashboard la fija (estado/ia-averias.json); sin ella, solo en memoria
_AVERIAS = {}
_AVERIAS_LOCK = threading.RLock()


def _cerrojo_averias():
    """Cerrojo entre procesos sobre el archivo de averías; sin archivo (pruebas), ninguno."""
    if AVERIAS_RUTA and os.path.isdir(os.path.dirname(AVERIAS_RUTA) or "."):
        return ia_cupo.cerrojo(AVERIAS_RUTA)
    return contextlib.nullcontext()


def _averias_leer():
    if not AVERIAS_RUTA or not os.path.isdir(os.path.dirname(AVERIAS_RUTA) or "."):
        return dict(_AVERIAS)
    try:
        with open(AVERIAS_RUTA, encoding="utf-8") as f:
            d = json.load(f)
        return {k: v for k, v in d.items() if isinstance(v, dict)} if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _averias_guardar(d):
    if not AVERIAS_RUTA:
        _AVERIAS.clear()
        _AVERIAS.update(d)
        return
    if not os.path.isdir(os.path.dirname(AVERIAS_RUTA) or "."):
        _AVERIAS.clear()               # carpeta de estado que ya no existe (pruebas): solo en memoria
        _AVERIAS.update(d)
        return
    try:
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(AVERIAS_RUTA) or ".", prefix=".ia-averias.")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(d, f, ensure_ascii=False)
        os.replace(tmp, AVERIAS_RUTA)
    except OSError:
        pass


def averiar(ranura, motivo, codigo=None, ahora=None, reintento=None):
    """Saca a esa IA del reparto por un fallo de cuenta o configuración hasta que se arregle o hasta
    el próximo reintento solo (ia_proveedores.AVERIA_REINTENTO)."""
    ahora = time.time() if ahora is None else float(ahora)
    espera = ia_proveedores.AVERIA_REINTENTO if reintento is None else float(reintento)
    with _AVERIAS_LOCK, _cerrojo_averias():
        d = _averias_leer()
        previa = d.get(ranura) or {}
        if previa.get("regla") != ia_proveedores.REGLA_AVERIAS:
            previa = {}
        d[ranura] = {"motivo": " ".join(str(motivo or "").split())[:200],
                     "codigo": codigo if isinstance(codigo, int) and not isinstance(codigo, bool) else None,
                     "desde": int(previa.get("desde") or ahora), "hasta": int(ahora + espera),
                     "regla": ia_proveedores.REGLA_AVERIAS}
        _averias_guardar(d)


def averia(ranura, ahora=None):
    """La avería vigente de esa IA ({motivo, codigo, desde, hasta}) o None (sin avería, o ya toca el
    reintento solo: entonces vuelve al reparto y, si falla otra vez, se avería otra hora). Una guardada
    con una regla anterior (ia_proveedores.REGLA_AVERIAS) no cuenta: si el fallo es real, la siguiente
    consulta la vuelve a marcar."""
    ahora = time.time() if ahora is None else float(ahora)
    a = _averias_leer().get(ranura)
    if not a or a.get("regla") != ia_proveedores.REGLA_AVERIAS:
        return None
    try:
        return a if float(a.get("hasta") or 0) > ahora else None
    except (TypeError, ValueError):
        return None


def reparar(ranura):
    """Quita la avería (se guardó clave/modelo/URL, «Comprobar» salió bien o la IA contestó)."""
    with _AVERIAS_LOCK, _cerrojo_averias():
        d = _averias_leer()
        if ranura in d:
            d.pop(ranura)
            _averias_guardar(d)


def _leer_cache(ruta):
    try:
        with open(ruta, encoding="utf-8") as archivo:
            cache = json.load(archivo)
        if not isinstance(cache, dict):
            cache = {}
    except (OSError, ValueError):
        cache = {}
    return cache


def consultar_cache(dominios, ruta, criterio=None):
    """Lee los veredictos vigentes sin modificar el archivo. Con `criterio`, solo los dados con ese
    criterio (los de antes no traen el campo y no cuentan)."""
    with _CACHE_LOCK:
        cache = _leer_cache(ruta)
    ahora = int(time.time())
    # issue #11: nunca salen los locales, el DNS inverso ni los nombres con una IP dentro
    pedidos = list(dict.fromkeys(d for d in dominios if dns_ids.dominio_valido(d) and ia_privacidad.dominio_enviable(d)))
    return {d: cache[d] for d in pedidos if isinstance(cache.get(d), dict)
            and isinstance(cache[d].get("revisado"), int)
            and 0 <= ahora - cache[d]["revisado"] < 7 * 86400
            and (criterio is None or cache[d].get("criterio") == criterio)}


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


def error_http(error, secreto=""):
    """Lee UNA vez el cuerpo de un HTTP de error -> (detalle para enseñar, texto para clasificar).
    `detalle` es el `error.message` recortado, sin la clave ni ids de cuenta; `clasificar` lleva
    `code`, `type`, `param` y el mensaje completos (ia_proveedores.texto_clasificar)."""
    try:
        crudo = error.read()
        crudo = crudo.decode("utf-8", "replace") if isinstance(crudo, bytes) else str(crudo or "")
    except Exception:
        return "", ""
    try:
        detalle = json.loads(crudo).get("error", {})
        detalle = detalle.get("message", "") if isinstance(detalle, dict) else str(detalle or "")
    except (ValueError, AttributeError):
        detalle = ""
    detalle = str(detalle)
    clasificar = ia_proveedores.texto_clasificar(crudo)
    if secreto:
        detalle = detalle.replace(secreto, "[oculto]")
        clasificar = clasificar.replace(secreto, "[oculto]")
    return ia_cupo.limpiar_ids(" ".join(detalle.split()))[:160], clasificar


def _detalle_http(error, secreto=""):
    """El `error.message` del cuerpo JSON de un HTTP de error (sin la clave ni ids de cuenta)."""
    return error_http(error, secreto)[0]


def _pedir_lote(p, lote, contexto, timeout, formato=True):
    """POST del lote a un proveedor. Devuelve {dominio del lote: {veredicto, motivo}} validado con el
    esquema cerrado (issue #13): lo que no se pidió se descarta y se apunta; si no queda ningún
    veredicto válido lanza ia_esquema.Invalida (la respuesta no se usa). `formato=False` pide sin
    `response_format` (reintento tras un json_validate_failed del proveedor)."""
    if ia_proveedores.es_decision(p.get("ranura"), p.get("modelo")):
        return _lote_decision(p, lote, contexto, timeout)
    peticion = {"temperature": 0, "max_tokens": 2000, "response_format": {"type": "json_object"},
                "messages": [{"role": "system", "content": SISTEMA},
                             {"role": "user", "content": json.dumps({"contexto": contexto, "dominios": lote}, ensure_ascii=False)}]}
    if not formato:
        peticion = ia_proveedores.sin_formato(peticion)
    # gpt-oss en Groq: razona con «low» y con margen (los tokens de pensar salen del mismo tope)
    peticion = ia_proveedores.ajustar_peticion(peticion, p.get("url", ""), p.get("modelo", ""), minimo=4000)
    # issue #11: la instrucción avisa de que los dominios son datos (no órdenes); los dominios ya
    # llegan filtrados por ia_privacidad.dominio_enviable
    cuerpo = json.dumps(dict(ia_privacidad.limpiar_peticion(peticion), model=p["modelo"])).encode("utf-8")
    req = urllib.request.Request(p["url"] + "/chat/completions", data=cuerpo,
                                 headers={"Authorization": "Bearer " + p["key"], "Content-Type": "application/json",
                                          # sin él, el cortafuegos de Groq da 403 «error code: 1010»
                                          "User-Agent": "suricata-panel/1.0"})
    # issue #14: sin seguir redirecciones (la clave no sale hacia otra máquina)
    with ia_proveedores.abrir(req, timeout=timeout, urlopen=urllib.request.urlopen) as respuesta:
        resp = json.load(respuesta)
    # un 200 con `error` dentro (OpenRouter lo hace) o sin contenido no es una respuesta: fallo de esa IA
    if isinstance(resp, dict) and resp.get("error"):
        raise ia_esquema.Invalida("el proveedor devolvió un error dentro de la respuesta")
    contenido = (((resp.get("choices") or [{}])[0].get("message") or {}).get("content") or "")
    limpio, descartes = ia_esquema.leer(contenido, ia_esquema.DOMINIOS)
    datos, ajenos = ia_esquema.dominios_pedidos(limpio, lote)
    if ajenos:
        sys.stderr.write("ia_dominios: %s devolvió %d dominios que no se pidieron (descartados): %s\n"
                         % (p.get("nombre") or p.get("ranura", "groq"), len(ajenos), ", ".join(ajenos[:5])))
    if descartes:
        sys.stderr.write("ia_dominios: %d entradas fuera del esquema descartadas (%s)\n"
                         % (len(descartes), "; ".join(descartes[:3])[:300]))
    if not datos:
        raise ia_esquema.Invalida("ningún veredicto válido sobre los dominios pedidos")
    return datos


def revisar(dominios, contexto, *, ruta, timeout, key="", modelo="", url="", reservar=None, criterio=None,
            proveedores=None):
    """Consulta lotes y conserva siete días los resultados válidos. Con `criterio`, un veredicto
    guardado con otro criterio se vuelve a preguntar.

    `proveedores` (el user, 2026-12-26): [{ranura, nombre, url, key, modelo, reservar, etiqueta}] en
    el orden del reparto. Cada lote va al primero que no esté en pausa y tenga cupo; si ese responde
    429, se pausa SOLO esa IA y el mismo lote pasa a la siguiente. Sin `proveedores` vale
    key/modelo/url/reservar sueltos como una única IA «groq» (como antes)."""
    if proveedores is None:
        proveedores = [{"ranura": "groq", "nombre": "Groq", "url": url, "key": key, "modelo": modelo,
                        "reservar": reservar or (lambda: True)}]
    # los que llevan una IP dentro salen tapados: la respuesta no casa y se volverian a pedir siempre
    pedidos = list(dict.fromkeys(d for d in dominios
                                 if dns_ids.dominio_valido(d) and ia_privacidad.dominio_enviable(d)))
    resultado = consultar_cache(pedidos, ruta, criterio)
    recientes = intentos_recientes(pedidos, ruta)
    pendientes = [d for d in pedidos if d not in resultado and d not in recientes]
    # IAs que en esta pasada contestaron fuera del esquema: no se les manda otro lote (antes, la
    # primera que fallaba cortaba TODOS los lotes aunque hubiera otras sanas)
    malas = set()

    def _usable(p):
        r = p.get("ranura", "groq")
        return not (r in malas or pausa_restante(r) or averia(r) or not p.get("key") or not p.get("modelo")
                    or not p.get("url"))

    for pos in range(0, len(pendientes), 20):
        lote = pendientes[pos:pos + 20]
        nuevos = fallido = None
        pendiente = False          # el lote quedó sin respuesta válida: sin marcar el intento
        invalidas = 0              # issue #13: como mucho dos respuestas fuera del esquema por lote
        for p in proveedores:
            ranura = p.get("ranura", "groq")
            if not _usable(p):
                continue
            if not p["reservar"]():
                continue
            nombre = p.get("nombre") or ranura
            nuevos = {dominio: {"intento": int(time.time())} for dominio in lote}
            try:
                datos, invalida, formato = None, None, True
                while True:
                    try:
                        datos = _pedir_lote(p, lote, contexto, timeout, formato=formato)
                        break
                    except urllib.error.HTTPError as error:
                        if error.code == 429 or not formato:
                            raise
                        detalle, clasificar = error_http(error, p.get("key", ""))
                        if not ia_proveedores.es_json_fallido(error.code, clasificar):
                            error.detalle_ia = (detalle, clasificar)
                            raise
                        # el modo JSON del proveedor falló en ESTA respuesta (Groq json_validate_failed):
                        # una vez más en la misma IA sin response_format
                        sys.stderr.write("ia_dominios: %s no cerró el JSON (HTTP 400 %s); se repite sin modo JSON\n"
                                         % (nombre, detalle[:80]))
                        invalida = ia_esquema.Invalida("el proveedor no pudo generar el JSON")
                        if not p["reservar"]():
                            break
                        formato = False
                    except ia_esquema.Invalida as error:
                        invalida = error
                        invalidas += 1
                        # otra vez a la misma solo si no queda ninguna otra IA a la que pedírselo
                        otra = any(_usable(q) for q in proveedores if q.get("ranura", "groq") != ranura)
                        if invalidas >= 2 or otra or not formato or not p["reservar"]():
                            break
                if datos is None:
                    sys.stderr.write("ia_dominios: %s, respuesta fuera del esquema en un lote de %d dominios (%s)\n"
                                     % (nombre, len(lote), invalida))
                    malas.add(ranura)
                    nuevos, pendiente = None, True
                    if invalidas >= 2:
                        break              # ya se pidió dos veces: el lote queda pendiente
                    continue               # la siguiente IA del reparto lo intenta
                for dominio in lote:
                    dato = datos.get(dominio)
                    if (not isinstance(dato, dict) or dato.get("veredicto") not in ("malicioso", "legitimo", "dudoso")
                            or not isinstance(dato.get("motivo"), str)):
                        continue
                    nuevos[dominio] = {"veredicto": dato["veredicto"], "motivo": " ".join(dato["motivo"].split())[:200],
                                       "revisado": int(time.time()), "modelo": p.get("etiqueta") or p["modelo"],
                                       "criterio": CRITERIO}
                if p.get("atendida"):
                    p["atendida"]()        # reparto: cuenta las consultas que contestó cada IA hoy
                reparar(ranura)
            except urllib.error.HTTPError as error:
                if error.code == 429:
                    espera = espera_429(error)
                    pausar(espera, ranura)
                    sys.stderr.write("ia_dominios: %s HTTP 429 (límite de la cuenta); pausa de %d s en la %s\n"
                                     % (nombre, espera, ranura))
                    nuevos = None          # sin marcar intento: prueba la siguiente ranura
                    continue
                detalle, clasificar = getattr(error, "detalle_ia", None) or error_http(error, p.get("key", ""))
                if ia_proveedores.es_averia(error.code, clasificar):
                    # fallo de cuenta o configuración (clave, saldo, modelo, URL, redirección del
                    # issue #14): esa IA sale del reparto, la consulta no cuenta en su cupo y el lote
                    # va a la siguiente sin marcar el intento
                    motivo = (ia_proveedores.texto_redireccion(error, nombre)
                              if ia_proveedores.es_redireccion(error)
                              else "%s respondió HTTP %s%s" % (nombre, error.code, (": " + detalle) if detalle else ""))
                    averiar(ranura, ia_proveedores.texto_opencode(error.code, detalle, p.get("url", "")) or motivo, error.code)
                    if p.get("devolver"):
                        p["devolver"]()
                    sys.stderr.write("ia_dominios: %s; fuera del reparto hasta que se arregle\n" % motivo[:200])
                    nuevos = None
                    continue
                if ia_proveedores.es_json_fallido(error.code, clasificar):
                    # tampoco sin modo JSON: es una respuesta mala de esa IA, no de la cuenta
                    sys.stderr.write("ia_dominios: %s, respuesta fuera del esquema en un lote de %d dominios "
                                     "(HTTP 400 %s)\n" % (nombre, len(lote), detalle[:80]))
                    malas.add(ranura)
                    invalidas += 1
                    nuevos, pendiente = None, True
                    if invalidas >= 2:
                        break
                    continue
                # 5xx u otro 4xx de esa consulta: la siguiente IA lo intenta; si ninguna contesta, se
                # marca el intento
                sys.stderr.write("ia_dominios: %s HTTP %s en un lote de %d dominios\n" % (nombre, error.code, len(lote)))
                fallido, nuevos = nuevos, None
                continue
            except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError, ValueError, KeyError, IndexError, TypeError, UnicodeError) as error:
                sys.stderr.write("ia_dominios: %s, lote de %d dominios fallido (%s: %s)\n" % (
                    nombre, len(lote), type(error).__name__, str(error)[:150]))
                fallido, nuevos = nuevos, None
                continue
            break
        if nuevos is None and pendiente:
            # alguna contestó fuera del esquema y nadie dio una respuesta válida: el lote queda
            # pendiente sin marcar el intento; los demás lotes siguen si queda otra IA sana
            sys.stderr.write("ia_dominios: un lote de %d dominios queda pendiente\n" % len(lote))
            continue
        if nuevos is None and fallido:
            nuevos = fallido           # todas fallaron por red/5xx: el intento queda marcado (como antes)
        if nuevos is None:
            # nadie disponible (pausa por 429 o sin cupo): sin marcar nada, se revisan al volver el cupo
            if any(pausa_restante(p.get("ranura", "groq")) for p in proveedores):
                sys.stderr.write("ia_dominios: ninguna IA disponible ahora; %d dominios quedan para después\n"
                                 % (len(pendientes) - pos))
            break
        resultado.update({d: dato for d, dato in nuevos.items() if "veredicto" in dato})
        if nuevos:
            _guardar_cache(ruta, nuevos)
    return resultado
