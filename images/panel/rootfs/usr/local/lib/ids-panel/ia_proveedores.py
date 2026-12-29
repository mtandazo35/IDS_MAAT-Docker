"""Proveedores de IA del panel: datos y validaciones; la única pieza de red es `abrir` (issue #14).

Reparto entre todas las IAs (el user, 2026-12-26): ya no hay «principal» y «respaldo». Cada IA de
la lista (Groq, OpenCode, OpenRouter, Ollama y Otro) tiene su ficha con clave, modelo, URL (Ollama y
Otro), tope diario, interruptor «En el reparto» y la marca «preferida». Cada consulta
va a la IA útil con MÁS cupo restante en porcentaje (las preferidas primero mientras tengan cupo); un
429 o el tope gastado deja fuera solo a esa IA y la consulta pasa a la siguiente.
Todos los proveedores hablan la API de OpenAI (POST {chat}/chat/completions con Bearer).
Las peticiones las hace dashboard.py; aquí solo está qué es cada proveedor, cómo se lee cada ficha y
cómo se pasa la configuración vieja (principal/respaldo) a las fichas sin perder nada.
Issue #14: toda petición a una IA pasa por `abrir`, que NO sigue redirecciones: un 3xx podría llevar
la clave (cabecera Authorization) y los datos a otra máquina, sobre todo con Ollama/Otro por http.
"""
import ipaddress
import json
import re
import urllib.error
import urllib.parse
import urllib.request

import ia_licencias

# Códigos de redirección: con `abrir` llegan como urllib.error.HTTPError y nunca se siguen.
REDIRECCIONES = (301, 302, 303, 307, 308)

# OpenCode Go (https://opencode.ai/docs/console/go/): «designed for OpenCode and other coding agents»;
# el cliente debe mandar tráfico típico de agente de programación y un `x-opencode-session` estable por
# conversación, y «Traffic is monitored for abuse». El panel NO es un agente de programación y no
# falsea esa cabecera: los modelos de texto de Go no le sirven (dan HTTP 400 «missing
# x-opencode-session»). Desde el panel solo vale el catálogo de saldo (pago por uso).
GO_SOLO_AGENTES = ("Los modelos de texto de OpenCode Go solo sirven para agentes de programación; desde el panel, "
                   "con la suscripción Go elige un modelo de decisión (solo revisa dominios) o usa saldo "
                   "(pago por uso) en opencode.ai")
OPENCODE_SIN_SALDO = ("Ese modelo se cobra del saldo de OpenCode (pago por uso) y la cuenta no tiene saldo: "
                      "recárgalo en opencode.ai o, con la suscripción Go, elige un modelo de decisión (solo "
                      "revisa dominios)")

# Modelos de DECISIÓN de OpenCode Go (https://opencode.ai/docs/go/): a diferencia de los de texto, la
# documentación los ofrece a cualquier cliente con la clave de Go («a script»), sin x-opencode-session.
# No escriben texto: responden preguntas tipadas sobre un `state`, así que solo revisan dominios.
DECISION_BASE = "https://opencode.ai/inference/go/systemone/v1"
DECISION_URL = DECISION_BASE + "/systemone"
DECISION_ETIQUETA = "decisión · suscripción Go · solo revisa dominios"
DECISION_AGENTE = "ids-maat-panel/1.0"
_RE_DECISION = re.compile(r"jev-\d[\w.]*|[a-z0-9][\w.-]*-decision(?:-\d[\w.]*)?", re.I)


def es_decision(proveedor, modelo):
    """¿Es un modelo de decisión de OpenCode Go? (jev-1.16, gemini-decision-2, gpt-6-luna-decision…)"""
    return proveedor == "opencode" and bool(_RE_DECISION.fullmatch(str(modelo or "").strip()))


def modelos_decision(datos):
    """[{id, dueno, contexto, chat, catalogo}] de los modelos de decisión del catálogo de Go."""
    lista = datos.get("data") if isinstance(datos, dict) else None
    ids = sorted({str(m.get("id") or "").strip() for m in lista or () if isinstance(m, dict)}) if isinstance(lista, list) else []
    return [{"id": mid[:120], "dueno": DECISION_ETIQUETA, "contexto": None, "chat": DECISION_BASE, "catalogo": "go"}
            for mid in ids if mid.isprintable() and es_decision("opencode", mid)]


# Avería de una IA del reparto: un fallo de CUENTA o CONFIGURACIÓN (clave, saldo, permiso, modelo,
# URL) no se arregla solo en la siguiente consulta, así que esa IA sale del reparto hasta que alguien
# la arregle (guardar clave/modelo/URL o «Comprobar» con éxito) o, como red de seguridad, hasta que
# pase AVERIA_REINTENTO y se vuelva a probar sola. El 429 (límite) tiene su propia pausa; los 5xx y
# los cortes de red no son avería: la consulta pasa a la siguiente IA y esta sigue en el reparto.
AVERIA_REINTENTO = 3600
# versión de la regla de clasificación (es_averia). Se guarda con cada avería y con cada comprobación
# de modelo: lo guardado con una regla anterior no se sigue enseñando tras actualizar (el user,
# 2026-12-27: el 400 de Groq guardado antes de instalar el arreglo seguía en pantalla). Súbela al
# cambiar es_averia.
REGLA_AVERIAS = 2
CODIGOS_AVERIA = (401, 402, 403, 404)
# Un 400 o un 403 solo es avería si el texto del proveedor dice que la CUENTA o la CONFIGURACIÓN está
# mal (el user, 2026-12-27: un 400 «Failed to validate JSON» de Groq la sacaba una hora del reparto).
# Lo demás (JSON mal cerrado, petición demasiado larga, filtro de contenido, moderación) es un fallo
# de ESA consulta: pasa a la siguiente IA y esta sigue en el reparto. Se clasifica con `error.code`,
# `param` y el mensaje COMPLETOS (texto_clasificar), no con el recorte que se enseña.
# - de la consulta: nunca avería, aunque el texto diga además otra cosa
_RE_FALLO_CONSULTA = re.compile(
    r"json_validate_failed|validate json|failed_generation|generate json|json schema|does not match the "
    r"(?:expected )?schema|context|token|too long|too large|maximum|length", re.I)
# - 400 de configuración: modelo inexistente o retirado, parámetro no soportado, cabecera o clave
_RE_400_CONFIG = re.compile(
    r"does not exist|not found|decommissioned|deprecated|no such model|invalid model|model_not_found|"
    r"unsupported|not supported|unknown parameter|unrecognized|\bparam=|x-opencode-session|api[ _-]?key|"
    r"\bclave\b", re.I)
# - 403 por moderación del contenido de esa petición (OpenRouter): no es la cuenta
_RE_403_MODERACION = re.compile(r"moderation|flagged|content policy|safety", re.I)
# fallo del modo JSON del proveedor (Groq: code json_validate_failed): se repite UNA vez la misma
# consulta en la misma IA sin `response_format`; si vuelve a fallar, pasa a la siguiente
_RE_JSON_FALLIDO = re.compile(r"json_validate_failed|failed to validate json|failed_generation|"
                              r"failed to generate json", re.I)


def texto_clasificar(cuerpo):
    """Cuerpo (texto) de un HTTP de error -> «code type param=… message» completos para clasificar.
    Si no es el JSON de error de OpenAI, el cuerpo tal cual."""
    try:
        err = json.loads(cuerpo or "").get("error")
    except (ValueError, AttributeError):
        return str(cuerpo or "")
    if not isinstance(err, dict):
        return str(err or cuerpo or "")
    partes = [str(err.get("code") or ""), str(err.get("type") or "")]
    if err.get("param"):
        partes.append("param=%s" % err.get("param"))
    partes.append(str(err.get("message") or ""))
    return " ".join(x for x in partes if x)


def es_averia(codigo, detalle=""):
    """¿Ese HTTP del proveedor es un fallo de cuenta o configuración que saca a la IA del reparto?
    401/402/404 y las redirecciones (issue #14) siempre; un 403 salvo moderación; un 400 solo con
    señal de configuración, y nunca un fallo de JSON o de tamaño de esa consulta."""
    if not isinstance(codigo, int) or isinstance(codigo, bool):
        return False
    texto = str(detalle or "")
    if codigo in REDIRECCIONES or codigo in (401, 402, 404):
        return True
    if codigo == 403:
        return not _RE_403_MODERACION.search(texto)
    if codigo == 400:
        return bool(_RE_400_CONFIG.search(texto)) and not _RE_FALLO_CONSULTA.search(texto)
    return False


def es_json_fallido(codigo, detalle=""):
    """¿Un 400 del modo JSON del proveedor (el modelo no cerró el JSON en esta respuesta)?"""
    return codigo == 400 and bool(_RE_JSON_FALLIDO.search(str(detalle or "")))


def sin_formato(peticion):
    """La petición sin `response_format` (reintento tras un json_validate_failed)."""
    return {k: v for k, v in peticion.items() if k != "response_format"}


# Groq con gpt-oss (console.groq.com/docs/reasoning): razona antes de contestar y esos tokens salen
# del mismo max_tokens; con poco margen corta el JSON a medias y Groq responde 400
# json_validate_failed. Admite reasoning_effort low/medium/high (no reasoning_format).
TOKENS_RAZONA = 2000


def ajustar_peticion(peticion, chat, modelo, minimo=TOKENS_RAZONA):
    """La petición lista para ese proveedor y modelo: con gpt-oss en Groq, razonamiento «low» y al
    menos `minimo` tokens de salida. Las demás, sin cambios."""
    if "gpt-oss" not in str(modelo or "").lower() or "api.groq.com" not in str(chat or ""):
        return peticion
    out = dict(peticion)
    out.setdefault("reasoning_effort", "low")
    try:
        actual = int(out.get("max_tokens") or 0)
    except (TypeError, ValueError):
        actual = 0
    out["max_tokens"] = max(actual, int(minimo))
    return out


def texto_opencode(codigo, detalle, url=None):
    """Mensaje claro para dos errores de OpenCode desde el panel; "" si no es ninguno de los dos.
    Con `url`, solo si es de opencode.ai (un 402 «credits» de OpenRouter no es de OpenCode)."""
    if url is not None and not str(url).startswith("https://opencode.ai/"):
        return ""
    d = str(detalle or "").lower()
    if "x-opencode-session" in d:
        return GO_SOLO_AGENTES
    if codigo == 402 and ("balance" in d or "saldo" in d or "credit" in d):
        return OPENCODE_SIN_SALDO
    return ""


class _SinRedireccion(urllib.request.HTTPRedirectHandler):
    """No sigue ninguna redirección: sin petición nueva, urllib lanza el 3xx como HTTPError."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class NoPermitida(urllib.error.URLError):
    """La edición comercial no deja salir esa consulta (issue #32). Es un URLError: quien llama la trata
    como una IA que no contesta y sigue con la siguiente."""


def _comprobar_licencia(req):
    """Ninguna consulta (POST) sale hacia un modelo sin aprobar. Un GET solo lleva la clave del usuario
    (lista de modelos, cuenta): no lleva datos de nadie y hace falta para configurar."""
    if req.data is None or not ia_licencias.licencias_feeds.comercial():
        return
    try:
        modelo = json.loads(req.data)["model"]
    except (ValueError, KeyError, TypeError):
        modelo = ""
    ok, motivo = ia_licencias.permitida(req.full_url, modelo)
    if not ok:
        raise NoPermitida(motivo)


_ABRIDOR = urllib.request.build_opener(_SinRedireccion)
_URLOPEN = urllib.request.urlopen


def abrir(req, timeout, urlopen=None):
    """Abre la petición a una IA sin seguir redirecciones (issue #14). `urlopen` es el que ve quien
    llama (urllib.request.urlopen en su espacio de nombres): si no es el de la biblioteca (una prueba
    lo sustituyó), se usa ese tal cual; en el panel siempre es el real y va por el abridor sin
    redirecciones."""
    _comprobar_licencia(req)
    if urlopen is not None and urlopen is not _URLOPEN:
        return urlopen(req, timeout=timeout)
    return _ABRIDOR.open(req, timeout=timeout)


def es_redireccion(error):
    return getattr(error, "code", None) in REDIRECCIONES


def texto_redireccion(error, nombre=""):
    """Mensaje para el usuario de un 3xx no seguido (sin la URL de destino ni datos de la cuenta)."""
    quien = (nombre + ": ") if nombre else ""
    return ("%sel servicio respondió con una redirección (HTTP %s) y no se sigue: revisa la URL"
            % (quien, getattr(error, "code", "3xx")))

# id -> datos del proveedor. `chat` es la base de /chat/completions; `modelos`, la lista de modelos.
PROVEEDORES = {
    "groq": {
        "nombre": "Groq",
        "chat": "https://api.groq.com/openai/v1",
        "modelos": "https://api.groq.com/openai/v1/models",
        "consola": "https://console.groq.com/",
        "claves": "https://console.groq.com/keys",
        "aviso": "La cuenta gratuita da 100 peticiones al día con algunos modelos.",
    },
    "opencode": {
        "nombre": "OpenCode",
        "chat": "https://opencode.ai/inference/openai/v1",
        "modelos": "https://opencode.ai/inference/v1/models",
        # suscripción Go: su propio catálogo (https://opencode.ai/docs/go). De él solo se ofrecen los
        # modelos de decisión; los de texto son para agentes de programación.
        "modelos_go": "https://opencode.ai/inference/go/v1/models",
        "consola": "https://opencode.ai/console",
        "claves": "https://opencode.ai/console",
        "aviso": ("Con la suscripción Go sirven sus modelos de decisión (solo revisan dominios). Los "
                  "modelos de chat piden saldo (pago por uso) en opencode.ai; los gratis solo funcionan "
                  "dentro de su aplicación."),
    },
    "openrouter": {
        "nombre": "OpenRouter",
        "chat": "https://openrouter.ai/api/v1",
        "modelos": "https://openrouter.ai/api/v1/models",
        # GET /api/v1/key: valida la clave (/models no la pide) y dice si solo puede usar gratis
        "cuenta": "https://openrouter.ai/api/v1/key",
        "consola": "https://openrouter.ai/",
        "claves": "https://openrouter.ai/keys",
        "aviso": "Los modelos «:free» dan 50 peticiones al día (1.000 con 10 créditos comprados).",
    },
    "otro": {
        "nombre": "Otro (compatible con OpenAI)",
        "chat": "",
        "modelos": "",
        "consola": "",
        "claves": "",
        "aviso": ("Cualquier servicio con la API de OpenAI: escribe su URL base (https://…/v1). Un Ollama "
                  "de tu red privada va por http con su IP (http://10.0.0.5:11434/v1) y cualquier palabra "
                  "como clave; el modelo gasta la RAM y la CPU de esa máquina: si no da para más, usa uno "
                  "pequeño cuantizado (Qwen o Gemma de 4 a 8 B)."),
    },
}
ORDEN = ("groq", "opencode", "openrouter", "otro")
RANURAS = ("principal", "respaldo")
NOMBRE_RANURA = {"principal": "IA principal", "respaldo": "IA de respaldo"}

# Dónde se guarda cada campo en conf/feeds.conf. La principal conserva GROQ_API_KEY y GROQ_MODEL
# (lo que ya había guardado sigue valiendo); IA_RESPALDO_KEY se guarda cifrada como las demás.
CAMPOS = {
    "principal": {"proveedor": "IA_PRINCIPAL_PROVEEDOR", "url": "IA_PRINCIPAL_URL",
                  "key": "GROQ_API_KEY", "modelo": "GROQ_MODEL", "cuota": "IA_PRINCIPAL_CUOTA"},
    "respaldo": {"proveedor": "IA_RESPALDO_PROVEEDOR", "url": "IA_RESPALDO_URL",
                 "key": "IA_RESPALDO_KEY", "modelo": "IA_RESPALDO_MODEL", "cuota": "IA_RESPALDO_CUOTA"},
}
SECRETOS = ("IA_RESPALDO_KEY",)
CUOTA_DEFECTO = {"principal": 90, "respaldo": 45}
CUOTA_MAX = 5000

# Modelos que no sirven para el análisis (no son de chat): voz, guardas, embeddings.
NO_CHAT = ("guard", "whisper", "tts", "playai", "orpheus", "embed", "distil-whisper",
           "lyria", "musicgen", "dall-e", "stable-diffusion", "veo-", "sora-")     # música, imagen y vídeo


def es_proveedor(pid):
    return pid in PROVEEDORES


# Redes donde se acepta http (issue #14: un Ollama local sirve por http://IP:11434/v1). Solo IPs
# privadas escritas tal cual: un nombre con http podría resolverse mañana a otra cosa (rebinding) y
# sale en claro. Sin loopback (127.0.0.1 dentro del panel es el propio contenedor), sin 100.64/10
# (las VPN de los puntos) y sin las redes de documentación (192.0.2.0/24…), que Python da por privadas.
REDES_HTTP = tuple(ipaddress.ip_network(r) for r in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"))
MSG_HTTP = ("Con http:// solo vale la IP privada de una máquina de tu red (10.x, 172.16–31.x, 192.168.x "
            "o IPv6 fc00::/7), por ejemplo http://10.0.0.5:11434/v1; cualquier otro destino va por https://.")


def _ip_privada(host):
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return None
    return any(ip in red for red in REDES_HTTP if red.version == ip.version)


def validar_url(url):
    """Mensaje de error de la URL de «otro», o "" si vale."""
    url = (url or "").strip()
    if not url:
        return "Escribe la URL base del servicio (https://…)."
    if len(url) > 200:
        return "La URL es demasiado larga."
    bajo = url.lower()
    esquema = "https" if bajo.startswith("https://") else ("http" if bajo.startswith("http://") else "")
    if not esquema:
        return "La URL tiene que empezar por https:// (o http:// hacia una IP privada de tu red)."
    if any(c.isspace() for c in url) or not url.isprintable():
        return "La URL no puede llevar espacios ni caracteres de control."
    resto = url[len(esquema) + 3:]
    if not resto or resto.startswith("/") or "@" in resto.split("/", 1)[0]:
        return "La URL no es válida (sin usuario ni contraseña dentro)."
    if esquema == "http":
        try:
            partes = urllib.parse.urlsplit(url)
            partes.port                          # un puerto que no es número lanza ValueError
        except ValueError:
            return "La URL no es válida."
        if partes.query or partes.fragment or not _ip_privada(partes.hostname or ""):
            return MSG_HTTP
    return ""


def normalizar_url(url):
    return (url or "").strip().rstrip("/")


def cuota_valida(valor):
    """El tope diario como entero 1..CUOTA_MAX, o None si no vale."""
    try:
        n = int(str(valor).strip())
    except (TypeError, ValueError):
        return None
    return n if 1 <= n <= CUOTA_MAX else None


def ranura(nombre, conf_get):
    """La configuración de una ranura leída con `conf_get(clave)` (feeds.conf, descifrado).

    Devuelve None para un respaldo sin configurar. La principal sin proveedor guardado es Groq."""
    campos = CAMPOS[nombre]
    prov = (conf_get(campos["proveedor"]) or "").strip()
    if not prov:
        if nombre == "respaldo":
            return None
        prov = "groq"
    if prov not in PROVEEDORES:
        prov = "otro"
    datos = PROVEEDORES[prov]
    url = normalizar_url(conf_get(campos["url"])) if prov == "otro" else ""
    chat = url if prov == "otro" else datos["chat"]
    modelos = (url + "/models") if (prov == "otro" and url) else datos["modelos"]
    cuota = cuota_valida(conf_get(campos["cuota"]) or "") or CUOTA_DEFECTO[nombre]
    return {"ranura": nombre, "proveedor": prov, "nombre": datos["nombre"], "url": url,
            "chat": chat, "modelos_url": modelos,
            "key": (conf_get(campos["key"]) or "").strip(),
            "modelo": (conf_get(campos["modelo"]) or "").strip(), "cuota": cuota}


def util(r):
    """¿Se le puede preguntar? (proveedor con URL, clave y modelo)."""
    return bool(r and r.get("chat") and r.get("key") and r.get("modelo"))


def es_no_chat(modelo):
    return any(x in (modelo or "").lower() for x in NO_CHAT)


def etiqueta_modelo(r):
    """Cómo se apunta quién dio un veredicto: el modelo tal cual con Groq (como siempre) y
    «proveedor/modelo» con los demás."""
    if not isinstance(r, dict) or not r.get("modelo"):
        return ""
    quien = r.get("id") or r.get("proveedor") or "groq"      # la ficha: «ollama/…» se distingue de «otro/…»
    return r["modelo"] if quien == "groq" else "%s/%s" % (quien, r["modelo"])


def filtrar_modelos(proveedor, datos):
    """[{id, dueno, contexto}] de los modelos de chat de una respuesta GET /models."""
    return filtrar_compatibles(proveedor, datos)[0]


def es_base_opencode(url):
    """¿Es una base de chat de OpenCode de SALDO? Sale del catálogo (api.chat-completions.base_url) y
    se guarda; solo se acepta https://opencode.ai/inference/… para que nunca mande la clave a otro
    sitio, y nunca una base de Go (/inference/go/…: solo para agentes de programación)."""
    u = str(url or "").strip()
    return (u.startswith("https://opencode.ai/inference/") and not es_base_go(u) and u.isprintable()
            and len(u) <= 200 and not any(c in u for c in "?#@ \\"))


def es_base_go(url):
    """¿Es una base del catálogo de OpenCode Go? (https://opencode.ai/inference/go/…)"""
    return str(url or "").strip().lower().startswith("https://opencode.ai/inference/go/")


def _precio_cero(v):
    try:
        return float(str(v).strip()) == 0.0
    except (TypeError, ValueError):
        return False


def _sale_texto(m):
    """False si el catálogo dice que el modelo NO devuelve texto (OpenRouter `architecture.
    output_modalities`; OpenCode `modalities.output`); None si no lo dice."""
    salidas = None
    arq = m.get("architecture")
    if isinstance(arq, dict) and isinstance(arq.get("output_modalities"), list):
        salidas = arq["output_modalities"]
    mod = m.get("modalities")
    if isinstance(mod, dict) and isinstance(mod.get("output"), list):
        salidas = mod["output"]
    if salidas is None:
        return None
    return any(str(x).lower().startswith("text") for x in salidas)


def filtrar_compatibles(proveedor, datos, solo_gratis=False, catalogo=""):
    """(modelos, ocultos): los modelos de una respuesta GET /models que el panel puede usar con ESA
    cuenta, y cuántos se quitaron. El panel llama a /chat/completions pidiendo JSON
    (response_format json_object), así que un modelo vale si es de chat, devuelve texto y:

    - OpenRouter (https://openrouter.ai/docs/api-reference/list-available-models): si el modelo trae
      `supported_parameters`, ha de incluir `response_format` o `structured_outputs`; con `solo_gratis`
      (cuenta free tier o sin saldo según GET /api/v1/key) solo los de precio 0 (`pricing.prompt` y
      `pricing.completion` = "0") o con sufijo «:free». Precio "-1" = enrutador dinámico: fuera con
      `solo_gratis`.
    - OpenCode (https://opencode.ai/docs/console/api/models/): cada modelo trae `api` por protocolo;
      solo sirven los que tienen `chat-completions` con base https://opencode.ai/inference/… (los de
      `responses` o `messages` no hablan el formato del panel). Nunca los «-free» (403 fuera de su app)
      ni los de la suscripción Go (`catalogo="go"` o base /inference/go/…: solo agentes de
      programación, https://opencode.ai/docs/console/go/). Cada modelo lleva su `chat` (base de saldo).
    - Groq (https://console.groq.com/docs/api-reference#models-list): la respuesta no dice el tipo; se
      quitan por nombre los que no son de chat (voz, guardas, embeddings) y los `active: false`.
    - Otro/Ollama: no hay metadatos; se ofrecen todos los de chat y se comprueban al guardar."""
    out, ocultos = [], 0
    lista = datos.get("data") if isinstance(datos, dict) else None
    for m in lista if isinstance(lista, list) else ():
        if not isinstance(m, dict):
            continue
        mid = str(m.get("id") or "").strip()
        if not mid or not mid.isprintable():
            continue
        item = None
        if m.get("active") is not False and not es_no_chat(mid) and _sale_texto(m) is not False:
            ctx = m.get("context_window", m.get("context_length"))
            if ctx is None and isinstance(m.get("limit"), dict):
                ctx = m["limit"].get("context")
            item = {"id": mid[:120], "dueno": str(m.get("owned_by") or "")[:60],
                    "contexto": ctx if isinstance(ctx, int) and not isinstance(ctx, bool) and ctx > 0 else None}
            if proveedor == "openrouter":
                params = m.get("supported_parameters")
                if isinstance(params, list) and not ({"response_format", "structured_outputs"} & set(params)):
                    item = None
                elif solo_gratis:
                    precio = m.get("pricing") if isinstance(m.get("pricing"), dict) else {}
                    gratis = mid.endswith(":free") or (_precio_cero(precio.get("prompt"))
                                                       and _precio_cero(precio.get("completion")))
                    if not gratis:
                        item = None
            elif proveedor == "opencode":
                tipo = m.get("type")
                api = m.get("api")
                if (catalogo == "go" or mid.lower().endswith("-free")
                        or (tipo is not None and tipo != "chat")):
                    item = None
                elif isinstance(api, dict):
                    cc = api.get("chat-completions")
                    base = str(cc.get("base_url") or "").rstrip("/") if isinstance(cc, dict) else ""
                    if not es_base_opencode(base):
                        item = None
                    else:
                        item["chat"] = base
                else:   # sin datos de models.dev: la base de saldo de siempre, y se comprueba al guardar
                    item["chat"] = PROVEEDORES["opencode"]["chat"]
                if item is not None:
                    item["catalogo"] = "saldo"
        if item is None:
            ocultos += 1
        else:
            out.append(item)
    out.sort(key=lambda x: x["id"])
    return out, ocultos


def openrouter_solo_gratis(datos_key):
    """¿La clave de OpenRouter solo puede usar modelos gratis? GET /api/v1/key
    (https://openrouter.ai/docs/api/api-reference/api-keys/get-current-api-key): `is_free_tier` (la
    cuenta nunca compró créditos) o `limit_remaining` <= 0 (la clave gastó su límite)."""
    d = datos_key.get("data") if isinstance(datos_key, dict) else None
    if not isinstance(d, dict):
        return False
    if d.get("is_free_tier") is True:
        return True
    resto = d.get("limit_remaining")
    return isinstance(resto, (int, float)) and not isinstance(resto, bool) and resto <= 0


def lista_publica():
    """Los proveedores para la pantalla (sin nada secreto)."""
    return [{"id": pid, "nombre": PROVEEDORES[pid]["nombre"], "consola": PROVEEDORES[pid]["consola"],
             "claves": PROVEEDORES[pid]["claves"], "aviso": PROVEEDORES[pid]["aviso"],
             "url_libre": pid == "otro"} for pid in ORDEN]


# ------------------------------------------------------------------------------ reparto entre IAs
# Fichas de la lista «IAs soportadas». Ollama es un «otro» (API de OpenAI) con su propia ficha, para
# que conviva con un Otro de internet. El id de la ficha es también su «ranura»: nombre de la pausa
# por 429 (ia_dominios._PAUSA) y del contador del día en ia-estado.json.
ENTRADAS = ("groq", "opencode", "openrouter", "ollama", "otro")
PROVEEDOR_ENTRADA = {"groq": "groq", "opencode": "opencode", "openrouter": "openrouter",
                     "ollama": "otro", "otro": "otro"}
NOMBRE_ENTRADA = {"groq": "Groq", "opencode": "OpenCode", "openrouter": "OpenRouter",
                  "ollama": "Ollama (tu red)", "otro": "Otro (compatible con OpenAI)"}
URL_LIBRE = ("ollama", "otro")              # llevan URL propia
CUOTA_ENTRADA = {"groq": 90, "opencode": 45, "openrouter": 45, "ollama": 1000, "otro": 90}
AVISO_OLLAMA = ("Un Ollama de tu red: su URL va por http con la IP privada de la máquina "
                "(http://10.0.0.5:11434/v1) y cualquier palabra como clave. Gasta la RAM y la CPU de esa "
                "máquina: si no da para más, usa un modelo pequeño cuantizado (Qwen o Gemma de 4 a 8 B). "
                "Márcala como preferida para que reciba las consultas antes que las de internet.")
MIGRADO = "IA_REPARTO_MIGRADO"              # 1 = la configuración vieja ya se pasó a las fichas


def _campos_entrada(eid):
    """Campos de feeds.conf de una ficha. Groq conserva GROQ_API_KEY y GROQ_MODEL (la página vieja
    de Feeds y lo guardado antes siguen valiendo)."""
    base = "IA_%s_" % eid.upper()
    campos = {"key": base + "KEY", "modelo": base + "MODEL", "url": base + "URL", "cuota": base + "CUOTA",
              "activa": base + "ACTIVA", "preferida": base + "PREFERIDA"}
    if eid == "groq":
        campos.update(key="GROQ_API_KEY", modelo="GROQ_MODEL", url="")
    elif eid != "opencode" and eid not in URL_LIBRE:    # opencode: url = base de chat del modelo (Go o saldo)
        campos.update(url="")
    return campos


CAMPOS_ENTRADA = {eid: _campos_entrada(eid) for eid in ENTRADAS}
# claves que van cifradas en feeds.conf (dashboard.FEEDS_SECRETOS las incluye todas)
SECRETOS = ("IA_RESPALDO_KEY",) + tuple(CAMPOS_ENTRADA[e]["key"] for e in ENTRADAS if e != "groq")


def es_entrada(eid):
    return eid in ENTRADAS


def _entrada_de_ranura(r):
    """Ficha que corresponde a una ranura vieja: «otro» con http (IP privada) es el Ollama."""
    if r["proveedor"] == "otro" and r["url"].lower().startswith("http://"):
        return "ollama"
    return r["proveedor"]


def mapa_legado(conf_get):
    """{ficha: {key, modelo, url, cuota, origen}} de la configuración vieja principal/respaldo.
    Si las dos caen en la misma ficha, manda la principal."""
    out = {}
    for nombre in ("respaldo", "principal"):
        r = ranura(nombre, conf_get)
        if not r:
            continue
        cuota_guardada = cuota_valida(conf_get(CAMPOS[nombre]["cuota"]) or "")
        out[_entrada_de_ranura(r)] = {"key": r["key"], "modelo": r["modelo"], "url": r["url"],
                                      "cuota": str(cuota_guardada) if cuota_guardada else "",
                                      "origen": nombre}
    return out


def migrado(conf_get):
    return (conf_get(MIGRADO) or "").strip() == "1"


def alias(nombre, conf_get):
    """Id de ficha de `nombre`; «principal»/«respaldo» (rutas y llamadas viejas) dan la ficha a la
    que fue a parar esa ranura. None si no hay ninguna."""
    if nombre in ENTRADAS:
        return nombre
    if nombre in RANURAS:
        for eid, v in mapa_legado(conf_get).items():
            if v["origen"] == nombre:
                return eid
    return None


def entrada(eid, conf_get):
    """La ficha `eid` leída con `conf_get` (feeds.conf, descifrado). Mientras no se haya migrado, la
    clave, el modelo y la URL salen de la configuración vieja (principal/respaldo)."""
    if eid not in ENTRADAS:
        return None
    c = CAMPOS_ENTRADA[eid]
    prov = PROVEEDOR_ENTRADA[eid]

    def leer(k):
        return (conf_get(c[k]) or "").strip() if c.get(k) else ""

    if migrado(conf_get):
        key, modelo, url, cuota = leer("key"), leer("modelo"), leer("url"), leer("cuota")
    else:
        viejo = mapa_legado(conf_get).get(eid, {})
        key, modelo, url = viejo.get("key", ""), viejo.get("modelo", ""), viejo.get("url", "")
        cuota = leer("cuota") or viejo.get("cuota", "")
    datos = PROVEEDORES[prov]
    decision = es_decision(prov, modelo)
    if eid == "opencode":
        base = leer("url")
        chat = DECISION_BASE if decision else (base if es_base_opencode(base) else datos["chat"])
        url = ""
    else:
        url = normalizar_url(url) if eid in URL_LIBRE else ""
        chat = url if eid in URL_LIBRE else datos["chat"]
    modelos = (url + "/models") if (eid in URL_LIBRE and url) else ("" if eid in URL_LIBRE else datos["modelos"])
    return {"ranura": eid, "id": eid, "proveedor": prov, "nombre": NOMBRE_ENTRADA[eid], "url": url,
            "chat": chat, "modelos_url": modelos, "key": key, "modelo": modelo,
            "cuota": cuota_valida(cuota) or CUOTA_ENTRADA[eid],
            "decision": decision,                        # solo revisa dominios
            "activa": leer("activa") != "0",            # sin valor = en el reparto: todas se pueden usar
            "preferida": leer("preferida") == "1"}


def en_reparto(r):
    """¿Entra en el reparto? Útil (clave + modelo), con el interruptor encendido, sin avería vigente
    (`r["averia"]`, ver es_averia: fallo de cuenta o configuración) y permitida en esta edición."""
    return (util(r) and r.get("activa", True) is not False and not r.get("averia")
            and ia_licencias.permitida(r["chat"], r["modelo"])[0])


def ordenar_reparto(lista, gastadas, pausada):
    """Las fichas en el orden en que se les pregunta: primero las que pueden responder (cupo y sin
    pausa), dentro de ellas las preferidas, luego la de MÁS cupo restante en porcentaje y, a igualdad,
    el orden de la lista. `gastadas(r)` = consultas de hoy; `pausada(r)` = True si está en pausa."""
    def clave(r):
        cuota = max(1, int(r.get("cuota") or 1))
        frac = max(0, cuota - int(gastadas(r) or 0)) / float(cuota)
        fuera = frac <= 0 or bool(pausada(r))
        orden = ENTRADAS.index(r["ranura"]) if r.get("ranura") in ENTRADAS else len(ENTRADAS)
        return (fuera, not r.get("preferida"), -frac, orden)
    return sorted(lista, key=clave)


def migrar(conf_get, conf_set):
    """Pasa la configuración vieja (principal/respaldo) a las fichas, una sola vez. No borra nada de
    lo viejo salvo GROQ_API_KEY/GROQ_MODEL cuando la principal NO era Groq (ahí guardaba la clave de
    otro proveedor, que antes se copia a su ficha). False si algo no se pudo guardar (p. ej. sin clave
    maestra no se guarda una clave): entonces no se marca y se reintenta, y mientras tanto se sigue
    leyendo lo viejo."""
    if migrado(conf_get):
        return True
    mapa = mapa_legado(conf_get)
    principal = next((e for e, v in mapa.items() if v["origen"] == "principal"), None)
    # Groq al final: si la principal no era Groq, su clave está en GROQ_API_KEY y hay que copiarla antes
    for eid in sorted(mapa, key=lambda e: e == "groq"):
        v, c = mapa[eid], CAMPOS_ENTRADA[eid]
        for k in ("key", "modelo", "url", "cuota"):
            if not c.get(k) or not v.get(k):
                continue
            if eid == "groq" and v["origen"] == "principal" and k in ("key", "modelo"):
                continue                       # ya está en GROQ_API_KEY / GROQ_MODEL
            if conf_set(c[k], v[k]) is False:
                return False
    if principal and principal != "groq" and "groq" not in mapa:
        for campo in ("GROQ_API_KEY", "GROQ_MODEL"):
            if conf_set(campo, "") is False:
                return False
    return conf_set(MIGRADO, "1") is not False


def lista_entradas():
    """Las fichas para la pantalla (sin nada secreto)."""
    out = []
    for eid in ENTRADAS:
        prov = PROVEEDORES[PROVEEDOR_ENTRADA[eid]]
        out.append({"id": eid, "proveedor": PROVEEDOR_ENTRADA[eid], "nombre": NOMBRE_ENTRADA[eid],
                    "consola": prov["consola"], "claves": prov["claves"],
                    "aviso": AVISO_OLLAMA if eid == "ollama" else prov["aviso"],
                    "url_libre": eid in URL_LIBRE, "preferible": True,
                    "cuota_defecto": CUOTA_ENTRADA[eid]})
    return out
