"""Proveedores de IA del panel: datos y validaciones, sin red.

El panel ya no está atado a Groq (el user, 2026-12-26): hay una IA «principal» y una de
«respaldo» opcional que entra sola cuando la principal responde HTTP 429 o se queda sin cupo.
Todos los proveedores hablan la API de OpenAI (POST {chat}/chat/completions con Bearer).
Las peticiones las hace dashboard.py; aquí solo está qué es cada proveedor y cómo se lee la
configuración de cada ranura.
"""
import ipaddress
import urllib.parse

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
        "consola": "https://opencode.ai/console",
        "claves": "https://opencode.ai/console",
        "aviso": ("Los modelos gratis de OpenCode solo funcionan dentro de su aplicación (desde el "
                  "panel dan HTTP 403): hace falta crédito o la suscripción Go."),
    },
    "openrouter": {
        "nombre": "OpenRouter",
        "chat": "https://openrouter.ai/api/v1",
        "modelos": "https://openrouter.ai/api/v1/models",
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
NO_CHAT = ("guard", "whisper", "tts", "playai", "orpheus", "embed", "distil-whisper")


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
    if not r:
        return ""
    return r["modelo"] if r["proveedor"] == "groq" else "%s/%s" % (r["proveedor"], r["modelo"])


def filtrar_modelos(proveedor, datos):
    """[{id, dueno, contexto}] de los modelos de chat de una respuesta GET /models."""
    out = []
    lista = datos.get("data") if isinstance(datos, dict) else None
    for m in lista if isinstance(lista, list) else ():
        if not isinstance(m, dict):
            continue
        mid = str(m.get("id") or "").strip()
        if not mid or not mid.isprintable() or m.get("active") is False or es_no_chat(mid):
            continue
        # los gratis de OpenCode responden 403 fuera de su aplicación: no se ofrecen
        if proveedor == "opencode" and mid.lower().endswith("-free"):
            continue
        ctx = m.get("context_window", m.get("context_length"))
        out.append({"id": mid[:120], "dueno": str(m.get("owned_by") or "")[:60],
                    "contexto": ctx if isinstance(ctx, int) and not isinstance(ctx, bool) and ctx > 0 else None})
    out.sort(key=lambda x: x["id"])
    return out


def lista_publica():
    """Los proveedores para la pantalla (sin nada secreto)."""
    return [{"id": pid, "nombre": PROVEEDORES[pid]["nombre"], "consola": PROVEEDORES[pid]["consola"],
             "claves": PROVEEDORES[pid]["claves"], "aviso": PROVEEDORES[pid]["aviso"],
             "url_libre": pid == "otro"} for pid in ORDEN]
