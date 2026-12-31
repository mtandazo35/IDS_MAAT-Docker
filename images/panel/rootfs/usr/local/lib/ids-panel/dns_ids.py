"""Listas de dominios que alimentan la zona RPZ del DNS del IDS."""
import http.client
import io
import ipaddress
import json
import os
import re
import socket
import tempfile
import threading
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request

import licencias_feeds
import nodos

ARCHIVO = "dns-ids.json"
URL_CONOCIDOS = "https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/wildcard/tif.medium-onlydomains.txt"
TOPE_PUBLICADOS = 420000
MAX_BYTES = 40 * 1024 * 1024
REINTENTO_ERROR_S = 3600   # tras una descarga fallida se reintenta a la hora, no a las intervalo_h
PLAZO_SOCKET_S = 30        # sin datos durante este tiempo, se corta
PLAZO_TOTAL_S = 120        # una descarga entera no puede durar más (servidor que gotea)
BLOQUE = 64 * 1024
MAX_URL = 2048
MAX_NOMBRE = 80
MSG_RED_INTERNA = "La URL apunta a una red interna."
# Nunca se bloquean como entrada: sufijos públicos y plataformas compartidas (bloquear uno de
# estos tumba a miles de sitios legítimos). Un subdominio concreto (malo.github.io) sí se puede.
# Ampliar aquí; más adelante la completará la lista editable «nunca bloquear».
NUNCA_BLOQUEAR = frozenset((
    "com", "net", "org", "ec", "com.ec", "gob.ec", "edu.ec", "net.ec", "org.ec", "co.uk",
    "github.io", "pages.dev", "vercel.app", "netlify.app", "workers.dev", "blogspot.com", "web.app",
    "firebaseapp.com", "herokuapp.com", "azurewebsites.net", "cloudfront.net", "amazonaws.com",
    "googleusercontent.com", "appspot.com", "wixsite.com", "godaddysites.com", "sharepoint.com",
    "google.com", "facebook.com", "instagram.com", "whatsapp.net", "apple.com", "microsoft.com",
    "lgtvsdp.com", "live.com", "office.com"))
NUNCA_ISP = frozenset(("lgtvsdp.com", "lgtvcommon.com", "lgtvonline.lge.com",
    "androidtvchannels-pa.googleapis.com", "tuplgpub.bangcdn.net", "graph.instagram.com",
    "graph-fallback.instagram.com", "amazonsilk.com", "frontier.tiktokv.com", "we-stats.com",
    "notifications.googleapis.com"))
_CGNAT = ipaddress.ip_network("100.64.0.0/10")
NOMBRE_FEEDS = "Feeds de dominios (URLhaus, ThreatFox)"
NOMBRE_IA = "Bloqueados por la IA"
NOTA_QUITADO_IA = "Quitado de Bloqueados por la IA"
_lock = threading.RLock()
_descargas = threading.Lock()
_etiqueta = re.compile(r"^[a-z0-9_-]{1,63}$")
_slug = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")


def ruta():
    return os.path.join(nodos.CONF, ARCHIVO)


def dominio_valido(d):
    if not isinstance(d, str) or not d or d != d.lower() or len(d) > 253 or d.endswith("."):
        return False
    if d in NUNCA_BLOQUEAR:
        return False
    partes = d.split(".")
    return len(partes) >= 2 and not partes[-1].isdigit() and all(_etiqueta.fullmatch(p) for p in partes)


_cache_nunca = (None, frozenset())

def excluido(dominio):
    global _cache_nunca
    try:
        stat = os.stat(ruta())
        marca = (ruta(), stat.st_mtime_ns, stat.st_ino, stat.st_size)
    except FileNotFoundError:
        marca = (ruta(), None)
    with _lock:
        if _cache_nunca[0] != marca:
            _cache_nunca = (marca, frozenset(NUNCA_ISP | {x["dominio"] for x in _cargar()["nunca"]}))
        lista = _cache_nunca[1]
    d = str(dominio or "").lower().rstrip(".")
    partes = d.split(".")
    return d in NUNCA_BLOQUEAR or any(".".join(partes[i:]) in lista for i in range(len(partes)))

def nunca(st=None):
    st = st or cargar()
    return ([{"dominio": d, "de_serie": True, "agregado": None, "por": "", "nota": ""}
             for d in sorted(NUNCA_BLOQUEAR | NUNCA_ISP)] +
            [{**x, "de_serie": False} for x in sorted(st["nunca"], key=lambda x: x["dominio"])])

def agregar_nunca(dominio, nota, usuario):
    if not isinstance(dominio, str) or not isinstance(nota, str) or len(nota) > 200:
        raise ValueError("Dominio o nota inválidos.")
    d = dominio.strip().lower().removesuffix(".")
    if d in NUNCA_BLOQUEAR or d in NUNCA_ISP:
        raise ValueError("El dominio ya está en la lista de serie.")
    if not dominio_valido(d):
        raise ValueError("Dominio inválido.")
    with _lock:
        st = cargar()
        if not _poner_nunca(st, d, nota, usuario):
            raise ValueError("El dominio ya existe.")
        guardar(st)
    return d

def _poner_nunca(st, d, nota, usuario):
    """Añade `d` a «nunca bloquear» dentro de `st` (sin guardar). False si ya estaba."""
    if any(x["dominio"] == d for x in st["nunca"]):
        return False
    st["nunca"].append({"dominio": d, "agregado": int(time.time()), "por": str(usuario or ""), "nota": nota})
    return True

def _normal(dominio):
    return str(dominio or "").strip().lower().removesuffix(".")

def _texto_ia(valor, tope):
    return " ".join(valor.split())[:tope] if isinstance(valor, str) else ""

def agregar_ia(dominio, motivo="", firma="", punto="", modelo="", criterio=1):
    """Bloqueo decidido por la IA (veredicto «malicioso»). True si lo añadió; False si el dominio
    no es válido, está en «nunca bloquear» o ya estaba."""
    d = _normal(dominio)
    if not dominio_valido(d) or excluido(d):
        return False
    with _lock:
        st = cargar()
        if any(x["dominio"] == d for x in st["bloqueados_ia"]):
            return False
        st["bloqueados_ia"].append({"dominio": d, "motivo": _texto_ia(motivo, 200),
                                    "firma": _texto_ia(firma, 120), "punto": _texto_ia(punto, 80),
                                    "agregado": int(time.time()), "modelo": _texto_ia(modelo, 80),
                                    "criterio": int(criterio)})
        guardar(st)
    return True

def confirmar_ia(dominio, motivo, modelo, criterio):
    """Un bloqueo de la IA revisado con el criterio nuevo y que sigue siendo «malicioso»: se
    queda, con el motivo nuevo. False si ya no estaba."""
    d = _normal(dominio)
    with _lock:
        st = cargar()
        entrada = next((x for x in st["bloqueados_ia"] if x["dominio"] == d), None)
        if entrada is None:
            return False
        entrada.update(motivo=_texto_ia(motivo, 200) or entrada["motivo"],
                       modelo=_texto_ia(modelo, 80) or entrada["modelo"], criterio=int(criterio))
        guardar(st)
    return True

def retirar_ia(dominio):
    """La IA ya no lo da por malicioso con el criterio nuevo (el user, 2026-12-26): sale de la lista
    SIN pasar a «nunca bloquear» (no lo dijo una persona). True si estaba."""
    d = _normal(dominio)
    with _lock:
        st = cargar()
        entrada = next((x for x in st["bloqueados_ia"] if x["dominio"] == d), None)
        if entrada is None:
            return False
        st["bloqueados_ia"].remove(entrada)
        guardar(st)
    return True

def quitar_ia(dominio, usuario=""):
    """Saca el dominio de «Bloqueados por la IA» y lo pasa a «nunca bloquear», para que la IA no
    lo vuelva a bloquear en la vuelta siguiente. KeyError si no estaba."""
    d = _normal(dominio)
    with _lock:
        st = cargar()
        entrada = next((x for x in st["bloqueados_ia"] if x["dominio"] == d), None)
        if entrada is None:
            raise KeyError(d)
        st["bloqueados_ia"].remove(entrada)
        if d not in NUNCA_BLOQUEAR and d not in NUNCA_ISP:
            _poner_nunca(st, d, NOTA_QUITADO_IA, usuario)    # si ya estaba en nunca, no falla
        guardar(st)
    return d

def bloqueados_ia(st=None):
    """Los bloqueados por la IA, los más nuevos primero."""
    st = st or cargar()
    return sorted((dict(x) for x in st["bloqueados_ia"]), key=lambda x: (-x["agregado"], x["dominio"]))

def borrar_nunca(dominio):
    d = dominio.lower().removesuffix(".")
    with _lock:
        if d in NUNCA_BLOQUEAR or d in NUNCA_ISP:
            raise ValueError("Un dominio de serie no se puede borrar.")
        st = cargar()
        entrada = next ( (x for x in st["nunca"] if x["dominio"] == d), None)
        if entrada is None:
            raise KeyError(d)
        st["nunca"].remove(entrada)
        guardar(st)
    return d


def interpretar_lista(lineas):
    """Lee RPZ, hosts, adblock simple o texto plano; cuenta entradas inválidas."""
    dominios, invalidos, _ = _interpretar(lineas)
    return dominios, invalidos


def _interpretar(lineas, tope=None):
    """Como interpretar_lista, pero deja de acumular al llegar a `tope` dominios (memoria).
    Devuelve (dominios, invalidos, recortada)."""
    dominios, invalidos = set(), 0
    for linea in lineas:
        linea = linea.strip()
        if not linea or linea.startswith(("#", "!", ";", "$")):
            continue
        linea = linea.split("#", 1)[0].split(";", 1)[0].strip()
        campos = linea.split()
        if not campos:
            continue
        if linea.startswith("||"):
            candidatos = [linea[2:-1]] if linea.endswith("^") else [""]
        elif len(campos) >= 3 and campos[-2].upper() == "CNAME" and campos[-1] == ".":
            candidatos = [campos[0].removeprefix("*.").removesuffix(".")]
        elif campos[0] in ("0.0.0.0", "127.0.0.1", "::", "::1"):
            candidatos = campos[1:] or [""]
        elif len(campos) == 1:
            candidatos = [campos[0].removeprefix("*.")]
        else:
            candidatos = [""]
        for candidato in candidatos:
            candidato = candidato.lower()
            if not dominio_valido(candidato):
                invalidos += 1
            elif tope is not None and len(dominios) >= tope and candidato not in dominios:
                return dominios, invalidos, True
            else:
                dominios.add(candidato)
    return dominios, invalidos, False


def _serie():
    return {"id": "hagezi-tif-medium", "nombre": "HaGeZi Threat Intelligence (medium)",
            "url": URL_CONOCIDOS, "activa": True, "intervalo_h": 12, "de_serie": True,
            "agregada_por": "", "agregada": None, "dominios": 0, "invalidos": 0,
            "actualizada": None, "estado": "pendiente", "error": "", "intento": None}


def _vacio():
    return {"activo": False, "dns_propio": False, "feeds_activa": True, "phishing_activa": True, "ia_activa": True,
            "nunca": [], "bloqueados_ia": [], "listas": [_serie()],
            "zona": {"dominios": 0, "generada": None, "recortada": False}}


def cargar():
    with _lock:
        return _cargar()


def _cargar():
    try:
        with open(ruta(), encoding="utf-8") as f:
            datos = json.load(f)
    except (OSError, ValueError):
        return _vacio()
    if not isinstance(datos, dict):
        return _vacio()
    st = _vacio()
    st["activo"] = datos.get("activo") is True
    st["dns_propio"] = datos.get("dns_propio", datos.get("propio")) is True
    st["feeds_activa"] = datos.get("feeds_activa", True) is True
    st["phishing_activa"] = datos.get("phishing_activa", True) is True
    if isinstance(datos.get("nunca"), list):
        st["nunca"] = [x for x in datos["nunca"] if isinstance(x, dict) and dominio_valido(x.get("dominio"))
                       and isinstance(x.get("nota"), str) and isinstance(x.get("por"), str)
                       and isinstance(x.get("agregado"), int)]
    st["ia_activa"] = datos.get("ia_activa", True) is True
    if isinstance(datos.get("bloqueados_ia"), list):
        vistos = set()
        for x in datos["bloqueados_ia"]:
            if (not isinstance(x, dict) or not dominio_valido(x.get("dominio")) or x["dominio"] in vistos
                    or not isinstance(x.get("agregado"), int) or isinstance(x.get("agregado"), bool)):
                continue
            vistos.add(x["dominio"])
            st["bloqueados_ia"].append({"dominio": x["dominio"], "motivo": _texto_ia(x.get("motivo"), 200),
                                        "firma": _texto_ia(x.get("firma"), 120),
                                        "punto": _texto_ia(x.get("punto"), 80), "agregado": x["agregado"],
                                        "modelo": _texto_ia(x.get("modelo"), 80),
                                        # sin el campo: bloqueado con el primer criterio
                                        "criterio": x["criterio"] if isinstance(x.get("criterio"), int)
                                        and not isinstance(x.get("criterio"), bool) else 1})
    if isinstance(datos.get("zona"), dict):
        st["zona"].update({k: datos["zona"][k] for k in st["zona"] if k in datos["zona"]})
    if isinstance(datos.get("listas"), list):
        listas = []
        for lista in datos["listas"]:
            if not isinstance(lista, dict) or not isinstance(lista.get("id"), str) or not _slug.fullmatch(lista["id"]):
                continue
            base = _serie() if lista["id"] == "hagezi-tif-medium" else {}
            base.update(lista)
            if lista["id"] == "hagezi-tif-medium":
                base["de_serie"] = True
                # la dirección de la lista de serie la pone el código: la guardada puede haber muerto
                base["url"] = URL_CONOCIDOS
                base["agregada_por"] = ""
                base["agregada"] = None
            listas.append(base)
        if not any(x["id"] == "hagezi-tif-medium" for x in listas):
            listas.insert(0, _serie())
        st["listas"] = listas
    if any(k in datos for k in ("token_hash", "token_cifrado", "dominios", "propuestos", "aprobados", "rechazados", "token")):
        try:
            guardar(st)       # migración: si no se puede escribir, se sigue con lo leído
        except OSError:
            pass
    return st


def guardar(st):
    os.makedirs(nodos.CONF, mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".dns-ids-", dir=nodos.CONF)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            os.fchmod(f.fileno(), 0o600)
            json.dump(st, f, ensure_ascii=False, separators=(",", ":"))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, ruta())
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def poner_activo(valor):
    with _lock:
        st = cargar()
        st["activo"] = bool(valor)
        guardar(st)


def activo():
    return cargar()["activo"]


def poner_propio(valor):
    with _lock:
        st = cargar()
        st["dns_propio"] = bool(valor)
        guardar(st)


def _permitida(lista):
    """(permitida, motivo) de una lista en esta edición: la de serie por su ficha; las del operador, por su URL."""
    if lista.get("de_serie"):
        return licencias_feeds.permitida(lista["id"], lista.get("url"))
    return licencias_feeds.lista_permitida(lista.get("url"))


def purgar():
    """En comercial borra la copia de las listas no permitidas (se vuelven a bajar si se autorizan)."""
    if not licencias_feeds.comercial():
        return
    buenas = {os.path.basename(_ruta_lista(x["id"])) for x in cargar()["listas"] if _permitida(x)[0]}
    carpeta = os.path.join(nodos.FEEDS, "src")
    try:
        nombres = os.listdir(carpeta)
    except OSError:
        return
    for n in nombres:
        if n.startswith("rpz-") and n.endswith(".lst") and n not in buenas:
            os.unlink(os.path.join(carpeta, n))


def _ruta_lista(identificador):
    return os.path.join(nodos.FEEDS, "src", "rpz-" + identificador + ".lst")


class DestinoProhibido(OSError, ValueError):
    """El host de la URL resuelve a una red interna (o no resuelve). Es OSError para que urllib
    lo envuelva en URLError al conectar y ValueError para la validación de la API."""


def ip_prohibida(ip):
    """¿La IP es loopback, privada, link-local, CGNAT, multicast, reservada o no especificada?"""
    ip = ipaddress.ip_address(ip)
    if ip.version == 6:
        for v4 in (ip.ipv4_mapped, ip.sixtofour, (ip.teredo or (None, None))[1]):
            if v4 is not None and ip_prohibida(v4):
                return True
    return (not ip.is_global or ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_multicast
            or ip.is_reserved or ip.is_unspecified or (ip.version == 4 and ip in _CGNAT))


def _resolver(host, puerto):
    """Punto único de resolución (las pruebas lo sustituyen para no salir a Internet)."""
    return socket.getaddrinfo(host, puerto, type=socket.SOCK_STREAM)


def ips_seguras(host, puerto):
    """IPs a las que resuelve `host`; lanza DestinoProhibido si alguna es interna o no resuelve."""
    try:
        literal = ipaddress.ip_address(host.strip("[]").split("%", 1)[0])
    except ValueError:
        literal = None
    if literal is not None:                       # una IP en la URL: se valida sin resolver
        if ip_prohibida(literal):
            raise DestinoProhibido(MSG_RED_INTERNA)
        return [str(literal)]
    try:
        infos = _resolver(host, puerto)
    except (OSError, UnicodeError):
        raise DestinoProhibido("No se pudo resolver el servidor de la URL.") from None
    ips = []
    for info in infos:
        ip = str(info[4][0]).split("%", 1)[0]
        try:
            mala = ip_prohibida(ip)
        except ValueError:
            mala = True
        if mala:
            raise DestinoProhibido(MSG_RED_INTERNA)
        if ip not in ips:
            ips.append(ip)
    if not ips:
        raise DestinoProhibido("No se pudo resolver el servidor de la URL.")
    return ips


def validar_url(url):
    """Comprueba esquema, longitud y que el host no apunte a una red interna. Lanza ValueError."""
    if not isinstance(url, str) or len(url) > MAX_URL:
        raise ValueError("La URL es demasiado larga (máximo %d caracteres)." % MAX_URL)
    try:
        partes = urllib.parse.urlsplit(url)
        esquema = partes.scheme.lower()
        if esquema not in ("http", "https") or not partes.hostname or partes.username or partes.password:
            raise ValueError()
        puerto = partes.port or (443 if esquema == "https" else 80)
    except ValueError:
        raise ValueError("La URL debe ser HTTP o HTTPS válida.") from None
    ips_seguras(partes.hostname, puerto)
    return url


def agregar(nombre, url, usuario):
    if not isinstance(nombre, str) or not nombre.strip() or not isinstance(url, str):
        raise ValueError("Indica el nombre y la URL de la lista.")
    nombre, url = nombre.strip(), url.strip()
    if len(nombre) > MAX_NOMBRE:
        raise ValueError("El nombre es demasiado largo (máximo %d caracteres)." % MAX_NOMBRE)
    validar_url(url)
    with _lock:
        st = cargar()
        if nombre.casefold() in ("feeds de dominios de feeds y reputación", NOMBRE_FEEDS.casefold(),
                                 NOMBRE_IA.casefold()) or any(
                x.get("nombre", "").casefold() == nombre.casefold() for x in st["listas"]):
            raise ValueError("Ya existe una lista con ese nombre.")
        normal = unicodedata.normalize("NFKD", nombre).encode("ascii", "ignore").decode().lower()
        base = re.sub(r"[^a-z0-9]+", "-", normal).strip("-")[:60].strip("-") or "lista"
        usado = {x["id"] for x in st["listas"]} | {"feeds", "phishing", "ia", "actualizar"}
        ident, n = base, 2
        while ident in usado:
            ident, n = "%s-%d" % (base, n), n + 1
        lista = {"id": ident, "nombre": nombre, "url": url, "activa": True, "intervalo_h": 12,
                 "de_serie": False, "agregada_por": str(usuario or ""), "agregada": int(time.time()),
                 "dominios": 0, "invalidos": 0, "actualizada": None, "estado": "pendiente", "error": "",
                 "intento": None}
        st["listas"].append(lista)
        guardar(st)
        return _fuente_lista(lista)


def cambiar_lista(ident, activa=None, borrar=False):
    with _lock:
        st = cargar()
        if ident == "ia":
            if borrar:
                raise ValueError("La fuente de la IA no se puede borrar.")
            st["ia_activa"] = activa
            guardar(st)
            return NOMBRE_IA
        if ident in ("feeds", "phishing"):
            if borrar:
                raise ValueError("La fuente de feeds no se puede borrar.")
            st[ident + "_activa"] = activa
            guardar(st)
            return NOMBRE_FEEDS if ident == "feeds" else "Feeds de phishing"
        lista = next((x for x in st["listas"] if x["id"] == ident), None)
        if lista is None:
            raise KeyError(ident)
        if borrar:
            if lista.get("de_serie"):
                raise ValueError("Una lista de serie no se puede borrar.")
            st["listas"].remove(lista)
        else:
            lista["activa"] = activa
        guardar(st)
        if borrar:
            try:
                os.unlink(_ruta_lista(ident))
            except FileNotFoundError:
                pass
        return lista["nombre"]


class _RedirHttp(urllib.request.HTTPRedirectHandler):
    """Solo sigue redirecciones a http/https (nada de ftp:, file: ni otros esquemas) y a hosts
    que no resuelvan a una red interna."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl).scheme.lower() not in ("http", "https"):
            raise urllib.error.HTTPError(newurl, code, "Redirección a un esquema no permitido.", headers, fp)
        try:
            validar_url(newurl)
        except ValueError as ex:
            raise urllib.error.HTTPError(newurl, code, "Redirección no permitida: " + str(ex).rstrip("."),
                                         headers, fp) from None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _conectar_seguro(direccion, timeout=socket._GLOBAL_DEFAULT_TIMEOUT, source_address=None, **_):
    """Resuelve, valida y conecta a la IP validada (no se vuelve a resolver: sin DNS rebinding)."""
    host, puerto = direccion[0], direccion[1]
    ultimo = None
    for ip in ips_seguras(host, puerto):
        try:
            return socket.create_connection((ip, puerto), timeout, source_address)
        except OSError as ex:
            ultimo = ex
    raise ultimo or DestinoProhibido("No se pudo conectar con el servidor de la URL.")


class _ConexionHttp(http.client.HTTPConnection):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self._create_connection = _conectar_seguro


class _ConexionHttps(http.client.HTTPSConnection):
    # el TLS (SNI y verificación del certificado) sigue usando el nombre del host
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self._create_connection = _conectar_seguro


class _HttpSeguro(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_ConexionHttp, req)


class _HttpsSeguro(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_ConexionHttps, req, context=self._context)


def _abridor():
    """Opener propio: solo HTTP/HTTPS, sin proxies del entorno, redirecciones solo a http/https y
    conexión únicamente a IPs públicas validadas (en la primera petición y en cada redirección)."""
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _HttpSeguro, _HttpsSeguro,
                                       _RedirHttp).open


def _reloj():
    return time.monotonic()


def _leer_con_plazo(respuesta, inicio):
    """Lee por bloques comprobando el reloj: plazo TOTAL además del timeout por socket."""
    leer = getattr(respuesta, "read1", None) or respuesta.read
    trozos, total = [], 0
    while True:
        if _reloj() - inicio > PLAZO_TOTAL_S:
            raise ValueError("La descarga tardó demasiado.")
        trozo = leer(BLOQUE)
        if not trozo:
            break
        total += len(trozo)
        if total > MAX_BYTES:
            raise ValueError("La lista supera el tamaño máximo.")
        trozos.append(trozo)
    return b"".join(trozos)


def _toca(lista, ahora):
    """¿Toca descargar? Cada intervalo_h; si la última quedó en error, a la hora."""
    intento = lista.get("intento") or 0
    espera = max(1, lista.get("intervalo_h", 12)) * 3600
    if lista.get("estado") == "error":
        espera = min(espera, REINTENTO_ERROR_S)
    return ahora - intento >= espera


def descargar_listas(forzar=False, abrir=None):
    """Descarga sin solapar ejecuciones; conserva la copia anterior si falla. Si ya hay una
    descarga en curso, sale sin esperar y devuelve False."""
    if not _descargas.acquire(blocking=False):
        return False
    try:
        abrir = abrir or _abridor()
        for lista in cargar()["listas"]:
            if not lista.get("activa") or not _permitida(lista)[0]:
                continue
            ahora = int(time.time())
            if not forzar and not _toca(lista, ahora):
                continue
            ident = lista["id"]
            with _lock:
                st = cargar()
                actual = next((x for x in st["listas"] if x["id"] == ident), None)
                if (actual is None or not actual.get("activa") or actual.get("url") != lista.get("url")
                        or actual.get("agregada") != lista.get("agregada")):
                    continue
                actual["intento"] = ahora
                guardar(st)
            try:
                inicio = _reloj()
                validar_url(lista["url"])
                pet = urllib.request.Request(lista["url"], headers={"User-Agent": "suricata-feeds/2.0",
                                                                  "Accept": "text/plain, application/json"})
                with abrir(pet, timeout=PLAZO_SOCKET_S) as respuesta:
                    datos = _leer_con_plazo(respuesta, inicio)
                    esperado = respuesta.headers.get("Content-Length")
                    if esperado and esperado.isdigit() and int(esperado) != len(datos):
                        raise ValueError("La descarga está incompleta.")
                texto = datos.decode("utf-8", "replace")
                del datos
                dominios, invalidos, recortada = _interpretar(io.StringIO(texto), tope=TOPE_PUBLICADOS)
                del texto
                with _lock:
                    st = cargar()
                    actual = next((x for x in st["listas"] if x["id"] == ident), None)
                    if (actual is None or actual.get("url") != lista.get("url")
                            or actual.get("agregada") != lista.get("agregada")):
                        continue
                    destino = _ruta_lista(ident)
                    os.makedirs(os.path.dirname(destino), mode=0o700, exist_ok=True)
                    fd, tmp = tempfile.mkstemp(prefix=".rpz-", dir=os.path.dirname(destino))
                    try:
                        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
                            f.write("".join(d + "\n" for d in sorted(dominios)))
                        os.replace(tmp, destino)
                    finally:
                        if os.path.exists(tmp):
                            os.unlink(tmp)
                    actual.update(dominios=len(dominios), invalidos=invalidos, actualizada=ahora,
                                  estado="ok" if dominios else "vacia", error="", recortada=recortada,
                                  aviso=("Recortada a %d dominios (límite de la zona); el resto de la "
                                         "lista no se usa." % TOPE_PUBLICADOS) if recortada else "")
                    guardar(st)
            except (OSError, ValueError, urllib.error.URLError, http.client.HTTPException) as ex:
                with _lock:
                    st = cargar()
                    actual = next((x for x in st["listas"] if x["id"] == ident), None)
                    if (actual is not None and actual.get("url") == lista.get("url")
                            and actual.get("agregada") == lista.get("agregada")):
                        motivo = ex.reason if isinstance(ex, urllib.error.URLError) else ex
                        if isinstance(ex, urllib.error.HTTPError):
                            detalle = ("Error HTTP %s al descargar la lista." % ex.code
                                       if not str(ex.msg).startswith("Redirección") else str(ex.msg).rstrip(".") + ".")
                        elif isinstance(motivo, DestinoProhibido):
                            detalle = str(motivo)
                        elif isinstance(ex, ValueError) and str(ex) in ("La descarga tardó demasiado.",
                                                                        "La lista supera el tamaño máximo."):
                            detalle = str(ex)
                        else:
                            detalle = "No se pudo descargar o guardar la lista."
                        actual.update(estado="error", error=detalle)
                        guardar(st)
    finally:
        _descargas.release()
    return True


def _leer(ruta_archivo, feeds=False):
    return set(_dominios_de(ruta_archivo))


def _dominios_de(ruta_archivo):
    """Dominios válidos de un fichero, uno a uno (sin cargarlo entero)."""
    try:
        with open(ruta_archivo, encoding="utf-8") as f:
            for linea in f:
                d = linea.strip().split("\t", 1)[0].lower()
                if dominio_valido(d):
                    yield d
    except OSError:
        return


def _fuente_lista(lista):
    campos = ("id", "nombre", "url", "activa", "dominios", "invalidos", "actualizada", "estado", "error",
              "de_serie", "agregada_por", "agregada")
    ok, motivo = _permitida(lista)
    if not ok:
        return {"tipo": "lista", **{k: lista.get(k) for k in campos}, "dominios": 0, "estado": "bloqueada",
                "error": "", "aviso": motivo}
    return {"tipo": "lista", **{k: lista.get(k) for k in campos}, "aviso": lista.get("aviso") or ""}


def fuentes(st=None):
    st = st or cargar()
    try:
        with open(os.path.join(nodos.FEEDS, "reputation.meta"), encoding="utf-8") as f:
            meta = json.load(f)
    except (OSError, ValueError):
        meta = {}
    fuente_meta = {k: v for k, v in meta.get("sources", {}).items() if k in ("urlhaus", "threatfox")}
    doms = _leer(os.path.join(nodos.FEEDS, "domains.lst"))
    estados = {x.get("estado") for x in fuente_meta.values()}
    fallidas = [k for k, v in fuente_meta.items() if v.get("estado") == "error"]
    estado = ("error" if fallidas else "sin-clave" if "sin-clave" in estados else "ok" if doms else "vacia")
    feed = {"id": "feeds", "tipo": "feeds", "nombre": NOMBRE_FEEDS,
            "detalle": "urlhaus, threatfox", "activa": st["feeds_activa"], "dominios": len(doms),
            "actualizada": meta.get("generated") or None, "estado": estado,
            "error": "Error en: " + ", ".join(fallidas) if fallidas else ""}
    if fuente_meta and estados == {"bloqueada"}:
        feed.update(estado="bloqueada", aviso="sin licencia para la edición comercial")
    ph_meta = {k: v for k, v in meta.get("sources", {}).items()
               if k in ("openphish", "phishing-army", "phishing-database")}
    ph_doms = _leer(os.path.join(nodos.FEEDS, "phishing.lst"))
    ph_fallidas = [k for k, v in ph_meta.items() if v.get("estado") == "error"]
    phishing = {"id": "phishing", "tipo": "feeds", "nombre": "Feeds de phishing",
                "detalle": "openphish, phishing-army, phishing-database", "activa": st["phishing_activa"],
                "dominios": len(ph_doms), "actualizada": meta.get("generated") or None,
                "estado": "error" if ph_fallidas else "ok" if ph_doms else "vacia",
                "error": "Error en: " + ", ".join(ph_fallidas) if ph_fallidas else ""}
    if ph_meta and {x.get("estado") for x in ph_meta.values()} == {"bloqueada"}:
        phishing.update(estado="bloqueada", aviso="sin licencia para la edición comercial")
    agregados = [x["agregado"] for x in st["bloqueados_ia"]]
    ia = {"id": "ia", "tipo": "ia", "nombre": NOMBRE_IA, "detalle": "revisión automática con la IA",
          "activa": st["ia_activa"], "dominios": len(agregados),
          "actualizada": max(agregados) if agregados else None,
          "estado": "ok" if agregados else "vacia", "error": ""}
    return [feed, phishing, ia] + [_fuente_lista(x) for x in st["listas"]]


def ya_bloqueados(dominios):
    """Subconjunto de `dominios` que la zona ya bloquea por los feeds, el phishing (si están
    activos), las listas activas o los bloqueados por la IA. Mira el dominio y sus padres: la zona
    publica también «*.dominio». Lee cada fichero una vez, sin cargarlo entero en memoria."""
    pedidos = {}
    for original in dominios or ():
        d = _normal(original)
        if d:
            partes = d.split(".")
            pedidos[original] = [".".join(partes[i:]) for i in range(len(partes))]
    if not pedidos:
        return set()
    buscados = {s for sufijos in pedidos.values() for s in sufijos}
    st = cargar()
    hallados = {x["dominio"] for x in st["bloqueados_ia"] if x["dominio"] in buscados}
    ficheros = []
    if st["feeds_activa"]:
        ficheros.append(os.path.join(nodos.FEEDS, "domains.lst"))
    if st["phishing_activa"]:
        ficheros.append(os.path.join(nodos.FEEDS, "phishing.lst"))
    ficheros += [_ruta_lista(x["id"]) for x in st["listas"] if x.get("activa") and _permitida(x)[0]]
    for archivo in ficheros:
        hallados.update(d for d in _dominios_de(archivo) if d in buscados)
    return {original for original, sufijos in pedidos.items() if any(s in hallados for s in sufijos)}


def regenerar(ruta_zona=None):
    """Escribe solo si cambian los dominios. Devuelve (éxito, cambió)."""
    destino = ruta_zona or os.environ.get("IDS_DNS_ZONA", "/srv/ids/dns/ids.zone")
    with _lock:
        st = cargar()
        # lo bloqueado por la IA va primero (son pocos y salen de esta red); luego los feeds; si hay
        # que recortar, se recorta de las listas, nunca de los feeds ni de la IA
        ia = sorted({x["dominio"] for x in st["bloqueados_ia"] if not excluido(x["dominio"])}) if st["ia_activa"] else []
        de_ia = set(ia)
        feeds = sorted(d for d in _leer(os.path.join(nodos.FEEDS, "domains.lst"))
                       if d not in de_ia and not excluido(d)) if st["feeds_activa"] else []
        hueco_feeds = max(0, TOPE_PUBLICADOS - len(ia))
        recortada = len(feeds) > hueco_feeds
        feeds = ia + feeds[:hueco_feeds]
        del de_ia
        de_feeds = set(feeds)
        if st["phishing_activa"] and not recortada:
            for d in sorted(_leer(os.path.join(nodos.FEEDS, "phishing.lst"))):
                if d in de_feeds or excluido(d):
                    continue
                if len(feeds) >= TOPE_PUBLICADOS:
                    recortada = True
                    break
                feeds.append(d)
                de_feeds.add(d)
        hueco = TOPE_PUBLICADOS - len(feeds)
        de_listas = set()
        # se deja de acumular en cuanto se llena el hueco (no se cargan listas enteras de más)
        for lista in st["listas"]:
            if recortada:
                break
            if not lista.get("activa") or not _permitida(lista)[0]:
                continue
            for d in _dominios_de(_ruta_lista(lista["id"])):
                if d in de_feeds or d in de_listas or excluido(d):
                    continue
                if len(de_listas) >= hueco:
                    recortada = True
                    break
                de_listas.add(d)
        del de_feeds
        ordenados = sorted(feeds + list(de_listas))
        cuerpo = "".join(d + " CNAME .\n*." + d + " CNAME .\n" for d in ordenados)
        try:
            try:
                with open(destino, encoding="utf-8") as f:
                    anterior = f.read()
            except FileNotFoundError:
                anterior = ""
            partes = anterior.split("@ NS localhost.\n", 1)
            cambio = len(partes) != 2 or partes[1] != cuerpo
            ahora = int(time.time())
            if cambio:
                cabecera = ("$ORIGIN rpz-ids.local.\n$TTL 60\n"
                            "@ SOA localhost. root.localhost. ( %d 3600 1200 604800 60 )\n"
                            "@ NS localhost.\n" % ahora)
                fd, tmp = tempfile.mkstemp(prefix=".ids-zone-", dir=os.path.dirname(os.path.abspath(destino)))
                try:
                    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
                        f.write(cabecera + cuerpo)
                        f.flush()
                        os.fchmod(f.fileno(), 0o644)
                        os.fsync(f.fileno())
                    os.replace(tmp, destino)
                finally:
                    if os.path.exists(tmp):
                        os.unlink(tmp)
            generada = ahora if cambio else (st["zona"].get("generada") or int(os.path.getmtime(destino)))
            zona = {"dominios": len(ordenados), "generada": generada,
                    "recortada": recortada}
            if zona != st["zona"]:
                st["zona"] = zona
                guardar(st)
            return True, cambio
        except OSError:
            return False, False


def escribir_zona(ruta=None):
    return regenerar(ruta)[0]
