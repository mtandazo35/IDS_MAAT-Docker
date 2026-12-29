#!/usr/bin/env python3
"""Baja feeds de reputacion (IPs y dominios) CON PROCEDENCIA y CADUCIDAD POR FUENTE.
Cada fuente se guarda por separado en src/<fuente>.lst (indicador por linea); si una
descarga falla o no es valida, se CONSERVA la ultima version valida de esa fuente y se
marca su estado (valido/vacio/error/sin-clave/cuota). reputation.lst/domains.lst se rearman
uniendo solo las fuentes NO caducadas, con la fuente en cada linea (indicador<TAB>fuente).
Auth-Key de abuse.ch (URLhaus/ThreatFox) opcional en conf/feeds.conf del panel.

En el contenedor del panel (CONTRATO-F2 §8): escribe en nodos.FEEDS y lee nodos.CONF/feeds.conf;
las claves van cifradas con la clave maestra (secretos.py). Solo baja las listas que usan la
pantalla y el generador: el dataset de dominios de Suricata lo genera el orquestador
(reglas.actualizar), asi que aqui no hay dataset, ni `suricata -T`, ni recarga."""
import ipaddress, json, os, sys, time, urllib.request, urllib.error, urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import nodos  # noqa: E402
import secretos  # noqa: E402
import feed_circl  # noqa: E402  (feed OSINT de CIRCL, MISP, issue #21)
import licencias_feeds  # noqa: E402  (edición comercial: solo fuentes con licencia, issue #23)

DIR = nodos.FEEDS
SRCDIR = os.path.join(DIR, "src")
CONF = os.path.join(nodos.CONF, "feeds.conf")
os.makedirs(SRCDIR, mode=0o700, exist_ok=True)

def _conf(k, d=""):
    try:
        for l in open(CONF, encoding="utf-8"):
            l = l.strip()
            if l.startswith(k + "="):
                return l.split("=", 1)[1].strip()
    except OSError:
        pass
    return d

def _secreto(k):
    """Clave de una fuente: en feeds.conf va cifrada (enc1:...). Sin clave maestra o con el valor
    manipulado no se usa (la fuente queda sin-clave) y se dice por stderr, nunca el valor."""
    try:
        return secretos.descifrar(_conf(k, ""), "feeds:" + k)
    except secretos.SecretoNoDisponible as e:
        sys.stderr.write("%s: no se puede descifrar (%s): la fuente queda sin clave\n" % (k, e))
        return ""

AUTH_KEY = _secreto("ABUSE_CH_AUTH_KEY")
AIDB_KEY = _secreto("ABUSEIPDB_KEY")
# Cada fuente dice COMO se autentica, porque no todas lo hacen igual: abuse.ch manda la
# clave en la cabecera Auth-Key y AbuseIPDB en la cabecera Key. "" = fuente abierta.
CLAVES = {"abusech": AUTH_KEY, "aidb": AIDB_KEY}
CABECERA = {"abusech": "Auth-Key", "aidb": "Key"}

def _clave_de(auth):
    return CLAVES.get(auth, "")

# Cada clave va SOLO a su proveedor: feeds.conf puede cambiar la URL de cualquier fuente, y una
# URL que no sea https a ese dominio (o a un subdominio suyo) se baja sin la clave.
PROVEEDOR = {"abusech": ("abuse.ch",), "aidb": ("abuseipdb.com",)}

def _de_su_proveedor(url, auth):
    """La URL es https a un host del proveedor de esa clave? El host se corta como lo corta
    urllib (hasta / ? o #) y solo vale con letras, digitos, puntos y guiones, y como mucho :443:
    un usuario (@), un %, corchetes, otro puerto o cualquier otra cosa se quedan sin clave."""
    if url[:8].lower() != "https://":
        return False
    host = url[8:]
    for corte in "/?#":
        host = host.split(corte, 1)[0]
    host = host.lower()
    if host.endswith(":443"):
        host = host[:-4]
    if not host or any(c not in "abcdefghijklmnopqrstuvwxyz0123456789.-" for c in host):
        return False
    return any(host == d or host.endswith("." + d) for d in PROVEEDOR.get(auth, ()))

class _RedirClave(urllib.request.HTTPRedirectHandler):
    """Al seguir una redireccion urllib copia las cabeceras, tambien la de la clave, a la URL que
    diga la respuesta (otro host, o http). La clave solo sigue si la URL nueva tambien es de su
    proveedor; si no, la peticion redirigida sale sin ella."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        nueva = super().redirect_request(req, fp, code, msg, headers, newurl)
        if nueva is not None:
            for auth, cab in CABECERA.items():
                if nueva.has_header(cab.capitalize()) and not _de_su_proveedor(newurl, auth):
                    nueva.remove_header(cab.capitalize())     # urllib guarda "Auth-key", "Key"
        return nueva

urllib.request.install_opener(urllib.request.build_opener(_RedirClave))   # el de siempre + esto

# fuente: (nombre, url, ttl_horas[caducidad], tipo[ip|dom], categoria, auth, min_min[intervalo minimo de descarga])
# EDROP se ELIMINO como fuente aparte: se fusiono en Spamhaus DROP (abr-2024).
# Feodo: lista RECOMENDADA (servidores C2 activos/recientes), refresca cada 5 min upstream.
IPF = [
    # IPsum (issue #20): IPs que aparecen en 3 o más de las ~30 listas públicas que agrega
    # (stamparm/ipsum, Unlicense). Su autor la pensó para tráfico ENTRANTE y en los niveles altos
    # salen escáneres de investigación: es CONTEXTO (categoría 'reputacion-agregada': se enseña,
    # no suma riesgo a un CPE ni entra en la lista de destinos a cortar). Va la PRIMERA: en
    # reputation.lst «la última línea manda», así que si la IP está también en Feodo, ThreatFox o
    # CINS, gana esa categoría y no la de contexto. Upstream se regenera una vez al día.
    ("ipsum",         _conf("IPSUM_URL", "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt"), 48, "ip", "reputacion-agregada", "", 1440),
    ("feodo",         _conf("FEODO_URL", "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt"), 6, "ip", "c2-activo", "", 10),
    ("cins",          _conf("CINS_URL", "https://cinsscore.com/list/ci-badguys.txt"), 48, "ip", "atacante-observado", "", 720),
    # Spamhaus DROP en JSON (issue #19): los .txt se van a dejar de publicar. Un objeto por línea y una
    # línea final de metadatos con «records». La FAQ: «once per day is more than enough», nunca más de
    # una vez por hora (bloquean la IP). Se reemplaza entera en cada descarga: una copia vieja bloquearía
    # espacio ya reasignado. Atribución: The Spamhaus Project (ATRIBUCION, sale en la tabla de Feeds).
    ("spamhaus-drop", _conf("SPAMHAUS_DROP_URL", "https://www.spamhaus.org/drop/drop_v4.json"), 192, "cidr", "infra-delictiva", "", 1440),
    # IPv6: el panel y la address-list del MikroTik son IPv4 (eve, _parse_ip, destinos_rsc): entra como
    # reputación con una categoría propia que NO está en DST_FEED_OK, así que nunca va al .rsc.
    ("spamhaus-drop-v6", _conf("SPAMHAUS_DROP_V6_URL", "https://www.spamhaus.org/drop/drop_v6.json"), 192, "cidr6", "infra-delictiva-ipv6", "", 1440),
    # ASN-DROP: sistemas autónomos enteros en manos de delincuentes. CONTEXTO: no son IPs, no entran en
    # reputation.lst ni bloquean nada; quedan en asndrop.lst para quien quiera cruzar el ASN de un destino.
    ("spamhaus-asndrop", _conf("SPAMHAUS_ASNDROP_URL", "https://www.spamhaus.org/drop/asndrop.json"), 192, "asn", "asn-delictivo", "", 1440),
    # AbuseIPDB: IPs denunciadas por la comunidad. El plan gratuito da 5 descargas al dia
    # y devuelve las de confianza 100 (acotar el umbral es de pago). Se baja cada 48 h (decision
    # del user 2026-12-25: la cuota se agotaba) y caduca a las 72 h, para que la lista no quede
    # vacia entre dos descargas. Una peticion trae hasta 10.000.
    ("abuseipdb",     _conf("ABUSEIPDB_URL", "https://api.abuseipdb.com/api/v2/blacklist?plaintext&limit=10000"), 72, "ip", "atacante-denunciado", "aidb", 2880),
    # ET compromised: hosts comprometidos vistos atacando (Proofpoint, diario, lista plana).
    ("et-compromised", _conf("ET_COMPROMISED_URL", "https://rules.emergingthreats.net/blockrules/compromised-ips.txt"), 48, "ip", "atacante-observado", "", 720),
    # Salidas Tor: CONTEXTO, no prueba. Hablar con Tor no es estar infectado; hay quien lo
    # usa a proposito. La categoria 'anonimizador' hace que el reporte lo ensene pero no lo
    # sume al riesgo ni lo proponga para cortar.
    ("tor-exit",      _conf("TOR_EXIT_URL", "https://check.torproject.org/torbulkexitlist"), 24, "ip", "anonimizador", "", 360),
    # ThreatFox por IP y PUERTO: los C2 con el puerto por el que mandan. Va por la API
    # (POST con la misma Auth-Key); el export en archivo exige entrar al portal.
    ("threatfox-c2",  _conf("THREATFOX_API_URL", "https://threatfox-api.abuse.ch/api/v1/"), 24, "ipport", "c2-ioc", "abusech", 60,
     {"query": "get_iocs", "days": 7}),
]
# SSLBL (IPs de C2 por certificado TLS) no esta a proposito: el CSV lleva vacio desde
# 2025-01-03 (deprecado) y los JA3 de SSLBL no se actualizan desde 2021.
TFX_CONFIANZA_MIN = 50   # ThreatFox: confidence_level por debajo no entra (menos FP)
# Dominios por la API de abuse.ch (2026-10-28): las descargas en archivo (downloads/hostfile,
# export/...) responden 410 Gone, con clave o sin ella. URLhaus: las URLs recientes (1000), de las
# que siguen en linea se toma el dominio; ThreatFox: los IOC de 7 dias de tipo dominio, con la
# misma confianza minima que threatfox-c2. Las dos con la Auth-Key. Si feeds.conf apunta a una
# lista en texto (hostfile), se sigue leyendo como antes.
DOMF = [
    ("openphish", _conf("OPENPHISH_URL", "https://openphish.com/feed.txt"), 24, "dom", "phishing", "", 60),
    ("phishing-army", _conf("PHISHING_ARMY_URL", "https://phishing.army/download/phishing_army_blocklist.txt"), 48, "dom", "phishing", "", 720),
    # Phishing.Database (issue #20, MIT, Phishing-Database/Phishing.Database): dominios de phishing
    # activos. Cada 6 h con descarga condicional (su servidor pide ETag/If-Modified-Since y corta
    # 4 h a quien abusa). Trae miles de subdominios de plataformas compartidas (x.pages.dev,
    # y.vercel.app...): se guarda el NOMBRE EXACTO, nunca el padre, y las compartidas no entran.
    ("phishing-database", _conf("PHISHDB_URL", "https://phish.co.za/latest/phishing-domains-ACTIVE.txt"), 48, "dom", "phishing", "", 360),
    ("urlhaus",   _conf("URLHAUS_URL", "https://urlhaus-api.abuse.ch/v1/urls/recent/"), 24, "dom", "distribucion-malware", "abusech", 30),
    ("threatfox", _conf("THREATFOX_URL", "https://threatfox-api.abuse.ch/api/v1/"), 24, "dom", "c2-ioc", "abusech", 60,
     {"query": "get_iocs", "days": 7}),
]

# Atribución que pide la licencia de cada fuente: va en reputation.meta y la tabla de Feeds la enseña.
ATRIBUCION = {"spamhaus-drop": "The Spamhaus Project", "spamhaus-drop-v6": "The Spamhaus Project",
              "spamhaus-asndrop": "The Spamhaus Project"}
# Fuentes que se piden con If-Modified-Since (Last-Modified de la anterior): si no cambió, 304 y la
# copia sigue valiendo sin volver a bajarla.
CONDICIONAL = {"spamhaus-drop", "spamhaus-drop-v6", "spamhaus-asndrop"}
_ULTIMA = {"last_modified": ""}       # cabecera Last-Modified de la última respuesta de _fetch

# Feed OSINT de CIRCL (MISP, CC-BY 4.0; issue #21): se baja el manifest una vez al día y, en la
# misma vuelta, solo los eventos nuevos o cambiados (feed_circl.py). Mezcla IPs y dominios: las IPv4
# van a reputación como CONTEXTO (categoría «osint», fuera de DST_FEED_OK: no se cortan como
# destino) y los dominios a domains.lst con las mismas protecciones que el resto.
CIRCL_URL = _conf("CIRCL_OSINT_URL", "https://www.circl.lu/doc/misp/feed-osint/manifest.json")
try:
    CIRCL_DIAS = max(1, min(3650, int(_conf("CIRCL_DIAS", str(feed_circl.DIAS)))))
except ValueError:
    CIRCL_DIAS = feed_circl.DIAS
MISPF = [
    ("circl-osint", CIRCL_URL, 72, "misp", "osint", "", 1440),
]
ATRIBUCION["circl-osint"] = feed_circl.ATRIBUCION

def _fetch(url, auth="", post=None, desde=""):
    hdrs = {"User-Agent": "suricata-feeds/2.0", "Accept": "text/plain, application/json"}
    if desde:
        hdrs["If-Modified-Since"] = desde
    clave = _clave_de(auth)
    if clave and not _de_su_proveedor(url, auth):       # ni en la cabecera ni en {AUTH}
        sys.stderr.write("una fuente con clave '%s' apunta fuera de su proveedor (o sin https): "
                         "se baja sin la clave\n" % auth)
        clave = ""
    if clave:
        hdrs[CABECERA.get(auth, "Auth-Key")] = clave    # abuse.ch: Auth-Key; AbuseIPDB: Key
    url = url.replace("{AUTH}", clave)                  # o clave en la URL, si la fuente la usa asi
    if not url.lower().startswith(("http://", "https://")):
        # urlopen tambien abre file://, ftp://...: una fuente solo se baja por HTTP(S).
        # El mensaje no lleva la URL: puede llevar la clave dentro ({AUTH})
        raise ValueError("la URL de la fuente no es http:// ni https://: no se descarga")
    datos = None
    if post is not None:                                # fuentes que son una API (ThreatFox)
        datos = json.dumps(post).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=datos, headers=hdrs)
    _ULTIMA["last_modified"] = ""
    with urllib.request.urlopen(req, timeout=30) as r:
        ctype = (r.headers.get("Content-Type", "") or "").lower()
        _ULTIMA["last_modified"] = str(r.headers.get("Last-Modified", "") or "")[:64]
        body = r.read().decode("utf-8", "replace")
    return body, ctype

# Fuentes que se piden con ETag/If-Modified-Since: un 304 conserva la copia (y la da por fresca).
CONDICIONAL_ETAG = {"ipsum", "phishing-database"}   # (las de Spamhaus van por Last-Modified: CONDICIONAL)
# Phishing.Database trae ~393 000 dominios y la zona del DNS tiene un tope (dns_ids.TOPE_PUBLICADOS,
# compartido con los demás feeds y las listas): sin límite se comería el hueco de todo lo demás. Se
# toman los primeros PHISHDB_MAX en el ORDEN PUBLICADO (feeds.conf lo cambia) y la tabla de Feeds lo
# dice («recortada: N de M»): nunca se recorta en silencio.
try:
    PHISHDB_MAX = max(1, int(_conf("PHISHDB_MAX", "50000")))
except ValueError:
    PHISHDB_MAX = 50000


def _fetch_cond(url, validadores):
    """GET condicional de una fuente abierta (sin clave). Devuelve (cuerpo, ctype, validadores
    nuevos) o None si el servidor contesta 304 (no cambió)."""
    if not url.lower().startswith(("http://", "https://")):
        raise ValueError("la URL de la fuente no es http:// ni https://: no se descarga")
    hdrs = {"User-Agent": "suricata-feeds/2.0", "Accept": "text/plain"}
    if validadores.get("etag"):
        hdrs["If-None-Match"] = validadores["etag"]
    if validadores.get("modificado"):
        hdrs["If-Modified-Since"] = validadores["modificado"]
    req = urllib.request.Request(url, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            ctype = (r.headers.get("Content-Type", "") or "").lower()
            nuevos = {"etag": (r.headers.get("ETag") or "")[:200],
                      "modificado": (r.headers.get("Last-Modified") or "")[:100]}
            body = r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        if e.code == 304:
            return None
        raise
    return body, ctype, nuevos


def _parse_phishdb(body):
    """Dominios de Phishing.Database en el orden publicado, sin repetidos ni compartidos: nombre
    exacto (x.pages.dev entra; pages.dev nunca)."""
    vistos = set()
    out = []
    for line in body.splitlines():
        line = line.strip()
        if not line or line[0] == "#":
            continue
        dom = _dom_valido(line.split()[-1])
        if dom and dom not in vistos and not _compartido(dom) and not _raiz_plataforma(dom):
            vistos.add(dom)
            out.append(dom)
    return out

def _es_html(body):
    b = body.lstrip()[:400].lower()
    return b.startswith("<!doctype html") or b.startswith("<html") or "<head" in b or "<title" in b

def _parse_ip(body):
    out = set()
    for line in body.splitlines():
        line = line.strip()
        if not line or line[0] in "#;":
            continue
        tok = line.split(";")[0].split()[0].strip()
        try:
            if "/" in tok:
                net = ipaddress.ip_network(tok, strict=False)
                if net.version == 4:
                    out.add(str(net))
            else:
                ip = ipaddress.ip_address(tok)
                if ip.version == 4:
                    out.add(str(ip))
        except ValueError:
            continue
    return out

def _dom_valido(dom):
    """El dominio normalizado (minusculas, sin punto final) o "" si no es plausible."""
    dom = str(dom or "").strip().lower().rstrip(".")
    if not dom or "." not in dom or dom in ("localhost", "0.0.0.0", "127.0.0.1", "::1"):
        return ""
    # dominio plausible: labels validos, TLD alfabetico
    labs = dom.split(".")
    if len(labs) < 2 or not labs[-1].isalpha() or any(not l or len(l) > 63 for l in labs):
        return ""
    return dom

# Plataformas compartidas: el malware se aloja EN ellas (un repo, un archivo de Drive, un adjunto de
# Discord), pero el dominio es de todos. Por la API de URLhaus las URLs recientes son sobre todo de
# github.com y raw.githubusercontent.com (medido 2026-10-28: 715 de 1000): marcar el dominio seria
# marcar a cualquiera que use GitHub o Drive. Se quitan el dominio y sus subdominios. Los de
# inquilino propio (pub-xxx.r2.dev, x.trycloudflare.com, x.workers.dev) SI quedan: son del atacante.
COMPARTIDOS = ("github.com", "githubusercontent.com", "gitlab.com", "bitbucket.org", "google.com",
               "googleusercontent.com", "googleapis.com", "discordapp.com", "discord.com", "dropbox.com",
               "dropboxusercontent.com", "microsoft.com", "live.com", "sharepoint.com", "onedrive.com",
               "1drv.ms", "mediafire.com", "telegram.org", "t.me", "apple.com", "icloud.com",
               "amazon.com", "facebook.com", "whatsapp.net", "cloudflare.com")

def _compartido(dom):
    return any(dom == c or dom.endswith("." + c) for c in COMPARTIDOS)

# Plataformas de alojamiento con subdominio por cliente: x.pages.dev es del atacante y SÍ entra; la
# raíz (pages.dev) es de todos y nunca (issue #20: Phishing.Database trae miles de subdominios suyos).
RAICES_PLATAFORMA = ("pages.dev", "vercel.app", "github.io", "weebly.com", "web.app", "blogspot.com",
                     "netlify.app", "workers.dev", "firebaseapp.com", "herokuapp.com", "wixsite.com",
                     "godaddysites.com", "azurewebsites.net", "appspot.com", "r2.dev", "trycloudflare.com")

def _raiz_plataforma(dom):
    return dom in RAICES_PLATAFORMA

def _parse_dom(body):
    out = set()
    for line in body.splitlines():
        line = line.strip()
        if not line or line[0] == "#":
            continue
        parts = line.split()
        dom = _dom_valido(parts[-1] if len(parts) >= 2 else parts[0])
        if dom:
            out.add(dom)
    return out

def _parse_openphish(body):
    out = set()
    for linea in body.splitlines():
        try:
            url = urllib.parse.urlsplit(linea.strip())
            if url.scheme.lower() not in ("http", "https") or not url.hostname:
                continue
            url.port
            host = url.hostname
            try:
                ipaddress.ip_address(host)
                continue
            except ValueError:
                pass
            dom = _dom_valido(host)
            if (dom and len(dom) <= 253 and all(c.isascii() and (c.isalnum() or c in ".-") for c in dom)
                    and all(not etiqueta.startswith("-") and not etiqueta.endswith("-") for etiqueta in dom.split("."))
                    and not _compartido(dom)):
                out.add(dom)
        except ValueError:
            continue
    return out

def _json_o_none(body):
    try:
        d = json.loads(body)
    except ValueError:
        return None
    return d if isinstance(d, dict) else None

def _parse_urlhaus(body):
    """API de URLhaus (urls/recent): el dominio de cada URL que sigue en linea (las de IP ya
    entran por las fuentes de IPs). Un texto que no es JSON se lee como hostfile."""
    d = _json_o_none(body)
    if d is None:
        return _parse_dom(body)
    out = set()
    for it in d.get("urls") or []:
        if not isinstance(it, dict) or it.get("url_status") != "online":
            continue
        host = str(it.get("host") or "")
        try:
            ipaddress.ip_address(host)
            continue
        except ValueError:
            pass
        dom = _dom_valido(host)
        if dom and not _compartido(dom):
            out.add(dom)
    return out

def _parse_tfx_dom(body):
    """API de ThreatFox (get_iocs): los IOC de tipo dominio con confianza suficiente. Un texto
    que no es JSON se lee como hostfile."""
    d = _json_o_none(body)
    if d is None:
        return _parse_dom(body)
    out = set()
    data = d.get("data") or []
    if not isinstance(data, list):
        return out
    for it in data:
        if not isinstance(it, dict) or it.get("ioc_type") != "domain":
            continue
        try:
            if int(it.get("confidence_level") or 0) < TFX_CONFIANZA_MIN:
                continue
        except (TypeError, ValueError):
            continue
        dom = _dom_valido(it.get("ioc"))
        if dom and not _compartido(dom):
            out.add(dom)
    return out

def _parse_ipport(body):
    """Respuesta JSON de la API de ThreatFox: se quedan los IOC de tipo ip:port con
    confianza suficiente, como 'ip:puerto' (IPv4). Un dominio, una URL o una IP rara se
    ignoran: ya hay otras fuentes para eso."""
    out = set()
    try:
        data = json.loads(body).get("data") or []
    except (ValueError, AttributeError):
        return out
    if not isinstance(data, list):
        return out
    for it in data:
        if not isinstance(it, dict) or it.get("ioc_type") != "ip:port":
            continue
        try:
            if int(it.get("confidence_level") or 0) < TFX_CONFIANZA_MIN:
                continue
        except (TypeError, ValueError):
            continue
        ioc = str(it.get("ioc") or "").strip()
        ip, _, port = ioc.rpartition(":")
        if not ip or not port.isdigit() or not (0 < int(port) < 65536):
            continue
        try:
            if ipaddress.ip_address(ip).version != 4:
                continue
        except ValueError:
            continue
        out.add(f"{ip}:{int(port)}")
    return out

def _spamhaus_lineas(body, campo):
    """Las filas del JSON de Spamhaus DROP: un objeto por línea y, al final, la línea de metadatos
    (`type: metadata`, `records`). Devuelve (valores de `campo`, filas con ese campo, records o None).
    None si el cuerpo no es ese formato (p. ej. feeds.conf apunta todavía al .txt)."""
    valores, filas, records, alguno = [], 0, None, False
    for linea in body.splitlines():
        linea = linea.strip()
        if not linea:
            continue
        try:
            d = json.loads(linea)
        except ValueError:
            return None
        if not isinstance(d, dict):
            return None
        alguno = True
        if d.get("type") == "metadata":
            try:
                records = int(d.get("records"))
            except (TypeError, ValueError):
                records = None
            continue
        if campo in d:
            filas += 1
            valores.append(d[campo])
    return (valores, filas, records) if alguno else None

def _spamhaus_cuadra(filas, records):
    """La lista solo vale entera: si la metadata no está o no cuadra con las filas, se descarta (y
    procesar conserva la copia anterior). Mejor la de ayer completa que media de hoy."""
    if records is None:
        raise ValueError("Spamhaus: falta la línea de metadatos con «records»")
    if filas != records:
        raise ValueError("Spamhaus: %d filas pero la metadata dice %d" % (filas, records))

def _parse_spamhaus(body, version=4):
    """drop_v4.json / drop_v6.json → CIDRs de esa versión. Un .txt (lo de antes) se lee como lista plana."""
    lineas = _spamhaus_lineas(body, "cidr")
    if lineas is None:
        return _parse_ip(body) if version == 4 else set()
    valores, filas, records = lineas
    _spamhaus_cuadra(filas, records)
    out = set()
    for v in valores:
        try:
            net = ipaddress.ip_network(str(v).strip(), strict=False)
        except ValueError:
            continue
        if net.version == version:
            out.add(str(net))
    return out

def _parse_spamhaus_v6(body):
    return _parse_spamhaus(body, 6)

def _parse_spamhaus_asn(body):
    """asndrop.json → «AS<número>». Solo contexto."""
    lineas = _spamhaus_lineas(body, "asn")
    if lineas is None:
        return set()
    valores, filas, records = lineas
    _spamhaus_cuadra(filas, records)
    out = set()
    for v in valores:
        txt = str(v).strip().upper()
        txt = txt[2:] if txt.startswith("AS") else txt
        if txt.isdigit() and 0 < int(txt) < 2 ** 32:
            out.add("AS%d" % int(txt))
    return out

def _parse_circl(body):
    """Manifest de CIRCL: baja en esta vuelta hasta feed_circl.TOPE_POR_VUELTA eventos nuevos o
    cambiados y devuelve los indicadores vigentes (IPs y dominios juntos; se separan al rearmar)."""
    def _bajar(url):
        cuerpo, ctype = _fetch(url)
        if "text/html" in ctype or _es_html(cuerpo):
            raise ValueError("el evento respondió HTML")
        return cuerpo
    items, _quedan = feed_circl.actualizar(body, CIRCL_URL, _bajar, os.path.join(SRCDIR, "circl-osint.estado.json"),
                                           now, _dom_valido, _compartido, dias=CIRCL_DIAS)
    return items

PARSERS = {"dom": _parse_dom, "ipport": _parse_ipport}
PARSERS_FUENTE = {"urlhaus": _parse_urlhaus, "threatfox": _parse_tfx_dom, "openphish": _parse_openphish,
                  "spamhaus-drop": _parse_spamhaus, "spamhaus-drop-v6": _parse_spamhaus_v6,
                  "spamhaus-asndrop": _parse_spamhaus_asn, "phishing-database": _parse_phishdb,
                  "circl-osint": _parse_circl}

def _cargar_meta():
    try:
        return json.load(open(os.path.join(DIR, "reputation.meta"), encoding="utf-8"))
    except Exception:
        return {}

meta_prev = _cargar_meta()
src_prev = meta_prev.get("sources", {})
sources = {}
now = int(time.time())

# Marcas que deja el panel al guardar una clave nueva o al comprobarla válida (src/forzar-<auth>):
# esa vuelta no respeta la espera por cuota de sus fuentes. La espera venía de la clave ANTERIOR
# (2026-12-24: con otra clave de AbuseIPDB seguía «reintenta 19:00» sin intentarlo). Se borran al
# leerlas: si la descarga vuelve a dar 429, la espera nueva sí vale.
FORZAR = set()
for _auth in CLAVES:
    _marca = os.path.join(SRCDIR, "forzar-" + _auth)
    if os.path.exists(_marca):
        FORZAR.add(_auth)
        try:
            os.remove(_marca)
        except OSError:
            pass

# Fuentes con cuota DIARIA pequeña (AbuseIPDB blacklist: 5 descargas al día en el plan gratuito):
# un intento fallido espera su intervalo mínimo (como mucho 6 h) antes de repetirse, no una hora.
ESPERA_FALLO_CUOTA_MIN = 360
CON_CUOTA = {"aidb"}
# Fuentes cuya API solo da lo más reciente: la de URLhaus devuelve las 1000 últimas URLs, que con
# el ritmo actual son menos de una hora (medido 2026-12-24: 986 de 1000 en raw.githubusercontent.com,
# que es compartido y no se marca, y 13 IPs; no quedaba NINGÚN dominio). Se acumulan los dominios
# vistos en cada descarga durante esta ventana (segundos).
ACUMULAR = {"urlhaus": 7 * 86400}


def _hora_reinicio(e, ahora_):
    """Cuándo se puede volver a pedir tras un 429: X-RateLimit-Reset (epoch, AbuseIPDB) o
    Retry-After (segundos); sin ninguna, dentro de una hora. Nunca más de 25 h."""
    h = getattr(e, "headers", None) or {}
    for k, base in (("X-RateLimit-Reset", 0), ("Retry-After", ahora_)):
        try:
            v = int(float(h.get(k) or ""))
        except (TypeError, ValueError):
            continue
        t = base + v
        if t > ahora_:
            return min(t, ahora_ + 25 * 3600)
    return ahora_ + 3600


def _acumular(name, items, ahora_, ventana):
    """Une los indicadores de esta descarga con los vistos en la ventana (src/<fuente>.acum.json:
    {indicador: última vez visto}) y devuelve el conjunto vigente."""
    ruta = os.path.join(SRCDIR, name + ".acum.json")
    try:
        visto = json.load(open(ruta, encoding="utf-8"))
        if not isinstance(visto, dict):
            visto = {}
    except (OSError, ValueError):
        visto = {}
    for i in items:
        visto[i] = ahora_
    visto = {i: t for i, t in visto.items() if isinstance(t, (int, float)) and ahora_ - t <= ventana}
    tmp = ruta + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(visto, f, sort_keys=True)
    os.replace(tmp, ruta)
    return set(visto)


class _NoCambio(Exception):
    """La fuente condicional contestó 304."""


def _bloqueada(url, tipo, cat, ttl_h, auth, motivo):
    """Fila de reputation.meta de una fuente que la edición comercial no puede usar: ni se pide ni entra
    en ninguna lista (vigente False). Al volver a permitirse se baja de cero."""
    return {"estado": "bloqueada", "count": 0, "url": url, "tipo": tipo, "categoria": cat, "ttl_horas": ttl_h,
            "fetched_valid": 0, "expira": 0, "vigente": False, "requiere_auth": bool(auth), "auth": auth,
            "reintento": 0, "intentado": 0, "last_modified": "", "atribucion": "", "bloqueo": motivo}

def procesar(name, url, ttl_h, tipo, cat, auth, min_min, post=None):
    _ok, _motivo = licencias_feeds.permitida(name, url)
    if not _ok:
        sources[name] = _bloqueada(url, tipo, cat, ttl_h, auth, _motivo)
        return
    prev = src_prev.get(name, {})
    intentado = int(prev.get("intentado") or 0)
    estado = "error"; n = prev.get("count", 0); fv = prev.get("fetched_valid", 0)
    reintento = 0                           # 0 = sin espera; si no, no se pide antes de esa hora
    lm = prev.get("last_modified", "")      # Last-Modified de la copia que hay en disco
    parse = PARSERS_FUENTE.get(name) or PARSERS.get(tipo, _parse_ip)
    validadores = {k: prev.get(k, "") for k in ("etag", "modificado")} if name in CONDICIONAL_ETAG else {}
    extra = {k: prev[k] for k in ("publicados", "recortada") if k in prev}
    if cat == "phishing" and intentado and now - intentado < min_min * 60:
        estado = prev.get("estado", "error")
        reintento = int(prev.get("reintento") or 0)
    elif fv and prev.get("estado") == "valido" and (now - fv) < min_min * 60 \
            and os.path.exists(os.path.join(SRCDIR, name + ".lst")) \
            and not (tipo == "misp" and feed_circl.pendientes(os.path.join(SRCDIR, name + ".estado.json"))):
        # (CIRCL con eventos pendientes de la vuelta anterior sigue en la próxima, sin esperar al día)
        estado = "valido"                   # descargado hace poco: no re-bajar (respeta el upstream)
    elif auth and not _clave_de(auth):
        estado = "sin-clave"                # necesita clave y no hay -> se conserva lo viejo
    elif now < int(prev.get("reintento") or 0) and auth not in FORZAR:
        # cuota agotada o un intento fallido reciente: no se pide hasta entonces (2026-12-24: cada
        # vuelta de 15 min repetía la descarga de AbuseIPDB y gastaba sus 5 diarias)
        estado = prev.get("estado", "error"); reintento = int(prev["reintento"])
    else:
        intentado = now
        # Last-Modified de la descarga válida anterior: solo si la copia sigue en disco (sin ella un
        # 304 dejaría la fuente sin datos)
        desde = (prev.get("last_modified") or "") if (name in CONDICIONAL and fv and os.path.exists(
            os.path.join(SRCDIR, name + ".lst"))) else ""
        try:
            lm_nuevo = ""
            if name in CONDICIONAL_ETAG:
                cond = _fetch_cond(url, validadores if os.path.exists(os.path.join(SRCDIR, name + ".lst")) else {})
                if cond is None:
                    raise _NoCambio()
                body, ctype, validadores = cond
            else:
                body, ctype = _fetch(url, auth, post, desde)
                lm_nuevo = _ULTIMA["last_modified"]
            d_api = _json_o_none(body) if name in ACUMULAR else None
            if "text/html" in ctype or _es_html(body):
                estado = "error"            # respuesta HTML (login/portal/error), NO una lista
            elif d_api is not None and d_api.get("query_status") not in ("ok", "no_results"):
                estado = "error"            # la API respondió, pero con un error (clave, consulta)
                sys.stderr.write("%s: query_status=%s\n" % (name, str(d_api.get("query_status"))[:60]))
            else:
                items = parse(body)
                if name == "phishing-database":
                    extra = {"publicados": len(items), "recortada": len(items) > PHISHDB_MAX}
                    items = items[:PHISHDB_MAX]     # en el orden publicado, y la tabla lo dice
                items = set(items)
                if cat == "phishing":
                    items = {dominio for dominio in items
                             if not _compartido(dominio) and not _raiz_plataforma(dominio)}
                if name in ACUMULAR:
                    items = _acumular(name, items, now, ACUMULAR[name])
                if not items:
                    estado = "vacio"        # descarga OK pero sin entradas validas
                else:
                    tmp = os.path.join(SRCDIR, name + ".lst.tmp")
                    open(tmp, "w", encoding="utf-8").write("\n".join(sorted(items)) + "\n")
                    os.replace(tmp, os.path.join(SRCDIR, name + ".lst"))
                    estado, n, fv = "valido", len(items), now
                    lm = lm_nuevo       # solo si la copia nueva quedó escrita
        except _NoCambio:
            # 304 de una fuente con ETag: la copia sigue siendo la de upstream; se da por fresca
            estado, fv = "valido", now
        except urllib.error.HTTPError as e:
            if e.code == 304 and desde:
                # no cambió desde la última descarga: la copia en disco sigue siendo la vigente
                estado, fv, lm = "valido", now, desde
            elif e.code in (401, 403) and auth:
                estado = "sin-clave"
            elif e.code == 429:
                # cuota agotada: con una descarga válida anterior, lo de antes vale; sin ninguna,
                # «cuota» (no «error»: la clave está bien). No se repite hasta que se reinicie.
                estado = prev.get("estado", "valido") if fv else "cuota"
                reintento = _hora_reinicio(e, now)
            else:
                estado = "error"
            if e.code != 304:
                sys.stderr.write(f"{name}: HTTP {e.code}\n")
        except Exception as e:
            estado = "error"; sys.stderr.write(f"{name}: {e}\n")
        if estado in ("error", "vacio") and not fv and not reintento:
            # nunca bajó bien: no reintentar en cada vuelta de 15 min (una hora, o 6 h si la
            # fuente tiene cuota diaria). Tras arreglar una clave (401/403 =
            # sin-clave) no hay espera.
            reintento = now + min(min_min, ESPERA_FALLO_CUOTA_MIN if auth in CON_CUOTA else 60) * 60
        elif estado in ("error", "vacio") and name in CONDICIONAL and not reintento:
            # con copia válida un fallo no espera en las demás fuentes; Spamhaus bloquea la IP que pide
            # más de una vez por hora: como mínimo una hora hasta el siguiente intento
            reintento = now + 3600
    expira = (fv + ttl_h * 3600) if fv else 0
    caducado = fv and now > expira
    sources[name] = {"estado": estado, "count": n, "url": url, "tipo": tipo, "categoria": cat,
                     "ttl_horas": ttl_h, "fetched_valid": fv, "expira": expira,
                     "vigente": bool(fv and not caducado), "requiere_auth": bool(auth),
                     "auth": auth, "reintento": reintento, "intentado": intentado,
                     "last_modified": lm, "atribucion": ATRIBUCION.get(name, "")}
    sources[name].update(extra)
    if name in CONDICIONAL_ETAG:
        sources[name].update(validadores)

licencias_feeds.purgar(DIR)           # comercial: fuera las copias de lo no permitido, antes de nada
for f in IPF + DOMF + MISPF:
    procesar(*f)

# Shadowserver (issue #22): hallazgos sobre NUESTRA red, no reputación de terceros. Su fila sale en
# la tabla de Feeds (estado, próximo intento), pero no entra en ninguna lista de bloqueo ni en la RPZ.
try:
    import shadowserver  # noqa: E402
    _marca_ss = os.path.join(SRCDIR, "forzar-shadowserver")
    _forzar_ss = os.path.exists(_marca_ss)
    if _forzar_ss:
        os.remove(_marca_ss)
    _ok_ss, _motivo_ss = licencias_feeds.permitida("shadowserver", shadowserver.API)
    if _ok_ss:
        sources["shadowserver"] = shadowserver.actualizar(
            os.path.join(DIR, "shadowserver.json"), _secreto("SHADOWSERVER_API_KEY"),
            _secreto("SHADOWSERVER_SECRET"), now, src_prev.get("shadowserver", {}), forzar=_forzar_ss)
    else:
        sources["shadowserver"] = _bloqueada(shadowserver.API, "hallazgos", "hallazgos-red",
                                             shadowserver.TTL_HORAS, "shadowserver", _motivo_ss)
except Exception as e:  # nunca tumba la descarga de las listas
    sys.stderr.write("shadowserver: %s\n" % type(e).__name__)

def _leer_src(name):
    try:
        return [l.strip() for l in open(os.path.join(SRCDIR, name + ".lst"), encoding="utf-8") if l.strip()]
    except OSError:
        return []

# rearmar reputation.lst / domains.lst uniendo SOLO fuentes vigentes (no caducadas),
# con la fuente en cada linea: "indicador<TAB>fuente".
rep_lines = []; dom_lines = []; phishing_lines = []; port_lines = []; asn_lines = []; ctx_dom_lines = []; n_ip = 0; n_dom = 0
for name, s in sources.items():
    if not s["vigente"] or s.get("tipo") == "hallazgos":   # hallazgos: nunca a una lista
        continue
    vistas = set()
    for ind in _leer_src(name):
        if s.get("categoria") == "phishing":
            if not _compartido(ind) and not _raiz_plataforma(ind):
                phishing_lines.append(f"{ind}\t{name}")
        elif s["tipo"] == "dom":
            dom_lines.append(f"{ind}\t{name}"); n_dom += 1
        elif s["tipo"] == "asn":
            asn_lines.append(f"{ind}\t{name}")     # contexto: un ASN no es una IP, aparte
        elif s["tipo"] == "misp":
            # CIRCL mezcla: IPv4 a reputación (contexto) y dominios a contexto-dominios.lst, que NO
            # bloquea (el user, 2026-12-26: son indicadores de hasta 180 días y poco frescos; un
            # dominio viejo bloqueado en el DNS sería un falso positivo para los abonados)
            if feed_circl.es_ip(ind):
                rep_lines.append(f"{ind}\t{name}"); n_ip += 1
            elif not _compartido(ind):
                ctx_dom_lines.append(f"{ind}\t{name}")
        elif s["tipo"] == "ipport":
            # la IP va a la lista general (casa con el cruce que ya existe); el puerto,
            # aparte: es lo que permite decir "hablo con el C2 POR SU PUERTO"
            ip, _, _p = ind.rpartition(":")
            port_lines.append(f"{ind}\t{name}")
            if ip and ip not in vistas:
                vistas.add(ip)
                rep_lines.append(f"{ip}\t{name}"); n_ip += 1
        else:
            rep_lines.append(f"{ind}\t{name}"); n_ip += 1
# dominios de contexto (CIRCL): se guardan para consultarlos, pero no entran en la zona RPZ
_tmp_ctx = os.path.join(DIR, "contexto-dominios.lst.tmp")
open(_tmp_ctx, "w", encoding="utf-8").write("\n".join(ctx_dom_lines) + ("\n" if ctx_dom_lines else ""))
os.replace(_tmp_ctx, os.path.join(DIR, "contexto-dominios.lst"))
# siempre, vacías si ya no queda ninguna fuente vigente: no se arrastra una lista vieja
tmp = os.path.join(DIR, "c2ports.lst.tmp")
open(tmp, "w", encoding="utf-8").write("\n".join(port_lines) + ("\n" if port_lines else ""))
os.replace(tmp, os.path.join(DIR, "c2ports.lst"))
# siempre, vacío si ASN-DROP caducó (como domains.lst): no se arrastra una lista vieja
tmp = os.path.join(DIR, "asndrop.lst.tmp")
open(tmp, "w", encoding="utf-8").write("\n".join(asn_lines) + ("\n" if asn_lines else ""))
os.replace(tmp, os.path.join(DIR, "asndrop.lst"))
tmp = os.path.join(DIR, "reputation.lst.tmp")
open(tmp, "w", encoding="utf-8").write("\n".join(rep_lines) + ("\n" if rep_lines else ""))
os.replace(tmp, os.path.join(DIR, "reputation.lst"))
# SIEMPRE, vacío si no queda ninguna fuente de dominios vigente: el DNS del IDS bloquea con este
# fichero y no debe seguir bloqueando para siempre dominios de un feed caducado (v22)
tmp = os.path.join(DIR, "domains.lst.tmp")
open(tmp, "w", encoding="utf-8").write("\n".join(dom_lines) + ("\n" if dom_lines else ""))
os.replace(tmp, os.path.join(DIR, "domains.lst"))
tmp = os.path.join(DIR, "phishing.lst.tmp")
open(tmp, "w", encoding="utf-8").write("\n".join(phishing_lines) + ("\n" if phishing_lines else ""))
os.replace(tmp, os.path.join(DIR, "phishing.lst"))

meta = {"generated": now, "total": n_ip, "total_dominios": n_dom, "total_phishing": len(phishing_lines), "sources": sources}
tmp = os.path.join(DIR, "reputation.meta.tmp")
open(tmp, "w", encoding="utf-8").write(json.dumps(meta, indent=2))
os.replace(tmp, os.path.join(DIR, "reputation.meta"))
vig = sum(1 for s in sources.values() if s["vigente"])
print(f"reputation.lst: {n_ip} IPs; domains.lst: {n_dom} dominios; {vig}/{len(sources)} fuentes vigentes")
for name, s in sources.items():
    print(f"  {name}: {s['estado']} ({s['count']}) vigente={s['vigente']}")
# todo bloqueado por licencia (edición comercial) no es un fallo de descarga
if not rep_lines and not dom_lines and not phishing_lines and any(
        s["estado"] != "bloqueada" for s in sources.values()):
    sys.exit(1)
