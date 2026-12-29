"""Política de licencias de las fuentes de inteligencia, por edición (issue #23).

Una sola política para todos los caminos (feeds del panel, reglas de Suricata, listas DNS, consultas
directas y DNSBL):
- laboratorio (la de siempre, por defecto): no cambia nada.
- comercial: DENEGADO POR DEFECTO. Solo pasa una fuente con ficha en estado «aprobado» y cuya URL es la
  revisada, o una que root autorizó en este servidor porque tiene contrato o permiso.

La edición y las autorizaciones llegan por el entorno (IDS_EDICION, IDS_FEEDS_AUTORIZADOS), que escribe el
orquestador desde /etc/ids-maat/ids.conf: el panel no puede cambiarlas. Un valor de edición desconocido
cuenta como comercial, y en comercial un registro ilegible no deja pasar nada.

El registro es compliance/feeds.json. Este módulo y ese registro van COPIADOS en la imagen del panel y en la
de Suricata (contextos de construcción distintos): scripts/licencias_feeds.py los sincroniza y comprueba.
"""
import hashlib
import json
import os
import re
import urllib.parse

ARCHIVO = "feeds-licencias.json"
LABORATORIO, COMERCIAL = "laboratorio", "comercial"
ESTADOS = ("aprobado", "condicionado", "pendiente", "prohibido")
RE_AUTORIZADO = re.compile(r"^(?:[a-z0-9][a-z0-9-]{0,60}|lista:[0-9a-f]{12}|ia:[A-Za-z0-9._:/@+-]{3,200})$")
# listas ya armadas, con la fuente en la segunda columna
COMPILADAS = ("reputation.lst", "domains.lst", "phishing.lst", "c2ports.lst", "contexto-dominios.lst",
              "asndrop.lst")
_AQUI = os.path.dirname(os.path.abspath(__file__))


def edicion():
    v = (os.environ.get("IDS_EDICION") or "").strip().lower()
    return LABORATORIO if v in ("", LABORATORIO) else COMERCIAL


def comercial():
    return edicion() == COMERCIAL


def autorizadas():
    return {x.strip() for x in (os.environ.get("IDS_FEEDS_AUTORIZADOS") or "").split(",")
            if RE_AUTORIZADO.match(x.strip())}


def _rutas():
    if os.environ.get("IDS_SHARE"):
        yield os.path.join(os.environ["IDS_SHARE"], ARCHIVO)
        return
    yield os.path.join(_AQUI, ARCHIVO)                                        # imagen suricata
    yield os.path.join(_AQUI, "..", "..", "share", "ids-panel", ARCHIVO)      # imagen panel


def registro():
    """{id: ficha}. Vacío si no se puede leer (en comercial, eso lo bloquea todo)."""
    for ruta in _rutas():
        try:
            with open(ruta, encoding="utf-8") as f:
                datos = json.load(f)
            return {x["id"]: x for x in datos["fuentes"]}
        except (OSError, ValueError, KeyError, TypeError):
            continue
    return {}


def url_revisada(ficha, url):
    """¿`url` cuelga de una de las direcciones revisadas? feeds.conf puede cambiar cualquier URL: sin
    esto, una fuente aprobada serviría de tapadera para otra."""
    def partes(u):
        p = urllib.parse.urlsplit(str(u))
        if p.scheme.lower() != "https" or not p.hostname or p.username or p.password or p.port not in (None, 443):
            return None
        camino = urllib.parse.unquote(p.path) or "/"
        return None if ".." in camino.split("/") or "\\" in camino else (p.hostname.lower(), camino)
    try:
        pedida = partes(url)
        if pedida is None:
            return False
        for base in ficha.get("urls") or ():
            b = partes(base)
            if b and b[0] == pedida[0] and (pedida[1] == b[1] or (b[1].endswith("/") and pedida[1].startswith(b[1]))):
                return True
    except ValueError:
        pass
    return False


def permitida(ident, url=None, _reg=None):
    """(permitida, motivo) de una fuente del registro en la edición actual."""
    if not comercial():
        return True, ""
    ficha = (registro() if _reg is None else _reg).get(ident)
    if not isinstance(ficha, dict):
        return False, "sin ficha de licencia"
    if url is not None and not url_revisada(ficha, url):
        return False, "la dirección configurada no es la que se revisó"
    if ficha.get("estado") == "aprobado":
        return True, ""
    if ident in autorizadas():
        return True, ""
    return False, "%s: %s" % (ficha.get("estado") or "pendiente", ficha.get("motivo") or "sin aprobar")


def clave_lista(url):
    """Identidad de una lista DNS propia: su URL. Cambiar la URL pide otra autorización."""
    return "lista:" + hashlib.sha256(str(url).encode("utf-8")).hexdigest()[:12]


def lista_permitida(url):
    """(permitida, motivo) de una lista DNS que añadió el operador (no tiene ficha)."""
    if not comercial() or clave_lista(url) in autorizadas():
        return True, ""
    return False, "lista propia sin licencia revisada (para autorizarla: %s)" % clave_lista(url)


def purgar(directorio):
    """En comercial, saca de FEEDS lo descargado de fuentes no permitidas: copias en src/, caché de
    AbuseIPDB y sus líneas en las listas ya armadas. Se puede repetir. Son datos que se vuelven a bajar;
    las alertas, informes, denuncias hechas y hallazgos de Shadowserver NO se tocan (evidencia).
    Devuelve los ids de las fuentes a las que se les quitó algo."""
    if not comercial():
        return []
    reg, quitadas, memoria = registro(), set(), {}
    try:
        with open(os.path.join(directorio, "reputation.meta"), encoding="utf-8") as f:
            meta = json.load(f)
        fuentes = meta["sources"] if isinstance(meta.get("sources"), dict) else {}
    except (OSError, ValueError, KeyError, AttributeError):
        meta, fuentes = None, {}

    def pasa(ident):
        if ident not in memoria:
            url = (fuentes.get(ident) or {}).get("url") if isinstance(fuentes.get(ident), dict) else None
            memoria[ident] = permitida(ident, url, reg)[0]
        return memoria[ident]

    src = os.path.join(directorio, "src")
    try:
        nombres = os.listdir(src)
    except OSError:
        nombres = []
    for n in nombres:
        ident = n.split(".", 1)[0]
        # rpz-*: listas DNS (dns_ids.purgar); forzar-*: marcas sin datos
        if not n or n.startswith((".", "rpz-", "forzar-")) or pasa(ident):
            continue
        os.unlink(os.path.join(src, n))
        quitadas.add(ident)
    if not pasa("abuseipdb"):
        try:
            os.unlink(os.path.join(directorio, "abuseipdb.json"))
            quitadas.add("abuseipdb")
        except FileNotFoundError:
            pass
    for n in COMPILADAS:
        ruta = os.path.join(directorio, n)
        try:
            with open(ruta, encoding="utf-8") as f:
                lineas = f.readlines()
        except OSError:
            continue
        buenas = []
        for ln in lineas:
            fuente = ln.rstrip("\n").partition("\t")[2].strip()
            if pasa(fuente):
                buenas.append(ln)
            else:
                quitadas.add(fuente or "?")
        if len(buenas) != len(lineas):
            _escribir(ruta, "".join(buenas))
    cambio = False
    for ident, s in fuentes.items():
        if isinstance(s, dict) and not pasa(ident) and s.get("estado") != "bloqueada":
            s.update(estado="bloqueada", vigente=False, count=0, fetched_valid=0, expira=0)
            cambio = True
    if cambio:
        _escribir(os.path.join(directorio, "reputation.meta"), json.dumps(meta, indent=2))
    return sorted(quitadas)


def _escribir(ruta, texto):
    tmp = "%s.%d.tmp" % (ruta, os.getpid())
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        f.write(texto)
    os.replace(tmp, ruta)


def resumen():
    """Lo que enseña Ajustes → Feeds: la edición y cada ficha con su decisión."""
    reg, aut = registro(), autorizadas()
    salida = []
    for ident, x in reg.items():
        ok, motivo = permitida(ident, None, reg)
        salida.append({"id": ident, "nombre": x.get("nombre") or ident, "usos": x.get("usos") or [],
                       "licencia": x.get("licencia") or "", "estado": x.get("estado") or "pendiente",
                       "atribucion": x.get("atribucion") or "", "revisado": x.get("revisado") or "",
                       "motivo": x.get("motivo") or "", "permitida": ok, "bloqueo": motivo,
                       "autorizada": comercial() and ident in aut})
    return {"edicion": edicion(), "fuentes": salida}
