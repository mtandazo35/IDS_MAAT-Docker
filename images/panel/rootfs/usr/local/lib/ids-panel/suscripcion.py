"""Suscripción del cliente: licencia firmada, comprobada sin internet (issue #28).

La licencia es un texto «IDSMAAT1.<datos>.<firma>» firmado con Ed25519. El panel solo tiene las claves
PÚBLICAS (suscripcion-claves.json); la privada no sale del equipo de quien vende (scripts/licencia.py).

Solo se exige en la edición comercial. Al vencer hay días de gracia y después se bloquean las altas de puntos y
la actualización desde el panel. NUNCA se apagan la detección, el DNS, la consulta ni la exportación de datos: por
eso las únicas preguntas que este módulo contesta son bloqueo("alta") y bloqueo("actualizar").
"""
import base64
import datetime
import json
import os
import re
import secrets
import tempfile
import threading
import time
import zoneinfo

import licencias_feeds
import nodos

PREFIJO = "IDSMAAT1"
CLAVES = "suscripcion-claves.json"
GRACIA_DIAS, GRACIA_MAX, AVISO_DIAS = 15, 60, 10
MAX_TEXTO = 4096
RE_INSTALACION = re.compile(r"\A[0-9A-F]{4}(?:-[0-9A-F]{4}){4}\Z")
RE_FECHA = re.compile(r"\A\d{4}-\d{2}-\d{2}\Z")
_LOCK = threading.RLock()


class Invalida(ValueError):
    """La licencia no sirve; el mensaje es para el usuario."""


def _b64(texto):
    return base64.b64decode(texto + "=" * (-len(texto) % 4), altchars=b"-_", validate=True)


def _json(ruta):
    try:
        with open(ruta, encoding="utf-8") as f:
            datos = json.load(f)
        return datos if isinstance(datos, dict) else {}
    except (FileNotFoundError, ValueError):       # otro fallo de disco sube: no se pisa lo que no se pudo leer
        return {}


def _guardar(nombre, datos):
    destino = os.path.join(nodos.CONF, nombre)
    fd, tmp = tempfile.mkstemp(prefix=".suscripcion-", dir=nodos.CONF)      # mkstemp ya la crea 0600
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            json.dump(datos, f, ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, destino)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def _leer():
    return _json(os.path.join(nodos.CONF, "suscripcion.json"))


def claves():
    """{id: clave pública en base64url}; varias para poder rotarlas."""
    c = _json(os.path.join(nodos.SHARE, CLAVES)).get("claves")
    return c if isinstance(c, dict) else {}


def instalacion():
    """Identificador de este servidor, al azar y fijo: es lo que el cliente manda para pedir su licencia."""
    with _LOCK:
        d = _leer()
        if not RE_INSTALACION.match(str(d.get("instalacion"))):
            x = secrets.token_hex(10).upper()
            d["instalacion"] = "-".join(x[i:i + 4] for i in range(0, 20, 4))
            _guardar("suscripcion.json", d)
        return d["instalacion"]


def verificar(texto, publicas=None, servidor=None):
    """Datos de la licencia si la firma vale y es de este servidor. Una vencida también se devuelve."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    texto = "".join(str(texto or "").split())
    partes = texto.split(".")
    if len(texto) > MAX_TEXTO or len(partes) != 3 or partes[0] != PREFIJO:
        raise Invalida("Eso no es una licencia: pégala entera, tal como te la enviaron.")
    try:
        cuerpo, firma = _b64(partes[1]), _b64(partes[2])
        d = json.loads(cuerpo)
        publica = (claves() if publicas is None else publicas)[d["clave"]]
        Ed25519PublicKey.from_public_bytes(_b64(publica)).verify(firma, (PREFIJO + "." + partes[1]).encode("ascii"))
    except (InvalidSignature, ValueError, KeyError, TypeError, AttributeError):
        raise Invalida("La licencia no es auténtica o está incompleta.") from None
    try:
        enteros = all(type(d[k]) is int for k in ("puntos", "gracia", "emitida"))
        fecha_ok = RE_FECHA.match(d["vence"]) and datetime.date.fromisoformat(d["vence"])
        if not enteros or not fecha_ok or d["puntos"] < 1 or not 0 <= d["gracia"] <= GRACIA_MAX \
                or not all(isinstance(d[k], str) for k in ("id", "cliente", "plan", "instalacion")):
            raise ValueError
    except (ValueError, KeyError, TypeError):
        raise Invalida("La licencia tiene datos que esta versión no entiende: actualiza el sistema.") from None
    if d["instalacion"] != (instalacion() if servidor is None else servidor):
        raise Invalida("Esta licencia es de otro servidor.")
    return d


def guardar(texto):
    """Comprueba y guarda la licencia pegada. No deja volver a una anterior."""
    with _LOCK:
        nueva = verificar(texto)
        d = _leer()
        try:
            actual = verificar(d.get("licencia"))
        except Invalida:
            actual = None
        if actual and nueva["emitida"] < actual["emitida"]:
            raise Invalida("Ya tienes una licencia más reciente que esta.")
        d["licencia"] = "".join(str(texto).split())
        if not actual or nueva["emitida"] > actual["emitida"]:
            # una licencia nueva vuelve a poner el reloj: si un día saltó al futuro por error, renovar lo arregla
            d["visto"] = nueva["emitida"]
        _guardar("suscripcion.json", d)
        return nueva


def _ahora(d):
    """La hora del servidor, sin retroceder: atrasar el reloj no alarga la licencia."""
    ahora = time.time()
    visto = d.get("visto") if isinstance(d.get("visto"), (int, float)) else 0
    if ahora > visto + 3600:
        d["visto"] = int(ahora)
        try:
            _guardar("suscripcion.json", d)
        except OSError:
            pass
    return max(ahora, visto)


def _hoy(ts):
    try:
        zona = zoneinfo.ZoneInfo(os.environ.get("IDS_TZ") or "UTC")
    except (zoneinfo.ZoneInfoNotFoundError, ValueError):
        zona = datetime.timezone.utc
    return datetime.datetime.fromtimestamp(ts, zona).date()


def estado():
    """{aplica, estado, …}. estado: no-aplica, sin-licencia, invalida, activa, por-vencer, gracia o vencida.
    `dias`: los que faltan para vencer o, en gracia, los que quedan de ella."""
    if not licencias_feeds.comercial():
        return {"aplica": False, "estado": "no-aplica"}
    try:
        return _estado()
    except OSError:              # disco lleno o ilegible: se dice, pero el panel sigue abriendo
        return {"aplica": True, "estado": "invalida", "motivo": "No se pudo leer o guardar la licencia: revisa el disco."}


def _estado():
    with _LOCK:
        base = {"aplica": True, "instalacion": instalacion()}
        d = _leer()
        if not d.get("licencia"):
            return dict(base, estado="sin-licencia")
        try:
            lic = verificar(d["licencia"])
        except Invalida as e:
            return dict(base, estado="invalida", motivo=str(e))
        dias = (datetime.date.fromisoformat(lic["vence"]) - _hoy(_ahora(d))).days      # el último día cuenta
    if dias >= 0:
        situacion = "activa" if dias > AVISO_DIAS else "por-vencer"
    elif dias + lic["gracia"] >= 0:
        situacion, dias = "gracia", dias + lic["gracia"]
    else:
        situacion, dias = "vencida", 0
    return dict(base, estado=situacion, dias=dias, **{k: lic[k] for k in ("cliente", "plan", "puntos", "vence", "id")})


_MOTIVO = {"sin-licencia": "Este servidor no tiene licencia.", "invalida": "La licencia de este servidor no es válida.",
           "vencida": "La suscripción está vencida."}


def bloqueo(accion, puntos=0):
    """"" si se puede, o por qué no. `accion`: "alta" (con los puntos que ya hay) o "actualizar"."""
    e = estado()
    if not e["aplica"]:
        return ""
    if e["estado"] in _MOTIVO:
        return _MOTIVO[e["estado"]] + " Agrégala en Ajustes › Suscripción."
    if accion == "alta" and puntos >= e["puntos"]:
        return "Tu plan incluye %d punto(s) y ya los usas. Pide una ampliación." % e["puntos"]
    return ""
