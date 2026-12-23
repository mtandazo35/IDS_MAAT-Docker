"""El IDS alimenta tu DNS (fase 1): dominios que Suricata vio en la red, para el Unbound de la empresa.

Decisiones del user (2026-12-22):
- CON REVISIÓN: lo que pasa los filtros queda «propuesto»; solo lo que aprueba un administrador se
  publica. Un dominio rechazado (o retirado) no vuelve a proponerse.
- SOLO POR FIRMA de Suricata: nada de lo que sale de los feeds (URLhaus, ThreatFox, ni la regla propia
  de los feeds, SID 9000050), que el Unbound ya carga por su cuenta.

De dónde sale: el `dominios-malos.json` que el generador deja en `nodos/<pid>/` cada 5 min (top 200 por
consultas en la ventana del resumen, con su `origen` y `sid`). Filtros:
- `origen == "firma"` y SID no excluido (exclusiones del IDS por SID; las decide quien llama);
- evidencia: 2 abonados distintos, o 3 consultas (UMBRAL_DNS del generador);
- nombre de dominio válido para una zona RPZ (etiquetas de 63, 253 en total, nada que sea una IP);
- un JSON de más de FRESCO segundos no cuenta: el generador no lo reescribe si en su pasada no hay
  dominios, y lo viejo no puede pasar por visto ahora.
Caducidad: un propuesto o aprobado que no se ve en CADUCA segundos sale de la lista. Tope de publicados.

Estado en `conf/dns-ids.json` (0600): {"activo", "token_hash", "token_cifrado", "dominios": {dominio:
{estado, primera, ultima, por, sid, puntos, cpes, consultas, quien, cuando}}}. El token se comprueba
contra su sha256 en tiempo constante; la copia cifrada (clave maestra) es solo para enseñarlo en Ajustes.
"""

import hashlib
import hmac
import json
import os
import re
import secrets
import tempfile
import threading
import time

import nodos
import secretos

ARCHIVO = "dns-ids.json"
FRESCO = 3600                    # segundos: un dominios-malos.json más viejo no cuenta (generar puede tardar)
CADUCA = 7 * 86400               # sin verse en 7 días, sale (propuestos y aprobados)
TOPE_PUBLICADOS = 2000           # un DGA no infla la zona
TOPE_PROPUESTOS = 2000
TOPE_RECHAZADOS = 5000           # los más viejos se olvidan (y podrían volver a proponerse)
MIN_CPES = 2
MIN_CONSULTAS = 3
ASOC_TOKEN = "dns-ids:token"
ESTADOS = ("propuesto", "aprobado", "rechazado")

_lock = threading.RLock()
_RE_ETIQUETA = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")


def ruta():
    return os.path.join(nodos.CONF, ARCHIVO)


def dominio_valido(d):
    """Nombre utilizable como dueño en una zona RPZ: minúsculas, 2 etiquetas o más, cada una de 1 a 63
    caracteres [a-z0-9_-] sin guion en los extremos, 253 en total, y que no sea una IP (TLD numérico)."""
    if not isinstance(d, str) or d != d.strip():
        return False                   # espacios o saltos: se rechaza, no se limpia (se guardaria con ellos)
    d = d.lower().rstrip(".")
    if not d or len(d) > 253:
        return False
    partes = d.split(".")
    # fullmatch: con match, el «$» casa antes de un \n final y una etiqueta «com\n» partia la lista en dos
    if len(partes) < 2 or not all(_RE_ETIQUETA.fullmatch(p) for p in partes):
        return False
    return not partes[-1].isdigit()


def _vacio():
    return {"activo": False, "dns_propio": False, "token_hash": "", "token_cifrado": "", "dominios": {}}


def cargar():
    """El estado guardado; uno vacío si no hay o está dañado (nunca lanza)."""
    try:
        with open(ruta(), encoding="utf-8") as f:
            st = json.load(f)
    except (OSError, ValueError):
        return _vacio()
    if not isinstance(st, dict):
        return _vacio()
    base = _vacio()
    base["activo"] = st.get("activo") is True
    base["dns_propio"] = st.get("dns_propio") is True
    for k in ("token_hash", "token_cifrado"):
        if isinstance(st.get(k), str):
            base[k] = st[k]
    doms = st.get("dominios")
    if isinstance(doms, dict):
        base["dominios"] = {d: v for d, v in doms.items()
                            if dominio_valido(d) and d == d.lower().rstrip(".")
                            and isinstance(v, dict) and v.get("estado") in ESTADOS}
    return base


def guardar(st):
    """Escritura atómica 0600. Si falla, lanza OSError y lo de disco queda como estaba."""
    p = ruta()
    tmp = "%s.%d.%d.tmp" % (p, os.getpid(), threading.get_ident())
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(st, f, ensure_ascii=False, separators=(",", ":"))
            f.flush()
            os.fsync(f.fileno())      # un corte de luz no deja el archivo vacio (y la lista y el token perdidos)
        os.replace(tmp, p)
    except OSError:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


# --- token ------------------------------------------------------------------------------------

def _hash(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def token_nuevo():
    """Genera y guarda un token nuevo (el anterior deja de valer). Devuelve el token.
    Sin clave maestra lanza secretos.SecretoNoDisponible y no cambia nada: no se guarda en claro."""
    tok = secrets.token_urlsafe(32)
    cif = secretos.cifrar(tok, ASOC_TOKEN)
    with _lock:
        st = cargar()
        st["token_hash"] = _hash(tok)
        st["token_cifrado"] = cif
        guardar(st)
    return tok


def token_actual():
    """El token en claro para enseñarlo en Ajustes, o "" si no hay (o no se puede descifrar)."""
    st = cargar()
    try:
        return secretos.descifrar(st.get("token_cifrado", ""), ASOC_TOKEN)
    except secretos.SecretoNoDisponible:
        return ""


def token_ok(token):
    """El token presentado es el vigente (comparación en tiempo constante)."""
    if not isinstance(token, str) or not token or len(token) > 200:
        return False
    h = cargar().get("token_hash", "")
    return bool(h) and hmac.compare_digest(_hash(token), h)


def poner_activo(valor):
    with _lock:
        st = cargar()
        st["activo"] = bool(valor)
        guardar(st)


def activo():
    return cargar()["activo"]


def propio_activo():
    return cargar()["dns_propio"]


def poner_propio(valor):
    with _lock:
        st = cargar()
        st["dns_propio"] = bool(valor)
        guardar(st)


def zona_texto(ahora):
    dominios = cargar()["dominios"]
    aprobados = sorted({d.lower().rstrip(".") for d, v in dominios.items()
                        if v.get("estado") == "aprobado" and dominio_valido(d)})
    return ("$ORIGIN rpz-ids.local.\n$TTL 60\n"
            "@ SOA localhost. root.localhost. ( %d 3600 1200 604800 60 )\n"
            "@ NS localhost.\n" % int(ahora)
            + "".join(d + " CNAME .\n" for d in aprobados))


def escribir_zona(ruta=None):
    ruta = ruta or os.environ.get("IDS_DNS_ZONA", "/srv/ids/dns/ids.zone")
    tmp = None
    try:
        fd, tmp = tempfile.mkstemp(prefix=".ids-zone-", dir=os.path.dirname(os.path.abspath(ruta)))
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(zona_texto(time.time()))
            f.flush()
            os.fchmod(f.fileno(), 0o644)
            os.fsync(f.fileno())
        os.replace(tmp, ruta)
        return True
    except OSError:
        if tmp:
            try:
                os.remove(tmp)
            except OSError:
                pass
        return False


# --- candidatos -------------------------------------------------------------------------------

def recoger(pids, sid_excluido=None, ahora=None):
    """{dominio: {por, sid, puntos, cpes, consultas}} de los dominios-malos.json frescos de esos puntos
    que pasan los filtros. `sid_excluido(pid, sid)` -> True si las exclusiones del IDS quitan ese SID."""
    ahora = time.time() if ahora is None else ahora
    out = {}
    for pid in pids:
        if not nodos.pid_valido(pid):
            continue
        p = os.path.join(nodos.NODOS, pid, "dominios-malos.json")
        try:
            with open(p, encoding="utf-8") as f:
                dat = json.load(f)
        except (OSError, ValueError):
            continue
        gen = dat.get("generado") if isinstance(dat, dict) else None
        if not isinstance(gen, (int, float)) or isinstance(gen, bool) or not 0 <= ahora - gen <= FRESCO:
            continue
        for x in dat.get("dominios") or ():
            if not isinstance(x, dict) or x.get("origen") != "firma":
                continue
            # solo cuenta lo que vio la firma: si el dominio tambien estaba en un feed, sus consultas por
            # el feed no suben la evidencia ni su «por» sale como firma (revision 2026-12-22)
            x = dict(x, por=x.get("por_firma", x.get("por")), cpes=x.get("cpes_firma", x.get("cpes")),
                     consultas=x.get("consultas_firma", x.get("consultas")))
            d = str(x.get("dominio") or "").lower().rstrip(".")
            sid = str(x.get("sid") or "")
            if not dominio_valido(d) or not sid.isdigit():
                continue
            if sid_excluido and sid_excluido(pid, sid):
                continue
            cpes, nq = x.get("cpes"), x.get("consultas")
            cpes = cpes if isinstance(cpes, int) and not isinstance(cpes, bool) else 0
            nq = nq if isinstance(nq, int) and not isinstance(nq, bool) else 0
            o = out.setdefault(d, {"por": str(x.get("por") or "")[:90], "sid": sid, "puntos": [],
                                   "cpes": 0, "consultas": 0})
            if pid not in o["puntos"]:
                o["puntos"].append(pid)
            o["cpes"] += cpes                  # abonados de puntos distintos son distintos
            o["consultas"] += nq
    return {d: o for d, o in out.items() if o["cpes"] >= MIN_CPES or o["consultas"] >= MIN_CONSULTAS}


def actualizar(pids, sid_excluido=None, ahora=None):
    """Mete lo recogido en el estado: nuevos = «propuesto»; los ya conocidos actualizan cuándo se vieron
    (su estado no cambia: un rechazado sigue rechazado). Caduca lo que no se ve. Devuelve el estado."""
    ahora = int(time.time() if ahora is None else ahora)
    vistos = recoger(pids, sid_excluido, ahora)
    with _lock:
        st = cargar()
        doms = st["dominios"]
        for d, o in vistos.items():
            v = doms.get(d)
            if v is None:
                v = doms[d] = {"estado": "propuesto", "primera": ahora, "quien": "", "cuando": 0}
            # abonados y consultas: los de la ventana del resumen de esta pasada (no se acumulan)
            v.update(ultima=ahora, por=o["por"], sid=o["sid"], puntos=sorted(o["puntos"]),
                     cpes=o["cpes"], consultas=o["consultas"])
        for d in [d for d, v in doms.items()
                  if v["estado"] != "rechazado" and ahora - (v.get("ultima") or 0) > CADUCA]:
            del doms[d]
        _podar(doms, "propuesto", TOPE_PROPUESTOS, "ultima")
        _podar(doms, "rechazado", TOPE_RECHAZADOS, "cuando")
        guardar(st)
        return st


def _podar(doms, estado, tope, campo):
    ds = [d for d, v in doms.items() if v["estado"] == estado]
    if len(ds) > tope:
        ds.sort(key=lambda d: doms[d].get(campo) or 0)
        for d in ds[:len(ds) - tope]:
            del doms[d]


def decidir(dominio, accion, quien, ahora=None):
    """«aprobar» un propuesto, o «rechazar» un propuesto o un aprobado (retirarlo). Devuelve "" si se
    hizo o el motivo en español si no."""
    d = str(dominio or "").strip().lower().rstrip(".")
    if accion not in ("aprobar", "rechazar"):
        return "acción desconocida"
    with _lock:
        st = cargar()
        v = st["dominios"].get(d)
        if v is None:
            return "ese dominio ya no está en la lista (caducó o lo quitó otro usuario)"
        if accion == "aprobar":
            if v["estado"] != "propuesto":
                return "solo se aprueba un dominio propuesto"
            if sum(1 for x in st["dominios"].values() if x["estado"] == "aprobado") >= TOPE_PUBLICADOS:
                return "ya hay %d dominios publicados, el máximo: retira alguno antes" % TOPE_PUBLICADOS
            v["estado"] = "aprobado"
        else:
            if v["estado"] == "rechazado":
                return "ese dominio ya está rechazado"
            v["estado"] = "rechazado"
        v["quien"] = str(quien or "")[:64]
        v["cuando"] = int(time.time() if ahora is None else ahora)
        guardar(st)
    return ""


def publicada(st=None):
    """La lista que baja el Unbound (plain-list): los aprobados, uno por línea, ordenados."""
    st = st or cargar()
    ds = sorted(d for d, v in st["dominios"].items() if v["estado"] == "aprobado" and dominio_valido(d)
                and "\n" not in d)
    return "".join(d + "\n" for d in ds[:TOPE_PUBLICADOS])


def por_estado(st=None):
    """{estado: [(dominio, datos)]}, lo más reciente primero (para Ajustes)."""
    st = st or cargar()
    out = {e: [] for e in ESTADOS}
    for d, v in st["dominios"].items():
        out[v["estado"]].append((d, v))
    for e in out:
        out[e].sort(key=lambda dv: (-(dv[1].get("ultima") or 0), dv[0]))
    return out
