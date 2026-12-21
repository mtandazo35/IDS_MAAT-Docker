"""Nodos del panel: dónde vive cada dato y qué nodo se está mirando.

Un nodo es un punto del orquestador (un MikroTik con su VPN y su Suricata), con id `p001`..`p999`.
El panel heredado de suricata-ids-lab ya sabía de varios MikroTik ("multi-nodo"): cada CPE se
identifica con `pid|ip`, así que dos nodos con la misma IP privada no se mezclan nunca.

Lo comparten dashboard.py y html_report.py: los dos leen y escriben los mismos ficheros.

- Eventos de un nodo (solo lectura, los escribe su Suricata): `DATOS/<pid>/eve.json*`, `dns.json*`.
- Salidas por nodo (report-*.html, cuarentena.json, métricas, historial...): `PANEL/nodos/<pid>/`.
  La vista acumulada ("Todos los nodos") tiene las suyas en `PANEL/nodos/_todos/`.
- Configuración y registros globales: `PANEL/conf`, `PANEL/estado`, `PANEL/log`, `PANEL/feeds`...

El nodo que se está mirando va en un contexto por hilo: el servidor lo pone en cada petición
(`?nodo=` o la sesión) y los hilos de fondo con `contexto(pid)` al recorrer los nodos.

Alcance (el dueño, 2026-10-22: «cada usuario ve sus nodos, como un panel independiente»): el
servidor pone en cada petición los puntos que ve su usuario (`poner_alcance`). Para un usuario
limitado, un punto ajeno NO EXISTE: `puntos()`, `pids()`, `existe()`, `exigir_pid()` y las rutas
por punto lo dejan fuera (404), y la vista «Todos» tampoco se puede pedir, porque sus ficheros
(`nodos/_todos/`) ya vienen mezclados con todos los puntos. Los hilos de fondo no tienen alcance
y ven todos los puntos.

Reglas (CONTRATO-F2 §3.1): «Todos» solo se mira si se pide expresamente (`TODOS`); un nodo mal
formado o que no existe es un error, NUNCA se amplía a «Todos». Sin contexto puesto no hay nodo:
`nodo_actual()` falla en vez de suponer uno. El contexto solo decide qué se MIRA; el destino de una
acción sale de la propia operación (`pid|ip` o el pid del formulario), validado con `exigir_pid()`.
"""

import contextlib
import glob
import hashlib
import json
import os
import re
import threading

PANEL = os.environ.get("IDS_PANEL_DIR", "/srv/ids/panel")
DATOS = os.environ.get("IDS_DATOS", "/srv/ids/datos")
RUN = os.environ.get("IDS_RUN", "/srv/ids/run")
SHARE = os.environ.get("IDS_SHARE", "/usr/local/share/ids-panel")

TODOS = "_todos"
RE_PID = re.compile(r"\Ap[0-9]{3}\Z")   # ni "p001" con salto de linea final ni digitos no ASCII
TZSP_PUERTO = 37008


def ruta(*partes):
    """Ruta dentro del directorio del panel (el único sitio donde el panel escribe)."""
    return os.path.join(PANEL, *partes)


CONF = ruta("conf")            # configuración (0600: lleva claves)
ESTADO = ruta("estado")        # registros JSON del panel
LOG = ruta("log")              # bitácoras de texto
FEEDS = ruta("feeds")          # feeds de reputación que baja el panel
GEO = ruta("geo")              # base GeoIP renovada por el panel (manda sobre la de la imagen)
CACHE = ruta("cache")          # cachés que se pueden perder (PTR/RDAP...)
RESPALDOS = ruta("respaldos")  # respaldos del firewall de los MikroTik
NODOS = ruta("nodos")          # salidas por nodo y la acumulada (_todos)
MAPA = os.path.join(SHARE, "mapa")
GEO_IMAGEN = os.path.join(SHARE, "geo")   # base GeoIP que trae la imagen (geo_base.py imagen)


def asegurar_dirs():
    for d in (CONF, ESTADO, LOG, FEEDS, GEO, CACHE, RESPALDOS, NODOS):
        try:
            os.makedirs(d, mode=0o700, exist_ok=True)
        except OSError:
            pass


# --------------------------------------------------------------------------------------------
# Puntos que publica el orquestador
# --------------------------------------------------------------------------------------------
_EST = {"marca": None, "datos": {}}
_EST_LOCK = threading.Lock()


def leer_estado():
    """`RUN/estado.json` (lo reescribe el orquestador cada 15 s). Vacío si no existe."""
    p = os.path.join(RUN, "estado.json")
    try:
        st = os.stat(p)
        marca = (st.st_mtime_ns, st.st_size)
    except OSError:
        return {}
    with _EST_LOCK:
        if marca != _EST["marca"]:
            try:
                with open(p, encoding="utf-8") as f:
                    d = json.load(f)
                _EST["datos"] = d if isinstance(d, dict) else {}
            except (OSError, ValueError):
                return _EST["datos"]
            _EST["marca"] = marca
        return _EST["datos"]


_PURG = {"marca": None, "pids": frozenset()}


def purgados():
    """pids que el panel ya dio de baja y purgo (ESTADO/bajas-purgadas.json, lo escribe el
    apartado Puntos). Los pid no se reutilizan."""
    p = os.path.join(ESTADO, "bajas-purgadas.json")
    try:
        st = os.stat(p)
        marca = (st.st_mtime_ns, st.st_size)
    except OSError:
        return frozenset()
    with _EST_LOCK:
        if marca != _PURG["marca"]:
            try:
                with open(p, encoding="utf-8") as f:
                    d = json.load(f)
                _PURG["pids"] = frozenset(k for k in d if RE_PID.match(k)) if isinstance(d, dict) else frozenset()
            except (OSError, ValueError):
                return _PURG["pids"]
            _PURG["marca"] = marca
        return _PURG["pids"]


def puntos():
    """Puntos existentes, ordenados por pid: [{pid, nombre, n, estado, deseado, redes,
    api_puerto, sensor, tzsp_puerto, ...}]. Lo que falte en estado.json va vacío. Un punto que
    el panel ya dio de baja no sale aunque estado.json aun lo liste unos segundos. En una
    petición de un usuario limitado, solo los suyos (alcance)."""
    ps = leer_estado().get("puntos") or {}
    fuera = purgados()
    a = alcance()
    salida = []
    for pid in sorted(ps):
        if not RE_PID.match(pid) or not isinstance(ps[pid], dict) or pid in fuera:
            continue
        if a is not None and pid not in a:
            continue
        d = dict(ps[pid])
        d["pid"] = pid
        d.setdefault("nombre", pid)
        d.setdefault("redes", [])
        d.setdefault("tzsp_puerto", TZSP_PUERTO)
        salida.append(d)
    return salida


def pids():
    return [p["pid"] for p in puntos()]


def punto(pid):
    for p in puntos():
        if p["pid"] == pid:
            return p
    return None


def pid_valido(pid):
    """Solo el FORMATO (p001..p999). Que exista lo dice `existe()`."""
    return isinstance(pid, str) and bool(RE_PID.match(pid))


def existe(pid):
    return pid_valido(pid) and pid in pids()


class NodoInvalido(ValueError):
    """Identificador de nodo mal formado: la petición se rechaza (400)."""


class NodoInexistente(LookupError):
    """Formato correcto pero ese punto no existe (o ya se dio de baja): 404."""


class SinContexto(RuntimeError):
    """Se pidió el nodo del hilo sin haberlo puesto: error de programación."""


def exigir_pid(pid):
    """Destino de una acción: un pid con formato válido y que existe. Nunca TODOS."""
    if not pid_valido(pid):
        raise NodoInvalido(pid)
    if pid not in pids():
        raise NodoInexistente(pid)
    return pid


def validar_nodo(nodo):
    """Lo que se puede MIRAR: TODOS (pedido expresamente) o un pid existente. Un usuario
    limitado no puede mirar TODOS: sus ficheros mezclan los puntos de todos (NodoInexistente)."""
    if nodo == TODOS:
        if not todos_visible():
            raise NodoInexistente(TODOS)
        return TODOS
    return exigir_pid(nodo)


def nombre(pid):
    if pid == TODOS:
        # un usuario limitado mira el acumulado de SUS puntos (bloque C), no «Todos los nodos»
        return "Todos mis puntos" if limitado() else "Todos los puntos"
    p = punto(pid)
    return (p or {}).get("nombre") or pid


# --------------------------------------------------------------------------------------------
# Contexto: qué nodo se mira
# --------------------------------------------------------------------------------------------
_CTX = threading.local()


def nodo_actual():
    """pid del nodo que se mira, o TODOS. Sin contexto puesto es un error (SinContexto)."""
    n = getattr(_CTX, "nodo", None)
    if n is None:
        raise SinContexto("no hay nodo en el contexto de este hilo")
    return n


def hay_nodo():
    return getattr(_CTX, "nodo", None) is not None


def poner_nodo(nodo):
    """Fija el nodo del hilo tras validarlo (NodoInvalido / NodoInexistente si no vale)."""
    _CTX.nodo = validar_nodo(nodo)
    return _CTX.nodo


def quitar_nodo():
    _CTX.nodo = None


@contextlib.contextmanager
def contexto(nodo):
    """Pone el nodo durante el bloque y deja el anterior al salir, también con excepción."""
    previo = getattr(_CTX, "nodo", None)
    try:
        poner_nodo(nodo)
        yield _CTX.nodo
    finally:
        _CTX.nodo = previo


def es_todos(nodo=None):
    return (nodo if nodo is not None else nodo_actual()) == TODOS


# --------------------------------------------------------------------------------------------
# Alcance: qué puntos ve el usuario de la petición
# --------------------------------------------------------------------------------------------
def poner_alcance(pids_usuario=None):
    """None = sin límite (admin, usuario sin lista, hilo de fondo). Si no, los pids que ve el
    usuario; una lista vacía no ve ninguno (nunca se amplía a todos)."""
    _CTX.alcance = None if pids_usuario is None else frozenset(
        p for p in pids_usuario if pid_valido(p))
    return _CTX.alcance


def quitar_alcance():
    _CTX.alcance = None
    _CTX.sin_todos = False
    _CTX.todos_grupo = False


# «Todos mis puntos» (bloque C, 2026-10-23): para un usuario limitado con 2 o mas puntos, la vista
# «Todos» es el acumulado de SUS puntos, que el generador escribe en su propia carpeta
# (nodos/_g<huella>), nunca la de todos (nodos/_todos). El generador, con --grupo, pone el mismo
# alcance y este modo, asi escribe y lee en la misma carpeta que mira el usuario.
GRUPO_MIN = 2
RE_GRUPO = re.compile(r"\A_g[0-9a-f]{12}\Z")


def grupo_id(pids_grupo):
    """Carpeta del acumulado de esos puntos: _g + 12 hex de la huella de la lista ordenada."""
    clave = ",".join(sorted(set(pids_grupo)))
    return "_g" + hashlib.sha256(clave.encode("utf-8")).hexdigest()[:12]


def poner_todos_grupo(valor=True):
    """En esta peticion (o en el generador con --grupo), «Todos» de un limitado es su grupo."""
    _CTX.todos_grupo = bool(valor)


def grupo_actual():
    """El id del grupo de la vista «Todos» de un limitado (sus puntos existentes), o None si no
    tiene grupo: sin modo grupo, sin limite, o menos de GRUPO_MIN puntos."""
    if not limitado() or not getattr(_CTX, "todos_grupo", False):
        return None
    ps = pids()
    return grupo_id(ps) if len(ps) >= GRUPO_MIN else None


def poner_sin_todos(valor=True):
    """El usuario de la peticion no tiene el permiso de la vista «Todos» (permisos.py,
    resumen.todos): como a un limitado, «Todos» no existe para el aunque vea todos los puntos."""
    _CTX.sin_todos = bool(valor)


def todos_visible():
    """La vista «Todos» se puede mirar en esta peticion: con su permiso y, si el usuario esta
    limitado, solo como el acumulado de sus puntos (grupo_actual; bloque C)."""
    if getattr(_CTX, "sin_todos", False):
        return False
    return not limitado() or grupo_actual() is not None


def alcance():
    """frozenset de los pids que ve el usuario de la petición, o None si no tiene límite."""
    return getattr(_CTX, "alcance", None)


def limitado():
    return alcance() is not None


def puede_ver(pid):
    a = alcance()
    return a is None or pid in a


@contextlib.contextmanager
def sin_alcance():
    """Quita el alcance durante el bloque y deja el anterior al salir, también con excepción.
    Para el código de una petición que ESCRIBE o poda datos de todos los puntos (routers.json,
    threshold...): con el alcance de un limitado, `pids()` solo trae los suyos y se borraría lo
    de los demás. Nunca para enseñar nada."""
    previo = getattr(_CTX, "alcance", None)
    _CTX.alcance = None
    try:
        yield
    finally:
        _CTX.alcance = previo


def pids_todos():
    """Todos los puntos existentes, sin alcance: solo para decidir qué se conserva al escribir."""
    with sin_alcance():
        return pids()


def nodos_de(nodo=None):
    """Los pids que abarca un nodo: él mismo (si existe), o todos en la vista acumulada."""
    nodo = validar_nodo(nodo if nodo is not None else nodo_actual())
    return pids() if nodo == TODOS else [nodo]


# --------------------------------------------------------------------------------------------
# Rutas por nodo
# --------------------------------------------------------------------------------------------
def _pid_ruta(pid):
    if not pid_valido(pid):                        # nunca una ruta con un id sin validar
        raise NodoInvalido(pid)
    if not puede_ver(pid):                         # ni una ruta a los datos de un punto ajeno
        raise NodoInexistente(pid)
    return pid


def dir_eventos(pid):
    """Directorio de eventos de un punto (solo lectura)."""
    return os.path.join(DATOS, _pid_ruta(pid))


def eve_vivo(pid):
    return os.path.join(DATOS, _pid_ruta(pid), "eve.json")


def ficheros_eventos(nodo=None, patrones=("eve.json*", "dns.json*")):
    """[(pid, ruta)] de los ficheros de eventos del nodo (o de todos), vivos y rotados."""
    salida = []
    for pid in nodos_de(nodo):
        vistos = set()
        for pat in patrones:
            for f in glob.glob(os.path.join(DATOS, pid, pat)):
                if f not in vistos:
                    vistos.add(f)
                    salida.append((pid, f))
    return salida


def dir_salida(nodo=None, crear=True):
    """Salidas del nodo (o de la vista acumulada): report-*.html, cuarentena.json..."""
    nodo = nodo if nodo is not None else nodo_actual()
    carpeta = nodo
    if nodo == TODOS:
        if not todos_visible():                    # «Todos» mezcla los puntos de todos
            raise NodoInexistente(TODOS)
        carpeta = grupo_actual() or TODOS          # un limitado: el acumulado de SUS puntos
    else:
        _pid_ruta(nodo)                            # formato y alcance
    d = os.path.join(NODOS, carpeta)
    # solo se crea para la vista acumulada o un punto que existe: una tarea de fondo tardia no
    # resucita nodos/<pid> de un punto dado de baja (auditoria A-09)
    if crear and (nodo == TODOS or nodo in pids()):
        try:
            os.makedirs(d, mode=0o700, exist_ok=True)
        except OSError:
            pass
    return d


def salida(nombre_fichero, nodo=None):
    return os.path.join(dir_salida(nodo), nombre_fichero)


def api_sock(pid):
    """Relé del API-SSL del MikroTik de ese punto (socat en su contenedor vpn)."""
    return os.path.join(RUN, exigir_pid(pid), "api.sock")


def api_sock_claro(pid):
    """Relé fijo a la API normal (8728, sin SSL) del MikroTik de ese punto (socat en su contenedor
    vpn). Solo para entrar una vez y ponerle el certificado a la API-SSL; las imágenes vpn de antes
    no lo tienen."""
    return os.path.join(RUN, exigir_pid(pid), "api-claro.sock")


def tzsp_json(pid):
    return os.path.join(RUN, _pid_ruta(pid), "tzsp.json")


def clave(pid, ip):
    """Identidad de un CPE: SIEMPRE `pid|ip`, aunque haya un solo punto."""
    if not pid_valido(pid):
        raise NodoInvalido(pid)
    return "%s|%s" % (pid, ip)
