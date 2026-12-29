"""Despacho y contrato común de la API."""
import importlib
import json
import pkgutil
import re
import sys
import traceback
from pathlib import Path
from typing import Callable, NamedTuple
from urllib.parse import parse_qs, unquote, urlsplit


class Ruta(NamedTuple):
    metodo: str
    patron: str
    permiso: str
    funcion: Callable


class Binario(NamedTuple):
    estado: int
    datos: bytes
    tipo: str
    descarga: str | None = None


class ErrorApi(Exception):
    def __init__(self, estado, codigo, mensaje, campos=None):
        super().__init__(mensaje)
        self.estado, self.codigo, self.mensaje, self.campos = estado, codigo, mensaje, campos


class Peticion:
    def __init__(self, h, metodo, ruta, params, query, cuerpo, sesion, nodo):
        self.h, self.d = h, sys.modules[type(h).__module__]
        self.metodo, self.ruta, self.params = metodo, ruta, params
        self.query, self.cuerpo, self.sesion, self.nodo = query, cuerpo, sesion, nodo

    def q(self, nombre, defecto=None):
        return (self.query.get(nombre) or [defecto])[0]


def resolver(ruta, version):
    if ruta == "/api/v1/salud":
        return 200, {"ok": True, "version": version, "api": 1}
    if ruta == "/api/v1/version":
        return 200, {"api": 1, "api_min": 1, "version": version}
    return 404, {"ok": False, "codigo": "NO_EXISTE"}


def rutas():
    resultado = []
    for modulo in sorted(pkgutil.iter_modules([str(Path(__file__).parent)]), key=lambda m: m.name):
        if modulo.name.startswith("api_") and modulo.name != "api_v1":
            resultado.extend(importlib.import_module(modulo.name).RUTAS)
    return resultado


def _casar(patron, ruta):
    partes = patron.split("/")
    expresion = "/".join("(?P<%s>[^/]+)" % p[1:-1] if p.startswith("{") and p.endswith("}")
                         else re.escape(p) for p in partes)
    m = re.fullmatch(expresion, ruta)
    return {k: unquote(v) for k, v in m.groupdict().items()} if m else None


def _respuesta(h, estado, objeto):
    datos = json.dumps(objeto, ensure_ascii=False).encode("utf-8")
    h.send_response(estado)
    h.send_header("Content-Type", "application/json; charset=utf-8")
    h.send_header("Cache-Control", "no-store")
    h.send_header("Content-Length", str(len(datos)))
    cookie = getattr(h, "_api_cookie", None)
    if cookie:
        h.send_header("Set-Cookie", cookie)
        del h._api_cookie
    h.end_headers()
    h.wfile.write(datos)


def _contexto(h, d, sesion, query):
    n = d.nodos
    try:
        return h._ctx_desde_sesion(sesion, query.get("nodo", [None])[0], guardar=False)
    except n.NodoInvalido:
        raise ErrorApi(400, "NODO_INVALIDO", "El identificador de punto no es válido.")
    except n.NodoInexistente:
        raise ErrorApi(404, "NO_EXISTE", "El punto no existe.")


def atender(h, metodo):
    d = sys.modules[type(h).__module__]
    url = urlsplit(h.path)
    ruta = url.path
    try:
        if ruta in ("/api/v1/salud", "/api/v1/version"):
            if metodo != "GET":
                raise ErrorApi(405, "METODO", "Método no permitido.")
            from idspanel import VERSION
            return _respuesta(h, *resolver(ruta, VERSION))
        coincidencias = [(r, _casar(r.patron, ruta)) for r in rutas()]
        coincidencias = [(r, p) for r, p in coincidencias if p is not None]
        if not coincidencias:
            if metodo in ("POST", "PUT", "PATCH", "DELETE"):
                h.close_connection = True
            return _respuesta(h, 404, {"ok": False, "codigo": "NO_EXISTE"})
        elegida = next(((r, p) for r, p in coincidencias if r.metodo == metodo), None)
        if not elegida:
            raise ErrorApi(405, "METODO", "Método no permitido.")
        r, params = elegida
        # tambien en el inicio de sesion: si no, desde cualquier IP se podian probar claves
        if not d.ip_confiable(h._client_ip()):
            raise ErrorApi(403, "IP_NO_PERMITIDA", "IP no permitida.")
        cuerpo = {}
        if metodo in ("POST", "PUT", "PATCH", "DELETE"):
            if h._motivo_origen_ajeno():
                raise ErrorApi(403, "ORIGEN", "El origen de la petición no está permitido.")
            if h.headers.get("Content-Type", "").split(";", 1)[0].strip().lower() != "application/json":
                raise ErrorApi(415, "TIPO_NO_ADMITIDO", "Se requiere contenido JSON.")
            try:
                tam = int(h.headers.get("Content-Length", "0"))
                if tam < 0 or tam > (16384 if ruta == "/api/v1/sesion" and metodo == "POST" else 1048576):
                    raise ValueError()
                cuerpo = json.loads(h.rfile.read(tam).decode("utf-8"))
                if not isinstance(cuerpo, dict):
                    raise ValueError()
            except (ValueError, UnicodeDecodeError):
                raise ErrorApi(400, "PETICION_INVALIDA", "El cuerpo JSON no es válido.")
        sesion = {} if r.permiso == "publico" else h._sesion()
        if r.permiso != "publico" and not h._auth_ok():
            raise ErrorApi(401, "NO_SESION", "Inicia sesión para continuar.")
        query = parse_qs(url.query, keep_blank_values=True)
        nodo = _contexto(h, d, sesion, query) if sesion else None
        if r.permiso not in ("publico", "sesion"):
            if getattr(d.CTX, "sin_puntos", False) or not (d.es_admin_ctx() if r.permiso == "admin" else h._puede(r.permiso)):
                raise ErrorApi(403, "PROHIBIDO", "No tienes permiso para esta acción.")
        resultado = r.funcion(Peticion(h, metodo, ruta, params, query, cuerpo, sesion, nodo))
        if isinstance(resultado, Binario):
            h.send_response(resultado.estado)
            h.send_header("Content-Type", resultado.tipo)
            h.send_header("Cache-Control", "no-store")
            if resultado.descarga:
                h.send_header("Content-Disposition", 'attachment; filename="%s"' % resultado.descarga.replace('"', ''))
            h.send_header("Content-Length", str(len(resultado.datos)))
            h.end_headers()
            return h.wfile.write(resultado.datos)
        return _respuesta(h, *resultado)
    except ErrorApi as ex:
        if metodo in ("POST", "PUT", "PATCH", "DELETE"):
            h.close_connection = True
        objeto = {"ok": False, "codigo": ex.codigo, "mensaje": ex.mensaje}
        if ex.campos is not None:
            objeto["campos"] = ex.campos
        return _respuesta(h, ex.estado, objeto)
    except Exception:
        traceback.print_exc()
        if h._respondido:
            h.close_connection = True
            return
        return _respuesta(h, 500, {"ok": False, "codigo": "INTERNO", "mensaje": "Error interno."})
