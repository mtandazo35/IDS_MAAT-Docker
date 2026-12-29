"""Sesión y datos de la barra de la API."""
import base64
import re

from api_v1 import Binario, ErrorApi, Ruta, _contexto


def _suscripcion(d, sesion):
    """Aviso de la suscripción para quien puede renovarla; None si no hay nada que avisar."""
    import suscripcion
    if "ajustes.actualizar" not in (sesion.get("permisos") or ()):
        return None
    e = suscripcion.estado()
    if e["estado"] in ("no-aplica", "activa"):
        return None
    return {k: e[k] for k in ("estado", "dias", "vence") if k in e}


def datos_sesion(pet):
    d, s = pet.d, pet.sesion
    usuario = d.buscar_usuario(s.get("user")) or {}
    empresa = d.cargar_empresa()
    puntos = [{"id": pid, "nombre": d.nodos.nombre(pid)} for pid in d.nodos.pids()]
    return {"usuario": s.get("user"), "nombre": usuario.get("nombre") or s.get("user"),
            "rol": s.get("role"), "permisos": sorted(s.get("permisos") or ()),
            "puntos": puntos, "puede_todos": d.nodos.todos_visible(), "nodo_inicial": pet.nodo,
            "sin_puntos": bool(d.CTX.sin_puntos), "inicio": d.inicio_permitido(),
            "empresa": {"nombre": empresa["nombre"], "tiene_logo": bool(empresa["logo"])},
            "version": d.version_panel(), "suscripcion": _suscripcion(d, s),
            # la IP desde la que entra (la misma que usa ip_confiable): «Usar mi IP» en IPs de confianza
            "ip": pet.h._client_ip()}


def entrar(pet):
    d, h = pet.d, pet.h
    u, clave = pet.cuerpo.get("usuario", ""), pet.cuerpo.get("clave", "")
    if not isinstance(u, str) or not isinstance(clave, str):
        raise ErrorApi(400, "PETICION_INVALIDA", "Usuario y clave deben ser texto.")
    token, cookie, _espera = h._login_compartido(u, clave)
    if not token:
        raise ErrorApi(401, "NO_SESION", "Usuario o contraseña incorrectos")
    h._api_cookie = cookie
    pet.sesion = d.sesion_de(token)
    pet.nodo = _contexto(h, d, pet.sesion, {})
    return 200, datos_sesion(pet)


def consultar(pet):
    return 200, datos_sesion(pet)


def salir(pet):
    sid = pet.h._sid()
    if sid:
        pet.d.sesion_cerrar(sid)
    pet.h._api_cookie = "sid=; Path=/; Max-Age=0"
    return 200, {"ok": True}


def logo(pet):
    valor = pet.d.cargar_empresa()["logo"] or ""
    m = re.fullmatch(r"data:(image/(?:png|jpeg|jpg|gif|webp));base64,(.+)", valor, re.S)
    if not m:
        raise ErrorApi(404, "NO_EXISTE", "No hay logo de empresa.")
    return Binario(200, base64.b64decode(m.group(2)), m.group(1))


def foto(pet):
    valor = pet.d.foto_de(pet.sesion.get("user"))
    if not valor:
        raise ErrorApi(404, "NO_EXISTE", "No hay foto de usuario.")
    return Binario(200, valor[1], valor[0])


def operacion(pet):
    estado, datos = pet.d.puntos_web.json_op(pet.h, pet.params["op_id"], datos=True)
    if estado == 404:
        raise ErrorApi(404, "NO_EXISTE", datos["error"])
    return estado, datos


RUTAS = [
    Ruta("POST", "/api/v1/sesion", "publico", entrar),
    Ruta("GET", "/api/v1/sesion", "sesion", consultar),
    Ruta("DELETE", "/api/v1/sesion", "sesion", salir),
    Ruta("GET", "/api/v1/empresa/logo", "sesion", logo),
    Ruta("GET", "/api/v1/yo/foto", "sesion", foto),
    Ruta("GET", "/api/v1/operaciones/{op_id}", "puntos.ver", operacion),
]
