"""Qué IA se puede usar en la edición comercial (issue #32).

Misma regla que las fuentes de inteligencia (licencias_feeds): en laboratorio no cambia nada; en comercial está
DENEGADO POR DEFECTO. Solo sale una consulta hacia un modelo aprobado en compliance/ia.json o autorizado por
root en este servidor (`ids-orq edicion comercial --autorizar ia:<servidor>:<modelo>`). La autorización va atada
al servidor y al modelo: cambiar cualquiera de los dos pide otra.

La puerta es ia_proveedores.abrir, por donde pasan todas las consultas. Este módulo no toca la red.
"""
import ipaddress
import json
import os
import urllib.parse

import licencias_feeds

ARCHIVO = "ia-licencias.json"
_AQUI = os.path.dirname(os.path.abspath(__file__))


def registro():
    """{id: ficha}. Vacío si no se puede leer (en comercial, eso lo bloquea todo)."""
    base = os.environ.get("IDS_SHARE") or os.path.join(_AQUI, "..", "..", "share", "ids-panel")
    try:
        with open(os.path.join(base, ARCHIVO), encoding="utf-8") as f:
            return {x["id"]: x for x in json.load(f)["proveedores"]}
    except (OSError, ValueError, KeyError, TypeError):
        return {}


def _servidor(url):
    try:
        return (urllib.parse.urlsplit(str(url or "")).hostname or "").lower()
    except ValueError:
        return ""


def ficha(url, reg=None):
    """La ficha que corresponde a esa dirección: por el servidor, no por el nombre que le ponga el usuario."""
    reg, host = registro() if reg is None else reg, _servidor(url)
    for x in reg.values():
        if host and host in (x.get("hosts") or ()):
            return x
    try:
        privada = ipaddress.ip_address(host).is_private
    except ValueError:
        privada = False
    return reg.get("ollama" if privada else "otro") or {}


def clave(url, modelo):
    """Con qué se autoriza ese modelo en ese servidor."""
    return "ia:%s:%s" % (_servidor(url), str(modelo or "").strip())


def permitida(url, modelo):
    """(permitida, motivo) de consultar ese modelo en la edición actual."""
    if not licencias_feeds.comercial():
        return True, ""
    if not _servidor(url) or not str(modelo or "").strip():
        return False, "no se sabe a qué modelo se pregunta"
    if clave(url, modelo) in licencias_feeds.autorizadas():
        return True, ""
    x = ficha(url)
    if x.get("estado") == "aprobado" and modelo in (x.get("modelos_aprobados") or ()):
        return True, ""
    return False, "bloqueada en la edición comercial. %s" % (x.get("motivo") or "Sin condiciones revisadas.")


def resumen(url, modelo, ident=""):
    """Lo que enseña cada ficha en Ajustes → IA. Sin URL todavía, las condiciones de la ficha `ident`."""
    x = ficha(url) if url else registro().get(ident) or {}
    ok, motivo = permitida(url, modelo) if (url and modelo) else (True, "")
    return {"edicion": licencias_feeds.edicion(), "estado": x.get("estado") or "pendiente",
            "uso_comercial": x.get("uso_comercial") or "", "entrenamiento": x.get("entrenamiento") or "",
            "conservacion": x.get("conservacion") or "", "ubicacion": x.get("ubicacion") or "",
            "condiciones": x.get("condiciones") or "", "motivo": x.get("motivo") or "",
            "revisado": x.get("revisado") or "", "permitida": ok, "bloqueo": motivo,
            "clave": "" if ok else clave(url, modelo)}
