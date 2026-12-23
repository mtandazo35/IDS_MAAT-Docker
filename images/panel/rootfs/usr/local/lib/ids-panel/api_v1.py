"""Respuestas públicas de la API de la fase 1."""


def resolver(ruta, version):
    if ruta == "/api/v1/salud":
        return 200, {"ok": True, "version": version, "api": 1}
    if ruta == "/api/v1/version":
        return 200, {"api": 1, "api_min": 1, "version": version}
    return 404, {"ok": False, "codigo": "NO_EXISTE"}
