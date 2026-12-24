"""Contrato HTTP y filtrado de estadísticas DNS."""
import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from fixtures.panel2._dash_p import PanelP


class ApiDns(unittest.TestCase):
    def setUp(self):
        self.panel = PanelP()
        self.addCleanup(self.panel.cerrar)
        import api_dns
        self.api = api_dns
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.archivo = Path(self.dir.name) / "dns.json"
        self.puntos = [{"pid": "p001", "nombre": "Ejemplo 1", "sensor": "100.64.1.1", "dns": True},
                       {"pid": "p002", "nombre": "Ejemplo 2", "sensor": "100.64.2.1", "dns": True}]

    def test_autorizacion(self):
        ruta = "/api/v1/dns/estado"
        self.assertEqual(self.panel.pedir("GET", ruta).status, 401)
        cookie = self.panel.entrar("ana")
        with patch.object(self.panel.d.H, "_puede", return_value=False):
            self.assertEqual(self.panel.pedir("GET", ruta, cookie=cookie).status, 403)

    def test_filtro_y_sin_datos(self):
        cookie = self.panel.entrar("ana")
        with patch.object(self.api, "ARCHIVO", self.archivo), \
             patch.object(self.panel.d, "_dns_ids_puntos", return_value=self.puntos), \
             patch.object(self.panel.d.nodos, "puede_ver", side_effect=lambda p: p == "p001"):
            respuesta = self.panel.pedir("GET", "/api/v1/dns/estado?nodo=_todos", cookie=cookie)
            self.assertEqual(respuesta.status, 200)
            puntos = json.loads(respuesta.texto)["puntos"]
            self.assertEqual([(p["pid"], p["estado"]) for p in puntos], [("p001", "sin-datos")])
            respuesta = self.panel.pedir("GET", "/api/v1/dns/estado?nodo=p001", cookie=cookie)
            self.assertEqual(json.loads(respuesta.texto)["puntos"][0]["ip"], "100.64.1.1")

    def test_datos_acumulados(self):
        cookie = self.panel.entrar("ana")
        t = int(time.time())
        muestra = {"ts": t, "consultas": 120, "hits": 60, "qps": 2, "bloqueadas": 6,
                   "nxdomain": 3, "segundos": 60, "cache": 50, "descartadas": 1, "tipos": {"A": 100}}
        datos = {"generado": t, "puntos": {"p001": {"estado": "encendido", "muestras": [muestra],
                 "ultima": {"contadores": {"total.num.queries": 900, "time.up": 120}}}}}
        self.archivo.write_text(json.dumps(datos), encoding="utf-8")
        with patch.object(self.api, "ARCHIVO", self.archivo), \
             patch.object(self.panel.d, "_dns_ids_puntos", return_value=self.puntos):
            respuesta = self.panel.pedir("GET", "/api/v1/dns/estado?nodo=p001", cookie=cookie)
        punto = json.loads(respuesta.texto)["puntos"][0]
        self.assertEqual((punto["qps"], punto["peticiones_24h"], punto["cache_pct"]), (2, 120, 50))
        self.assertEqual((punto["bloqueadas_24h"], punto["tipos"], punto["serie"][0][2]), (6, [["A", 100]], 0.1))
