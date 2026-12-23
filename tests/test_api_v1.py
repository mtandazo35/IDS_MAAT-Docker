"""La API pública responde sin sesión y sin caché."""

import json
import unittest

from fixtures.panel2._dash_p import PanelP


class ApiV1(unittest.TestCase):
    def setUp(self):
        self.panel = PanelP()
        self.addCleanup(self.panel.cerrar)
        from idspanel import VERSION
        self.version = VERSION

    def comprobar(self, ruta, estado, esperado):
        respuesta = self.panel.pedir("GET", ruta)
        self.assertEqual(respuesta.status, estado)
        self.assertEqual(json.loads(respuesta.texto), esperado)
        self.assertEqual(respuesta.cab("Content-Type"), "application/json; charset=utf-8")
        self.assertEqual(respuesta.cab("Cache-Control"), "no-store")

    def test_salud_sin_sesion(self):
        self.comprobar("/api/v1/salud?prueba=1", 200, {"ok": True, "version": self.version, "api": 1})

    def test_version_sin_sesion(self):
        self.comprobar("/api/v1/version", 200, {"api": 1, "api_min": 1, "version": self.version})

    def test_ruta_inexistente_sin_sesion(self):
        self.comprobar("/api/v1/inexistente", 404, {"ok": False, "codigo": "NO_EXISTE"})
