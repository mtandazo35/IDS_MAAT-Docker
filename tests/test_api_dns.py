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

    def pedir_con(self, datos, puntos=None, nodo="p001"):
        self.archivo.write_text(json.dumps(datos), encoding="utf-8")
        cookie = self.panel.entrar("ana")
        with patch.object(self.api, "ARCHIVO", self.archivo), \
             patch.object(self.panel.d, "_dns_ids_puntos", return_value=puntos or self.puntos):
            return json.loads(self.panel.pedir("GET", "/api/v1/dns/estado?nodo=" + nodo, cookie=cookie).texto)

    def test_datos_acumulados(self):
        t = int(time.time())
        # [ts, qps, bloqueadas, nxdomain, consultas, hits, segundos, descartadas, alto]
        datos = {"generado": t, "puntos": {"p001": {"estado": "encendido", "muestras": [[t, 2, 6, 3, 120, 60, 60, 1, 0]],
                 "tipos": {str(t - t % 3600): {"A": 100}},
                 "ultima": {"contadores": {"total.num.queries": 900, "time.up": 120}}}}}
        punto = self.pedir_con(datos)["puntos"][0]
        self.assertEqual((punto["qps"], punto["peticiones_24h"], punto["cache_pct"]), (2, 120, 50))
        self.assertEqual((punto["bloqueadas_24h"], punto["tipos"], punto["serie"][0][2]), (6, [["A", 100]], 0.1))
        self.assertEqual(punto["serie"][0][4], 50)
        self.assertEqual(punto["descartadas_24h"], 1)

    def test_formato_viejo_se_sigue_leyendo(self):
        """Conservación: hasta que el orquestador reescribe el archivo, las muestras en dict valen."""
        t = int(time.time())
        muestra = {"ts": t, "consultas": 120, "hits": 60, "qps": 2, "bloqueadas": 6,
                   "nxdomain": 3, "segundos": 60, "cache": 50, "descartadas": 1, "tipos": {"A": 100}}
        datos = {"generado": t, "puntos": {"p001": {"estado": "encendido", "muestras": [muestra],
                 "ultima": {"contadores": {"total.num.queries": 900, "time.up": 120}}}}}
        punto = self.pedir_con(datos)["puntos"][0]
        self.assertEqual((punto["qps"], punto["bloqueadas_24h"], punto["tipos"]), (2, 6, [["A", 100]]))

    def test_muestra_vieja_es_sin_datos(self):
        """Corrección: si la última muestra tiene más de 180 s, qps 0 y estado «sin-datos» (el
        orquestador dejó de leer ese DNS) y sin aviso de ataque viejo."""
        t = int(time.time()) - 400
        datos = {"generado": t, "puntos": {"p001": {"estado": "encendido", "muestras": [[t, 900, 0, 0, 54000, 0, 60, 0, 1]],
                 "ataque": {"activo": True, "desde": t, "motivo": "Consultas por segundo elevadas"},
                 "ultima": {"contadores": {"total.num.queries": 54000, "time.up": 120}}}}}
        punto = self.pedir_con(datos)["puntos"][0]
        self.assertEqual((punto["estado"], punto["qps"], punto["ataque"]["activo"]), ("sin-datos", 0, False))
        self.assertEqual(punto["qps_max_24h"], 900)

    def test_activo_null_si_no_se_sabe(self):
        """Corrección: sin respuesta del orquestador (`dns` None) `activo` es null, no false."""
        sin = [dict(p, dns=None) for p in self.puntos]
        self.assertIsNone(self.pedir_con({"puntos": {}}, sin, "_todos")["activo"])
        self.assertTrue(self.pedir_con({"puntos": {}}, None, "_todos")["activo"])
        apagados = [dict(p, dns=False) for p in self.puntos]
        self.assertIs(self.pedir_con({"puntos": {}}, apagados, "_todos")["activo"], False)

    def test_lectura_cacheada(self):
        """El archivo se lee una vez mientras no cambie (mtime, tamaño)."""
        t = int(time.time())
        datos = {"generado": t, "puntos": {}}
        self.archivo.write_text(json.dumps(datos), encoding="utf-8")
        with patch.object(self.api, "ARCHIVO", self.archivo):
            self.api._leer()
            with patch.object(Path, "read_text", side_effect=AssertionError("relee")):
                self.assertEqual(self.api._leer()["generado"], t)
            self.archivo.write_text(json.dumps(dict(datos, generado=t + 1)) + " ", encoding="utf-8")
            self.assertEqual(self.api._leer()["generado"], t + 1)
