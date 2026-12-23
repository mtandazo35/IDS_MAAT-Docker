"""Comprobaciones del despacho de la API sobre el panel de pruebas."""
import json
import http.client
import re
import unittest

from fixtures.panel2._dash_p import PanelP


class RutasApi(unittest.TestCase):
    def setUp(self):
        self.panel = PanelP()
        self.addCleanup(self.panel.cerrar)

    def test_permisos_de_la_tabla(self):
        import api_v1
        import permisos
        validos = set(permisos.TODOS) | {"sesion", "admin", "publico"}
        for ruta in api_v1.rutas():
            with self.subTest(ruta=ruta.patron, metodo=ruta.metodo):
                self.assertIn(ruta.permiso, validos)

    def test_sesion_requerida(self):
        import api_v1
        for ruta in api_v1.rutas():
            if ruta.permiso == "publico":
                continue
            path = ruta.patron.replace("{op_id}", "ejemplo")
            path = re.sub(r"\{[^}]+\}", "ejemplo", path)
            cab = {"Content-Type": "application/json"}
            c = http.client.HTTPConnection("127.0.0.1", self.panel.puerto, timeout=30)
            c.request(ruta.metodo, path, "{}" if ruta.metodo != "GET" else None, cab)
            r = c.getresponse()
            with self.subTest(ruta=ruta.patron, metodo=ruta.metodo):
                self.assertEqual(r.status, 401)
                self.assertEqual(json.loads(r.read())["codigo"], "NO_SESION")
            c.close()

    def test_metodo_no_admitido(self):
        r = self.panel.pedir("GET", "/api/v1/operaciones/ejemplo")
        self.assertEqual(r.status, 401)
        r = self.panel.pedir("POST", "/api/v1/operaciones/ejemplo")
        self.assertEqual(r.status, 405)

    def test_cuerpo_no_json(self):
        r = self.panel.pedir("POST", "/api/v1/sesion", {"usuario": "ejemplo"})
        self.assertEqual(r.status, 415)

    def test_origen_ajeno(self):
        c = http.client.HTTPConnection("127.0.0.1", self.panel.puerto, timeout=30)
        c.request("POST", "/api/v1/sesion", "{}", {"Content-Type": "application/json", "Origin": "https://example.com"})
        r = c.getresponse()
        self.assertEqual(r.status, 403)
        self.assertEqual(json.loads(r.read())["codigo"], "ORIGEN")
        c.close()

    def test_sin_permiso_y_ruta_inexistente(self):
        cookie = self.panel.entrar("luis")
        r = self.panel.pedir("GET", "/api/v1/operaciones/ejemplo", cookie=cookie)
        self.assertEqual(r.status, 403)
        self.assertEqual(json.loads(r.texto)["codigo"], "PROHIBIDO")
        r = self.panel.pedir("GET", "/api/v1/no-existe", cookie=cookie)
        self.assertEqual(r.status, 404)
        self.assertEqual(json.loads(r.texto)["codigo"], "NO_EXISTE")

    def test_nodo_ajeno_invalido_y_sin_guardar(self):
        d = self.panel.d
        usuarios = d.cargar_usuarios()
        next(u for u in usuarios if u["user"] == "olga")["puntos"] = ["p001"]
        d.guardar_usuarios(usuarios)
        cookie = self.panel.entrar("olga")
        r = self.panel.pedir("GET", "/api/v1/sesion?nodo=p002", cookie=cookie)
        self.assertEqual(r.status, 404)
        r = self.panel.pedir("GET", "/api/v1/sesion?nodo=incorrecto", cookie=cookie)
        self.assertEqual(r.status, 400)
        self.assertEqual(json.loads(r.texto)["codigo"], "NODO_INVALIDO")
        cookie = self.panel.entrar("ana")
        token = cookie.split("=", 1)[1]
        self.panel.pedir("GET", "/?nodo=p001", cookie=cookie)
        antes = d.sesion_de(token).get("nodo")
        self.assertEqual(antes, "p001")
        r = self.panel.pedir("GET", "/api/v1/sesion?nodo=p002", cookie=cookie)
        self.assertEqual(r.status, 200)
        self.assertEqual(d.sesion_de(token).get("nodo"), antes)

    def test_usuario_sin_puntos(self):
        d = self.panel.d
        usuarios = d.cargar_usuarios()
        next(u for u in usuarios if u["user"] == "olga")["puntos"] = []
        d.guardar_usuarios(usuarios)
        cookie = self.panel.entrar("olga")
        r = self.panel.pedir("GET", "/api/v1/sesion", cookie=cookie)
        self.assertEqual(r.status, 200)
        self.assertTrue(json.loads(r.texto)["sin_puntos"])
        r = self.panel.pedir("GET", "/api/v1/operaciones/ejemplo", cookie=cookie)
        self.assertEqual(r.status, 403)
