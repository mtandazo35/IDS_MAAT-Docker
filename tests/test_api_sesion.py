"""Sesión de la API con el servidor real y usuarios de prueba."""
import http.client
import json
import unittest
from unittest.mock import patch

from fixtures.panel2._dash_p import CLAVE, PanelP


class SesionApi(unittest.TestCase):
    def setUp(self):
        self.panel = PanelP()
        self.addCleanup(self.panel.cerrar)

    def pedir(self, metodo, ruta, cuerpo, cookie=None):
        conexion = http.client.HTTPConnection("127.0.0.1", self.panel.puerto, timeout=30)
        cab = {"Content-Type": "application/json"}
        if cookie:
            cab["Cookie"] = cookie
        conexion.request(metodo, ruta, json.dumps(cuerpo), cab)
        respuesta = conexion.getresponse()
        estado, cabeceras = respuesta.status, dict(respuesta.getheaders())
        datos = json.loads(respuesta.read())
        conexion.close()
        return estado, cabeceras, datos

    def test_entrar_consultar_y_salir(self):
        estado, cab, datos = self.pedir("POST", "/api/v1/sesion", {"usuario": "ana", "clave": CLAVE})
        self.assertEqual(estado, 200)
        self.assertEqual(datos["usuario"], "ana")
        self.assertEqual(datos["rol"], "admin")
        self.assertIsInstance(datos["permisos"], list)
        self.assertEqual({p["id"] for p in datos["puntos"]}, {"p001", "p002"})
        self.assertIn("nombre", datos["empresa"])
        self.assertIn("tiene_logo", datos["empresa"])
        self.assertIn("nodo_inicial", datos)
        self.assertIn("inicio", datos)
        self.assertIn("version", datos)
        # «Usar mi IP» de IPs de confianza: la IP del cliente que ve el panel
        self.assertIn(datos["ip"], ("127.0.0.1", "::1"))
        cookie = cab["Set-Cookie"].split(";", 1)[0]
        consulta = self.panel.pedir("GET", "/api/v1/sesion", cookie=cookie)
        self.assertEqual(json.loads(consulta.texto)["usuario"], "ana")
        estado, cab, _ = self.pedir("DELETE", "/api/v1/sesion", {}, cookie)
        self.assertEqual(estado, 200)
        self.assertIn("Max-Age=0", cab["Set-Cookie"])
        self.assertEqual(self.panel.pedir("GET", "/api/v1/sesion", cookie=cookie).status, 401)

    def test_clave_incorrecta(self):
        with patch.object(self.panel.d.time, "sleep"):
            estado, _, fallo = self.pedir("POST", "/api/v1/sesion", {"usuario": "ana", "clave": "incorrecta"})
            self.assertEqual(estado, 401)
            with patch.object(self.panel.d, "login_reservar", return_value=60):
                estado, _, bloqueo = self.pedir("POST", "/api/v1/sesion", {"usuario": "ana", "clave": CLAVE})
        self.assertEqual(estado, 401)
        self.assertEqual(fallo["mensaje"], "Usuario o contraseña incorrectos")
        self.assertEqual(bloqueo["mensaje"], fallo["mensaje"])

    def test_cookie_identica_a_login(self):
        with patch.object(self.panel.d.secrets, "token_urlsafe", return_value="token-de-prueba"):
            vieja = self.panel.pedir("POST", "/login", {"usuario": "ana", "clave": CLAVE})
            estado, cab, _ = self.pedir("POST", "/api/v1/sesion", {"usuario": "ana", "clave": CLAVE})
        self.assertEqual(estado, 200)
        self.assertEqual(cab["Set-Cookie"], vieja.cab("Set-Cookie"))

    def test_logo_y_foto(self):
        cookie = self.panel.entrar("ana")
        with patch.object(self.panel.d, "cargar_empresa", return_value={"nombre": "Ejemplo", "logo": "data:image/png;base64,YWJj"}), \
             patch.object(self.panel.d, "foto_de", return_value=("image/png", b"def")):
            logo = self.panel.pedir("GET", "/api/v1/empresa/logo", cookie=cookie)
            foto = self.panel.pedir("GET", "/api/v1/yo/foto", cookie=cookie)
        self.assertEqual((logo.status, logo.cab("Content-Type"), logo.texto), (200, "image/png", "abc"))
        self.assertEqual((foto.status, foto.cab("Content-Type"), foto.texto), (200, "image/png", "def"))
