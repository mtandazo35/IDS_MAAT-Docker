"""Ajustes → IA: la lista de modelos se prueba y solo ofrece los que responden (el user, 2026-12-27).

Tipo: corrección. La lista ofrecía modelos que la cuenta no puede usar (bloqueados en el proyecto
de Groq, OpenCode sin saldo). Ahora, al pedirla el selector, cada modelo se prueba con una llamada
de chat; un límite o la red caída no lo ocultan. Red simulada: claves falsas, nada sale a internet.
"""
import http.client
import json
import os
import sys
import time
import unittest
from unittest import mock

AQUI = os.path.dirname(os.path.abspath(__file__))
if AQUI not in sys.path:
    sys.path.insert(0, AQUI)

import test_ia_modelos_compatibles as base  # noqa: E402

RUTA = "/api/v1/ajustes/ia/opencode/modelos"
SOLO_APP = ("Free usage limit reached. Free models work in OpenCode (https://opencode.ai); "
            "subscribe to OpenCode Go to keep going")


def catalogo(*ids):
    return {"data": [base.m_opencode(i, ["chat-completions"], base=base.SALDO) for i in ids]}


class ModelosProbados(unittest.TestCase):
    def setUp(self):
        self.panel = base.PanelP()
        self.addCleanup(self.panel.cerrar)
        self.cookie = self.panel.entrar("ana")
        self.d = self.panel.d
        self.chats = []

    def pedir(self, cuerpo):
        c = http.client.HTTPConnection("127.0.0.1", self.panel.puerto, timeout=30)
        c.request("POST", RUTA, json.dumps(cuerpo), {"Content-Type": "application/json", "Cookie": self.cookie})
        r = c.getresponse()
        estado, datos = r.status, json.loads(r.read())
        c.close()
        self.assertEqual(estado, 200, datos)
        return datos

    def red(self, modelos, fallos):
        """`fallos`: {modelo: (código, mensaje)}; los demás contestan bien."""
        def abrir(req, timeout=None):
            if req.full_url.endswith("/chat/completions"):
                mid = json.loads(req.data)["model"]
                self.chats.append(mid)
                if mid in fallos:
                    raise base.error_http(req.full_url, *fallos[mid])
                return base.respuesta(base.CHAT_OK)
            return base.respuesta(catalogo(*modelos))
        return mock.patch.object(self.d.urllib.request, "urlopen", side_effect=abrir)

    def test_oculta_lo_que_falla_y_conserva_lo_dudoso(self):
        fallos = {"sin-saldo": (402, "billed from your balance"), "solo-app": (429, SOLO_APP),
                  "bloqueado": (403, "The model is blocked at the project level"),
                  "con-limite": (429, "Rate limit reached"), "caido": (503, "")}
        with self.red(["bueno"] + list(fallos), fallos):
            datos = self.pedir({"clave": "clave-oc", "probar": True})
        self.assertEqual(sorted(m["id"] for m in datos["modelos"]), ["bueno", "caido", "con-limite"])
        self.assertEqual(sorted(m["id"] for m in datos["modelos"] if m.get("sin_comprobar")),
                         ["caido", "con-limite"])
        self.assertEqual(datos["ocultos"], 3)
        for trozo in ("1 modelo responde", "3 ocultos", "sin saldo", "gratis solo dentro", "2 sin comprobar"):
            self.assertIn(trozo, datos["prueba"])
        self.assertIsNone(self.d.ia_dominios.averia("opencode"))       # probar no saca del reparto
        self.assertEqual(self.d._ia_estado().get("gastadas_opencode", 0), 0)

    def test_ninguno_responde(self):
        with self.red(["a", "b"], {"a": (402, "balance"), "b": (402, "balance")}):
            datos = self.pedir({"clave": "clave-oc", "probar": True})
        self.assertEqual((datos["ok"], datos["modelos"]), (False, []))
        self.assertIn("sin saldo", datos["msg"])

    def test_cache_y_cambio_de_clave(self):
        fallos = {"con-limite": (429, "Rate limit reached"), "malo": (404, "not found")}
        with self.red(["bueno", "malo", "con-limite"], fallos):
            self.pedir({"clave": "clave-oc", "probar": True})
            del self.chats[:]
            self.pedir({"clave": "clave-oc", "probar": True})
            self.assertEqual(self.chats, ["con-limite"])               # «sin comprobar» no se guarda
            del self.chats[:]
            self.pedir({"clave": "otra-clave", "probar": True})
            self.assertEqual(sorted(self.chats), ["bueno", "con-limite", "malo"])
        with open(self.d.IA_PRUEBAS, encoding="utf-8") as f:
            self.assertNotIn("clave-oc", f.read())

    def test_un_fallo_caduca_antes_que_un_exito(self):
        with self.red(["bueno", "malo"], {"malo": (404, "not found")}):
            self.pedir({"clave": "clave-oc", "probar": True})
            del self.chats[:]
            despues = time.time() + self.d.IA_PRUEBA_TTL_FALLO + 5
            with mock.patch.object(self.d.time, "time", return_value=despues):
                self.d.ia_modelos_probados("opencode", "", "clave-oc")
        self.assertEqual(self.chats, ["malo"])

    def test_sin_plazo_quedan_sin_comprobar(self):
        with self.red(["a", "b"], {}), mock.patch.object(self.d, "IA_PRUEBA_PLAZO", 0):
            datos = self.pedir({"clave": "clave-oc", "probar": True})
        self.assertEqual([m.get("sin_comprobar") for m in datos["modelos"]], [True, True])
        self.assertEqual(self.chats, [])

    def test_lista_grande_no_se_prueba(self):
        ids = ["m%02d" % i for i in range(self.d.IA_PRUEBA_MAX + 1)]
        with self.red(ids, {}):
            datos = self.pedir({"clave": "clave-oc", "probar": True})
        self.assertEqual((len(datos["modelos"]), self.chats), (len(ids), []))
        self.assertIn("no se prueban", datos["prueba"])

    def test_sin_pedirlo_no_se_prueba(self):
        with self.red(["a"], {"a": (402, "balance")}):
            datos = self.pedir({"clave": "clave-oc"})
        self.assertEqual(([m["id"] for m in datos["modelos"]], self.chats), (["a"], []))


if __name__ == "__main__":
    unittest.main()
