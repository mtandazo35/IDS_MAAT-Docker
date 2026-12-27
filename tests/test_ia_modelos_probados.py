"""Ajustes → IA: la lista de modelos se prueba y solo ofrece los que responden (el user, 2026-12-27).

Tipo: corrección. La lista ofrecía modelos que la cuenta no puede usar (bloqueados en el proyecto
de Groq, OpenCode sin saldo). Ahora, al pedirla el selector, cada modelo se prueba con una llamada
como las del panel y la lista solo ofrece los que contestaron (ahora o en los últimos 7 días); el
panel lo recuerda. Red simulada: claves falsas, nada sale a internet.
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


BIEN = base.respuesta
TAREA_OK = {"choices": [{"message": {"content": json.dumps({"dominios": {
    "www.wikipedia.org": "legitimo", "cdn.jsdelivr.net": "legitimo", "paypa1-login.example.net": "malicioso"}})}}]}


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

    def red(self, modelos, fallos, contesta=TAREA_OK):
        """`fallos`: {modelo: (código, mensaje)}; los demás contestan `contesta`."""
        def abrir(req, timeout=None):
            if req.full_url.endswith("/chat/completions"):
                mid = json.loads(req.data)["model"]
                self.chats.append(mid)
                if mid in fallos:
                    raise base.error_http(req.full_url, *fallos[mid])
                return base.respuesta(contesta)
            return base.respuesta(catalogo(*modelos))
        return mock.patch.object(self.d.urllib.request, "urlopen", side_effect=abrir)

    def lista(self, **extra):
        datos = self.pedir(dict({"clave": "clave-oc", "probar": True}, **extra))
        return datos, sorted(m["id"] for m in datos["modelos"])

    def dentro_de(self, segundos):
        return mock.patch.object(self.d.time, "time", return_value=time.time() + segundos)

    def test_solo_ofrece_lo_que_ha_respondido(self):
        fallos = {"sin-saldo": (402, "billed from your balance"), "solo-app": (429, SOLO_APP),
                  "bloqueado": (403, "The model is blocked at the project level"),
                  "con-limite": (429, "Rate limit reached"), "caido": (503, "")}
        with self.red(["bueno"] + list(fallos), fallos):
            datos, ids = self.lista()
        self.assertEqual(ids, ["bueno"])                  # el que nunca respondió no sale, ni con 429
        self.assertEqual(datos["ocultos"], 5)
        for trozo in ("1 modelo responde", "5 ocultos", "sin saldo", "gratis solo dentro", "límite del proveedor"):
            self.assertIn(trozo, datos["prueba"])
        self.assertIsNone(self.d.ia_dominios.averia("opencode"))       # probar no saca del reparto
        self.assertEqual(self.d._ia_estado().get("gastadas_opencode", 0), 0)

    def test_un_ok_minimo_no_basta(self):
        with self.red(["facil"], {}, contesta=base.CHAT_OK):
            datos, ids = self.lista()
        self.assertEqual((datos["ok"], ids), (False, []))
        self.assertIn("no contesta en JSON", datos["msg"])

    def test_demasiado_lento_no_se_ofrece(self):
        with self.red(["lento"], {}), mock.patch.object(self.d, "IA_TIMEOUT", -1):
            datos, ids = self.lista()
        self.assertEqual(ids, [])
        self.assertIn("tardan más", datos["msg"])

    def test_el_que_respondio_se_mantiene_con_limite_y_cae_a_la_semana(self):
        with self.red(["a"], {}):
            self.lista()
        with self.red(["a"], {"a": (429, "Rate limit reached")}), self.dentro_de(2 * 86400):
            datos = self.d.ia_modelos_probados("opencode", "", "clave-oc")
        self.assertEqual([(m["id"], m.get("sin_comprobar")) for m in datos["modelos"]], [("a", True)])
        with self.red(["a"], {"a": (429, "Rate limit reached")}), self.dentro_de(8 * 86400):
            datos = self.d.ia_modelos_probados("opencode", "", "clave-oc")
        self.assertEqual(datos["modelos"], [])

    def test_recuerda_y_no_gasta_cupo_salvo_forzar(self):
        fallos = {"malo": (404, "not found")}
        with self.red(["bueno", "malo"], fallos):
            self.lista()
            del self.chats[:]
            self.lista()
            self.assertEqual(self.chats, [])
            self.lista(forzar=True)
            self.assertEqual(sorted(self.chats), ["bueno", "malo"])
            del self.chats[:]
            self.lista(clave="otra-clave")
            self.assertEqual(sorted(self.chats), ["bueno", "malo"])
        with open(self.d.IA_PRUEBAS, encoding="utf-8") as f:
            self.assertNotIn("clave-oc", f.read())

    def test_un_429_se_reintenta_antes_que_un_fallo_de_cuenta(self):
        fallos = {"malo": (404, "not found"), "limite": (429, "Rate limit reached")}
        with self.red(["malo", "limite"], fallos):
            self.lista()
            del self.chats[:]
            with self.dentro_de(self.d.IA_PRUEBA_REINTENTO_TEMPORAL + 5):
                self.d.ia_modelos_probados("opencode", "", "clave-oc")
        self.assertEqual(self.chats, ["limite"])

    def test_el_uso_real_alimenta_el_registro(self):
        ficha = {"ranura": "opencode", "modelo": "usado", "key": "clave-oc", "chat": base.SALDO}
        self.d._ia_atendida(ficha)
        with self.red(["usado"], {}):
            _, ids = self.lista()
        self.assertEqual((ids, self.chats), (["usado"], []))        # ya verificado: no se prueba
        self.d._ia_registrar_ficha(ficha, False, "no contesta en JSON", "respuesta")
        self.d._ia_registrar_ficha(ficha, False, "no contesta en JSON", "respuesta")
        with self.red(["usado"], {}):
            _, ids = self.lista()
        self.assertEqual(ids, [])                                    # dos respuestas malas seguidas

    def test_sin_plazo_no_se_ofrece_nada_sin_verificar(self):
        with self.red(["a", "b"], {}), mock.patch.object(self.d, "IA_PRUEBA_PLAZO", 0):
            datos, ids = self.lista()
        self.assertEqual((ids, self.chats), ([], []))
        self.assertIn("sin probar a tiempo", datos["msg"])

    def test_la_musica_no_es_de_chat(self):
        self.assertTrue(self.d.ia_proveedores.es_no_chat("google/lyria-3-pro-preview"))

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
