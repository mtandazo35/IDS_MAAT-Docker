"""Modelos de decisión de OpenCode Go (el user, 2026-12-27: «si dale, añade los modelos de decisión»).

Tipo: mejora. La suscripción Go permite a un script usar sus modelos de decisión; no escriben texto,
así que solo revisan dominios. Red simulada: claves falsas, nada sale a internet.
"""
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

AQUI = os.path.dirname(os.path.abspath(__file__))
if AQUI not in sys.path:
    sys.path.insert(0, AQUI)

import test_ia_modelos_compatibles as base  # noqa: E402
from test_ia_modelos_probados import catalogo  # noqa: E402

ia_proveedores = base.ia_proveedores
import ia_dominios  # noqa: E402

GO = {"data": [{"id": "jev-1.16"}, {"id": "gemini-decision-2"}, {"id": "gpt-6-luna-decision"},
               {"id": "kimi-k3"}, {"id": "deepseek-v4.1-flash"}]}
DECISION = ["gemini-decision-2", "gpt-6-luna-decision", "jev-1.16"]


class Puro(unittest.TestCase):
    def test_que_es_un_modelo_de_decision(self):
        for mid in DECISION + ["jev-1.14", "gemini-decision-1"]:
            self.assertTrue(ia_proveedores.es_decision("opencode", mid), mid)
        for mid in ("kimi-k3", "claude-opus-5", "", "decision"):
            self.assertFalse(ia_proveedores.es_decision("opencode", mid), mid)
        self.assertFalse(ia_proveedores.es_decision("openrouter", "jev-1.16"))
        self.assertEqual([m["id"] for m in ia_proveedores.modelos_decision(GO)], DECISION)

    def test_lote_una_peticion_y_solo_bloquea_con_confianza(self):
        respuestas = [("malicious", 0.94), ("malicious", 0.6), ("legitimate", 1.0), ("uncertain", 0.9)]
        dominios = ["malo.example.com", "quizas.example.com", "bueno.example.com", "raro.example.com"]
        pedidas = []

        def abrir(req, timeout=None):
            pedidas.append((req.full_url, json.loads(req.data), dict(req.header_items())))
            return base.respuesta({"answers": {"d%d" % i: {"type": "choice", "choice": c, "confidence": n}
                                               for i, (c, n) in enumerate(respuestas)}})

        p = {"ranura": "opencode", "nombre": "OpenCode", "key": "clave-oc", "modelo": "jev-1.16",
             "url": ia_proveedores.DECISION_BASE, "reservar": lambda: True}
        with tempfile.TemporaryDirectory() as carpeta, \
                mock.patch.object(ia_dominios, "AVERIAS_RUTA", None), \
                mock.patch.object(ia_dominios.urllib.request, "urlopen", side_effect=abrir):
            out = ia_dominios.revisar(dominios, "prueba", ruta=os.path.join(carpeta, "c.json"), timeout=5,
                                      proveedores=[p])
        self.assertEqual([out[d]["veredicto"] for d in dominios], ["malicioso", "dudoso", "legitimo", "dudoso"])
        self.assertIn("confianza 94 %", out["malo.example.com"]["motivo"])
        self.assertIn("no basta para bloquear", out["quizas.example.com"]["motivo"])
        self.assertEqual(len(pedidas), 1)
        url, cuerpo, cabeceras = pedidas[0]
        self.assertEqual(url, ia_proveedores.DECISION_URL)
        self.assertEqual(len(cuerpo["questions"]), 4)
        self.assertNotIn("X-opencode-session", cabeceras)
        self.assertEqual(cabeceras["User-agent"], ia_proveedores.DECISION_AGENTE)


class Panel(unittest.TestCase):
    def setUp(self):
        self.panel = base.PanelP()
        self.addCleanup(self.panel.cerrar)
        self.d = self.panel.d
        self.urls = []

    def red(self):
        def abrir(req, timeout=None):
            url = req.full_url
            self.urls.append(url)
            if url == ia_proveedores.DECISION_URL:
                preguntas = json.loads(req.data)["questions"]
                return base.respuesta({"answers": {n: {"choice": "legitimate", "confidence": 1} for n in preguntas}})
            if url.endswith("/chat/completions"):
                raise base.error_http(url, 402, "This model is billed from your balance")
            return base.respuesta(GO if "/inference/go/" in url else catalogo("de-pago"))
        return mock.patch.object(self.d.urllib.request, "urlopen", side_effect=abrir)

    def test_la_lista_ofrece_los_de_decision_sin_saldo(self):
        with self.red():
            det = self.d.ia_modelos_probados("opencode", clave="clave-oc")
        self.assertEqual([m["id"] for m in det["modelos"]], DECISION)
        self.assertEqual(det["estado"], True)
        self.assertTrue(all(m["dueno"] == ia_proveedores.DECISION_ETIQUETA for m in det["modelos"]))

    def test_guardado_solo_revisa_dominios(self):
        with self.red():
            ok, msg, _ = self.d.ia_guardar_ranura("opencode", {"clave": "clave-oc", "modelo": "jev-1.16"})
            self.assertTrue(ok, msg)
            r = self.d.ia_ranura("opencode")
            self.assertEqual((r["decision"], r["chat"]), (True, ia_proveedores.DECISION_BASE))
            self.assertTrue(self.d.ia_probar_modelo_ranura("opencode")["ok"])
            self.assertTrue(self.d.ia_activa())
            self.assertFalse(self.d.ia_activa(chat=True))
            del self.urls[:]
            self.assertEqual(self.d._ia_chat({"messages": []}), (None, None))
            self.assertEqual(self.urls, [])
            self.assertIn("IA de chat", self.d.ia_estado_txt()[1])
        self.assertFalse(any(u.endswith("/chat/completions") for u in self.urls))


if __name__ == "__main__":
    unittest.main()
