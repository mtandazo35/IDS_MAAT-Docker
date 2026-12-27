"""Proveedores de IA y reparto entre todas las IAs (el user, 2026-12-26).

Tipo: mejora. El panel deja de estar atado a Groq: cada IA de la lista (Groq, OpenCode, OpenRouter,
Ollama y Otro) tiene su ficha, y una que responde HTTP 429 o se queda sin cupo deja paso a la
siguiente del reparto. Los datos y validaciones de cada proveedor siguen aquí; el orden del reparto,
la migración y la API de reparto/preferida, en test_ia_reparto.py.
Datos de ejemplo: example.net, claves falsas.
"""
import http.client
import io
import json
import os
import sys
import time
import unittest
import urllib.error
from unittest import mock

AQUI = os.path.dirname(os.path.abspath(__file__))
LIB = os.path.join(os.path.dirname(AQUI), "images", "panel", "rootfs", "usr", "local", "lib", "ids-panel")
for ruta in (AQUI, LIB):
    if ruta not in sys.path:
        sys.path.insert(0, ruta)

import ia_proveedores  # noqa: E402
from fixtures.panel2._dash_p import PanelP  # noqa: E402

CHAT_OK = {"choices": [{"message": {"content": '{"ok": true}'}}]}


def respuesta(obj):
    return io.BytesIO(json.dumps(obj).encode())


def error_429(url="https://example.net"):
    return urllib.error.HTTPError(url, 429, "Too Many", {}, io.BytesIO(b"Please try again in 1m0s."))


def ranura(nombre, prov, chat, cuota=90):
    return {"ranura": nombre, "proveedor": prov, "nombre": ia_proveedores.PROVEEDORES[prov]["nombre"],
            "url": "", "chat": chat, "modelos_url": chat + "/models", "key": "clave-" + nombre,
            "modelo": "modelo-" + nombre, "cuota": cuota}


class Proveedores(unittest.TestCase):
    """ia_proveedores: datos y validaciones, sin red."""

    def test_principal_sin_nada_es_groq_y_respaldo_none(self):
        conf = {"GROQ_API_KEY": "gsk_x", "GROQ_MODEL": "m"}
        p = ia_proveedores.ranura("principal", lambda c: conf.get(c, ""))
        self.assertEqual((p["proveedor"], p["chat"], p["cuota"], p["key"]),
                         ("groq", "https://api.groq.com/openai/v1", 90, "gsk_x"))
        self.assertTrue(ia_proveedores.util(p))
        self.assertIsNone(ia_proveedores.ranura("respaldo", lambda c: ""))

    def test_otro_usa_su_url(self):
        conf = {"IA_RESPALDO_PROVEEDOR": "otro", "IA_RESPALDO_URL": "https://ia.example.net/v1/",
                "IA_RESPALDO_KEY": "k", "IA_RESPALDO_MODEL": "m", "IA_RESPALDO_CUOTA": "12"}
        r = ia_proveedores.ranura("respaldo", lambda c: conf.get(c, ""))
        self.assertEqual((r["chat"], r["modelos_url"], r["cuota"]),
                         ("https://ia.example.net/v1", "https://ia.example.net/v1/models", 12))

    def test_validar_url(self):
        self.assertEqual(ia_proveedores.validar_url("https://ia.example.net/v1"), "")
        for mala in ("", "http://ia.example.net", "https://usuario:clave@ia.example.net", "https://ia example.net",
                     "https://", "https://" + "a" * 300):
            self.assertTrue(ia_proveedores.validar_url(mala), mala)

    def test_http_solo_hacia_ip_privada(self):
        """Issue #14: un Ollama de la red privada sirve por http; lo demás sigue exigiendo https."""
        for buena in ("http://10.0.0.5:11434/v1", "http://172.20.0.3:11434/v1", "http://192.168.1.20/v1",
                      "http://[fd00::5]:11434/v1", "https://ia.example.net/v1"):
            self.assertEqual(ia_proveedores.validar_url(buena), "", buena)
        for mala in ("http://192.0.2.10:11434/v1",      # documentación: Python la da por privada, aquí no
                     "http://ia.example.net/v1",          # un nombre con http podría resolverse a otra cosa
                     "http://127.0.0.1:11434/v1",         # dentro del panel es el propio contenedor
                     "http://100.64.1.1:11434/v1",        # las VPN de los puntos
                     "http://172.32.0.3/v1", "http://010.0.0.5/v1", "http://203.0.113.7:11434/v1",
                     "http://10.0.0.5:abc/v1", "http://usuario:clave@10.0.0.5/v1", "http://10.0.0.5/v1?x=1",
                     "ftp://10.0.0.5/v1"):
            self.assertTrue(ia_proveedores.validar_url(mala), mala)

    def test_opencode_quita_los_gratis_y_no_chat(self):
        datos = {"data": [{"id": "deepseek-v4.1-flash-free"}, {"id": "modelo-de-pago"},
                          {"id": "whisper-x"}, {"id": "otro", "active": False}]}
        self.assertEqual([m["id"] for m in ia_proveedores.filtrar_modelos("opencode", datos)], ["modelo-de-pago"])
        self.assertEqual(len(ia_proveedores.filtrar_modelos("openrouter", datos)), 2)

    def test_etiqueta_y_cuota(self):
        self.assertEqual(ia_proveedores.etiqueta_modelo(ranura("principal", "groq", "https://x")), "modelo-principal")
        self.assertEqual(ia_proveedores.etiqueta_modelo(ranura("respaldo", "opencode", "https://x")),
                         "opencode/modelo-respaldo")
        self.assertEqual([ia_proveedores.cuota_valida(v) for v in ("5", "0", "5001", "x")], [5, None, None, None])


class PasoALaSiguiente(unittest.TestCase):
    """_ia_chat y ia_dominios.revisar: la IA con 429 o sin cupo deja paso a la siguiente del reparto."""

    def setUp(self):
        self.panel = PanelP()
        self.addCleanup(self.panel.cerrar)
        self.d = self.panel.d
        self.d.ia_dominios._PAUSA.clear()
        self.addCleanup(self.d.ia_dominios._PAUSA.clear)
        self.p = ranura("groq", "groq", "https://groq.example.net/v1")
        self.r = ranura("opencode", "opencode", "https://opencode.example.net/v1")

    def _con(self, *ranuras):
        tabla = {x["ranura"]: x for x in ranuras}
        return mock.patch.object(self.d, "ia_ranura", side_effect=lambda n: tabla.get(n))

    def test_429_de_una_pasa_a_la_siguiente(self):
        urls = []

        def abrir(req, timeout=None):
            urls.append(req.full_url)
            if req.full_url.startswith("https://groq."):
                raise error_429(req.full_url)
            self.assertEqual(json.loads(req.data)["model"], "modelo-opencode")
            self.assertEqual(req.get_header("Authorization"), "Bearer clave-opencode")
            return respuesta(CHAT_OK)

        with self._con(self.p, self.r), mock.patch.object(self.d.urllib.request, "urlopen", side_effect=abrir):
            txt, usada = self.d._ia_chat({"messages": []})
            self.assertEqual((txt, usada["ranura"]), ('{"ok": true}', "opencode"))
            self.assertEqual(urls, ["https://groq.example.net/v1/chat/completions",
                                    "https://opencode.example.net/v1/chat/completions"])
            self.assertGreater(self.d.ia_dominios.pausa_restante("groq"), 0)
            self.assertEqual(self.d.ia_dominios.pausa_restante("opencode"), 0)
            # Groq sigue en pausa: la siguiente va directa a OpenCode
            urls.clear()
            self.d._ia_chat({"messages": []})
            self.assertEqual(urls, ["https://opencode.example.net/v1/chat/completions"])
            est = self.d._ia_estado()
            self.assertEqual((est.get("gastadas"), est.get("gastadas_opencode")), (1, 2))
            self.assertEqual(est.get("atendidas_opencode"), 2)

    def test_sin_cupo_va_a_la_siguiente(self):
        self.d._ia_guardar_estado({"dia": time.strftime("%Y-%m-%d"), "gastadas": 90, "reparto": 1})
        with self._con(self.p, self.r), \
                mock.patch.object(self.d.urllib.request, "urlopen", return_value=respuesta(CHAT_OK)) as abrir:
            self.assertEqual(self.d._ia_chat({"messages": []})[1]["ranura"], "opencode")
            self.assertEqual(abrir.call_count, 1)
            self.assertTrue(self.d.ia_con_cupo())

    def test_una_sola_ia_con_429_no_devuelve_nada(self):
        with self._con(self.p), mock.patch.object(self.d.urllib.request, "urlopen", side_effect=error_429()):
            self.assertEqual(self.d._ia_chat({"messages": []}), (None, None))
            self.assertFalse(self.d.ia_con_cupo())
            self.assertGreater(self.d.ia_dominios.pausa_restante("groq"), 0)

    def test_dominios_con_429_los_responde_la_siguiente(self):
        def abrir(req, timeout=None):
            if req.full_url.startswith("https://groq."):
                raise error_429(req.full_url)
            lote = json.loads(json.loads(req.data)["messages"][1]["content"])["dominios"]
            datos = {x: {"veredicto": "dudoso", "motivo": "Sin indicio"} for x in lote}
            return respuesta({"choices": [{"message": {"content": json.dumps({"dominios": datos})}}]})

        with self._con(self.p, self.r), mock.patch.object(self.d.urllib.request, "urlopen", side_effect=abrir), \
                mock.patch.object(self.d.ia_dominios.urllib.request, "urlopen", side_effect=abrir), \
                mock.patch.object(self.d.ia_dominios.sys, "stderr", io.StringIO()):
            res = self.d.ia_revisar_dominios(["a.example.net", "b.example.net"], "prueba")
        self.assertEqual(set(res), {"a.example.net", "b.example.net"})
        self.assertEqual(res["a.example.net"]["modelo"], "opencode/modelo-opencode")
        self.assertEqual(self.d._ia_estado().get("atendidas_opencode"), 1)


class ApiIa(unittest.TestCase):
    """PUT/POST /api/v1/ajustes/ia/{id} y la lista «ias» del GET de feeds (reparto entre IAs)."""

    def setUp(self):
        self.panel = PanelP()
        self.addCleanup(self.panel.cerrar)
        self.cookie = self.panel.entrar("ana")
        self.d = self.panel.d
        self.d.ia_dominios._PAUSA.clear()
        self.addCleanup(self.d.ia_dominios._PAUSA.clear)

    def pedir(self, ruta, cuerpo, metodo="PUT"):
        conexion = http.client.HTTPConnection("127.0.0.1", self.panel.puerto, timeout=30)
        conexion.request(metodo, ruta, json.dumps(cuerpo),
                         {"Content-Type": "application/json", "Cookie": self.cookie})
        r = conexion.getresponse()
        estado, datos = r.status, json.loads(r.read())
        conexion.close()
        return estado, datos

    def ficha(self, eid):
        ias = self.pedir("/api/v1/ajustes/feeds", {}, "GET")[1]["ia"]["ias"]
        return next(x for x in ias if x["id"] == eid)

    @staticmethod
    def abrir(req, timeout=None):
        if req.full_url.endswith("/models"):
            return respuesta({"data": [{"id": "modelo-de-pago"}, {"id": "deepseek-v4.1-flash-free"},
                                       {"id": "otro-modelo"}]})
        return respuesta(CHAT_OK)

    def test_guardar_y_validar(self):
        ia = "/api/v1/ajustes/ia/"
        with mock.patch.object(self.d.urllib.request, "urlopen", side_effect=self.abrir):
            estado, datos = self.pedir(ia + "opencode", {"clave": "clave-secreta-1", "modelo": "modelo-de-pago",
                                                          "cuota": 30})
            self.assertEqual(estado, 200, datos)
            estado, datos = self.pedir(ia + "openrouter", {"clave": "clave-secreta-2", "modelo": "otro-modelo"})
            self.assertEqual(estado, 200, datos)
            estado, datos = self.pedir(ia + "openrouter/modelos", {}, "POST")
            self.assertEqual([m["id"] for m in datos["modelos"]], ["deepseek-v4.1-flash-free", "modelo-de-pago", "otro-modelo"])
            estado, datos = self.pedir(ia + "opencode/modelos", {}, "POST")
            self.assertEqual([m["id"] for m in datos["modelos"]], ["modelo-de-pago", "otro-modelo"])
            self.assertTrue(self.pedir(ia + "openrouter/comprobar", {}, "POST")[1]["ok"])
        feeds = self.pedir("/api/v1/ajustes/feeds", {}, "GET")[1]
        self.assertNotIn("clave-secreta", json.dumps(feeds))
        ias = {x["id"]: x for x in feeds["ia"]["ias"]}
        self.assertEqual(list(ias), ["groq", "opencode", "openrouter", "ollama", "otro"])
        p, r = ias["opencode"], ias["openrouter"]
        self.assertEqual((p["proveedor"], p["tiene_clave"], p["modelo"], p["cuota"], p["en_reparto"]),
                         ("opencode", True, "modelo-de-pago", 30, True))
        self.assertEqual((r["tiene_clave"], r["modelo"], r["cuota"]), (True, "otro-modelo", 45))
        self.assertFalse(ias["groq"]["en_reparto"])
        self.assertEqual(feeds["ia"]["orden"], ["opencode", "openrouter"])
        self.assertIn("ollama", [x["id"] for x in feeds["ia"]["proveedores"]])
        self.assertEqual(self.pedir(ia + "principal", {"clave": "x"})[0], 404)
        self.assertEqual(self.pedir(ia + "opencode", {})[0], 422)
        self.assertEqual(self.pedir(ia + "groq", {"clave": "no-es-de-groq"})[0], 422)
        self.assertEqual(self.pedir(ia + "opencode", {"cuota": 0})[0], 422)
        self.assertEqual(self.pedir(ia + "groq/preferida", {"preferida": "si"})[0], 422)

    def test_ollama_de_la_red_privada_y_otro_conviven(self):
        """Issue #14: Ollama con http://IP-privada:11434/v1 y una clave cualquiera; Otro va aparte."""
        urls = []

        def abrir(req, timeout=None):
            urls.append(req.full_url)
            if req.full_url.endswith("/models"):
                return respuesta({"object": "list", "data": [{"id": "qwen3:4b", "owned_by": "library"}]})
            self.assertEqual(json.loads(req.data)["model"], "qwen3:4b")
            return respuesta(CHAT_OK)

        ia = "/api/v1/ajustes/ia/ollama"
        with mock.patch.object(self.d.urllib.request, "urlopen", side_effect=abrir):
            estado, datos = self.pedir(ia, {"url": "http://10.0.0.5:11434/v1/", "clave": "ollama", "modelo": "qwen3:4b"})
            self.assertEqual(estado, 200, datos)
            self.assertEqual(self.pedir(ia + "/comprobar", {}, "POST")[1]["ok"], True)
        self.assertIn("http://10.0.0.5:11434/v1/models", urls)
        self.assertIn("http://10.0.0.5:11434/v1/chat/completions", urls)
        self.assertTrue(all(u.startswith("http://10.0.0.5:11434/v1/") for u in urls), urls)
        with mock.patch.object(self.d.urllib.request, "urlopen", side_effect=abrir):
            estado, datos = self.pedir("/api/v1/ajustes/ia/otro", {"url": "https://ia.example.net/v1", "clave": "k",
                                                                    "modelo": "qwen3:4b"})
            self.assertEqual(estado, 200, datos)
        o, x = self.ficha("ollama"), self.ficha("otro")
        self.assertEqual((o["proveedor"], o["url"], o["tiene_clave"], o["modelo"]),
                         ("otro", "http://10.0.0.5:11434/v1", True, "qwen3:4b"))
        self.assertEqual((x["url"], x["tiene_clave"], x["en_reparto"]), ("https://ia.example.net/v1", True, True))
        # marcada como preferida, Ollama va primera aunque Otro tenga el mismo cupo
        self.assertEqual(self.pedir(ia + "/preferida", {"preferida": True})[0], 200)
        self.assertTrue(self.ficha("ollama")["preferida"])
        self.assertEqual(self.pedir("/api/v1/ajustes/feeds", {}, "GET")[1]["ia"]["orden"][0], "ollama")
        # un destino público por http no se guarda
        estado, datos = self.pedir(ia, {"url": "http://203.0.113.7:11434/v1"})
        self.assertEqual(estado, 422)
        self.assertIn("IP privada", json.dumps(datos, ensure_ascii=False))

    def test_cambiar_la_url_borra_el_modelo_y_borrar_la_clave(self):
        ia = "/api/v1/ajustes/ia/otro"
        with mock.patch.object(self.d.urllib.request, "urlopen", side_effect=self.abrir):
            self.assertEqual(self.pedir(ia, {"url": "https://ia.example.net/v1", "clave": "clave-x",
                                             "modelo": "otro-modelo"})[0], 200)
            self.assertEqual(self.pedir(ia, {"url": "https://ia2.example.net/v1"})[0], 200)
        r = self.ficha("otro")
        self.assertEqual((r["url"], r["tiene_clave"], r["modelo"]), ("https://ia2.example.net/v1", True, ""))
        self.assertEqual(self.pedir(ia, {"clave": "BORRAR"})[0], 200)
        self.assertEqual(self.ficha("otro")["tiene_clave"], False)


if __name__ == "__main__":
    unittest.main()
