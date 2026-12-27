"""Proveedor de IA configurable con respaldo (el user, 2026-12-26).

Tipo: mejora. El panel deja de estar atado a Groq: hay una IA principal (por defecto Groq, con lo
ya guardado) y una de respaldo opcional (OpenCode, OpenRouter, Groq u otra compatible con OpenAI)
que entra sola cuando la principal responde HTTP 429 o se queda sin cupo.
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


class PasoAlRespaldo(unittest.TestCase):
    """_ia_chat y ia_dominios.revisar: la principal con 429 o sin cupo deja paso al respaldo."""

    def setUp(self):
        self.panel = PanelP()
        self.addCleanup(self.panel.cerrar)
        self.d = self.panel.d
        self.d.ia_dominios._PAUSA.clear()
        self.addCleanup(self.d.ia_dominios._PAUSA.clear)
        self.p = ranura("principal", "groq", "https://principal.example.net/v1")
        self.r = ranura("respaldo", "opencode", "https://respaldo.example.net/v1")

    def _con(self, *ranuras):
        tabla = {x["ranura"]: x for x in ranuras}
        return mock.patch.object(self.d, "ia_ranura", side_effect=lambda n: tabla.get(n))

    def test_429_de_la_principal_pasa_al_respaldo(self):
        urls = []

        def abrir(req, timeout=None):
            urls.append(req.full_url)
            if req.full_url.startswith("https://principal."):
                raise error_429(req.full_url)
            self.assertEqual(json.loads(req.data)["model"], "modelo-respaldo")
            self.assertEqual(req.get_header("Authorization"), "Bearer clave-respaldo")
            return respuesta(CHAT_OK)

        with self._con(self.p, self.r), mock.patch.object(self.d.urllib.request, "urlopen", side_effect=abrir):
            txt, usada = self.d._ia_chat({"messages": []})
            self.assertEqual((txt, usada["ranura"]), ('{"ok": true}', "respaldo"))
            self.assertEqual(urls, ["https://principal.example.net/v1/chat/completions",
                                    "https://respaldo.example.net/v1/chat/completions"])
            self.assertGreater(self.d.ia_dominios.pausa_restante("principal"), 0)
            self.assertEqual(self.d.ia_dominios.pausa_restante("respaldo"), 0)
            # la principal sigue en pausa: la siguiente va directa al respaldo
            urls.clear()
            self.d._ia_chat({"messages": []})
            self.assertEqual(urls, ["https://respaldo.example.net/v1/chat/completions"])
            est = self.d._ia_estado()
            self.assertEqual((est.get("gastadas"), est.get("gastadas_respaldo")), (1, 2))

    def test_principal_sin_cupo_va_al_respaldo(self):
        self.d._ia_guardar_estado({"dia": time.strftime("%Y-%m-%d"), "gastadas": 90})
        with self._con(self.p, self.r), \
                mock.patch.object(self.d.urllib.request, "urlopen", return_value=respuesta(CHAT_OK)) as abrir:
            self.assertEqual(self.d._ia_chat({"messages": []})[1]["ranura"], "respaldo")
            self.assertEqual(abrir.call_count, 1)
            self.assertTrue(self.d.ia_con_cupo())

    def test_sin_respaldo_un_429_no_devuelve_nada(self):
        with self._con(self.p), mock.patch.object(self.d.urllib.request, "urlopen", side_effect=error_429()):
            self.assertEqual(self.d._ia_chat({"messages": []}), (None, None))
            self.assertFalse(self.d.ia_con_cupo())
            self.assertGreater(self.d.ia_dominios.pausa_restante("principal"), 0)

    def test_dominios_con_429_los_responde_el_respaldo(self):
        def abrir(req, timeout=None):
            if req.full_url.startswith("https://principal."):
                raise error_429(req.full_url)
            lote = json.loads(json.loads(req.data)["messages"][1]["content"])["dominios"]
            datos = {x: {"veredicto": "dudoso", "motivo": "Sin indicio"} for x in lote}
            return respuesta({"choices": [{"message": {"content": json.dumps({"dominios": datos})}}]})

        with self._con(self.p, self.r), mock.patch.object(self.d.urllib.request, "urlopen", side_effect=abrir), \
                mock.patch.object(self.d.ia_dominios.urllib.request, "urlopen", side_effect=abrir), \
                mock.patch.object(self.d.ia_dominios.sys, "stderr", io.StringIO()):
            res = self.d.ia_revisar_dominios(["a.example.net", "b.example.net"], "prueba")
        self.assertEqual(set(res), {"a.example.net", "b.example.net"})
        self.assertEqual(res["a.example.net"]["modelo"], "opencode/modelo-respaldo")


class ApiIa(unittest.TestCase):
    """PUT/POST /api/v1/ajustes/ia/{ranura} y el objeto «ia» del GET de feeds."""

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

    @staticmethod
    def abrir(req, timeout=None):
        if req.full_url.endswith("/models"):
            return respuesta({"data": [{"id": "modelo-de-pago"}, {"id": "deepseek-v4.1-flash-free"},
                                       {"id": "otro-modelo"}]})
        return respuesta(CHAT_OK)

    def test_guardar_quitar_y_validar(self):
        ia = "/api/v1/ajustes/ia/"
        with mock.patch.object(self.d.urllib.request, "urlopen", side_effect=self.abrir):
            estado, datos = self.pedir(ia + "principal", {"proveedor": "opencode", "clave": "clave-secreta-1",
                                                           "modelo": "modelo-de-pago", "cuota": 30})
            self.assertEqual(estado, 200, datos)
            estado, datos = self.pedir(ia + "respaldo", {"proveedor": "openrouter", "clave": "clave-secreta-2",
                                                          "modelo": "otro-modelo"})
            self.assertEqual(estado, 200, datos)
            estado, datos = self.pedir(ia + "respaldo/modelos", {}, "POST")
            self.assertEqual((estado, datos["ok"], datos["actual"]), (200, True, "otro-modelo"))
            estado, datos = self.pedir(ia + "principal/modelos", {}, "POST")
            self.assertNotIn("deepseek-v4.1-flash-free", [m["id"] for m in datos["modelos"]])
            self.assertTrue(self.pedir(ia + "respaldo/comprobar", {}, "POST")[1]["ok"])
            estado, feeds = self.pedir("/api/v1/ajustes/feeds", {}, "GET")
        self.assertEqual(estado, 200)
        self.assertNotIn("clave-secreta", json.dumps(feeds))
        p, r = feeds["ia"]["principal"], feeds["ia"]["respaldo"]
        self.assertEqual((p["proveedor"], p["tiene_clave"], p["modelo"], p["cuota"]),
                         ("opencode", True, "modelo-de-pago", 30))
        self.assertEqual((r["proveedor"], r["tiene_clave"], r["modelo"], r["cuota"]),
                         ("openrouter", True, "otro-modelo", 45))
        self.assertTrue(r["modelo_estado"]["ok"])
        self.assertEqual([x["id"] for x in feeds["ia"]["proveedores"]], ["groq", "opencode", "openrouter", "otro"])
        # quitar el respaldo
        self.assertEqual(self.pedir(ia + "respaldo", {"proveedor": ""})[0], 200)
        self.assertEqual(self.pedir("/api/v1/ajustes/feeds", {}, "GET")[1]["ia"]["respaldo"]["proveedor"], "")
        # errores
        estado, datos = self.pedir(ia + "respaldo", {"proveedor": "otro", "url": "http://ia.example.net"})
        self.assertEqual(estado, 422)
        self.assertIn("url", json.dumps(datos))
        self.assertEqual(self.pedir(ia + "tercera", {"proveedor": "groq"})[0], 404)
        self.assertEqual(self.pedir(ia + "principal", {"proveedor": ""})[0], 422)
        self.assertEqual(self.pedir(ia + "principal", {"proveedor": "groq", "clave": "no-es-de-groq"})[0], 422)
        self.assertEqual(self.pedir(ia + "principal", {"proveedor": "opencode", "cuota": 0})[0], 422)

    def test_ollama_de_la_red_privada(self):
        """Issue #14: «Otro» con http://IP-privada:11434/v1 y una clave cualquiera (Ollama no la mira)."""
        urls = []

        def abrir(req, timeout=None):
            urls.append(req.full_url)
            if req.full_url.endswith("/models"):
                return respuesta({"object": "list", "data": [{"id": "qwen3:4b", "owned_by": "library"}]})
            self.assertEqual(json.loads(req.data)["model"], "qwen3:4b")
            return respuesta(CHAT_OK)

        ia = "/api/v1/ajustes/ia/respaldo"
        with mock.patch.object(self.d.urllib.request, "urlopen", side_effect=abrir):
            estado, datos = self.pedir(ia, {"proveedor": "otro", "url": "http://10.0.0.5:11434/v1/",
                                            "clave": "ollama", "modelo": "qwen3:4b"})
            self.assertEqual(estado, 200, datos)
            self.assertEqual(self.pedir(ia + "/comprobar", {}, "POST")[1]["ok"], True)
        self.assertIn("http://10.0.0.5:11434/v1/models", urls)
        self.assertIn("http://10.0.0.5:11434/v1/chat/completions", urls)
        self.assertTrue(all(u.startswith("http://10.0.0.5:11434/v1/") for u in urls), urls)
        r = self.pedir("/api/v1/ajustes/feeds", {}, "GET")[1]["ia"]["respaldo"]
        self.assertEqual((r["proveedor"], r["url"], r["tiene_clave"], r["modelo"]),
                         ("otro", "http://10.0.0.5:11434/v1", True, "qwen3:4b"))
        # un destino público por http no se guarda
        estado, datos = self.pedir(ia, {"proveedor": "otro", "url": "http://203.0.113.7:11434/v1"})
        self.assertEqual(estado, 422)
        self.assertIn("IP privada", json.dumps(datos, ensure_ascii=False))

    def test_cambiar_de_proveedor_borra_clave_y_modelo(self):
        ia = "/api/v1/ajustes/ia/respaldo"
        with mock.patch.object(self.d.urllib.request, "urlopen", side_effect=self.abrir):
            self.assertEqual(self.pedir(ia, {"proveedor": "openrouter", "clave": "clave-x", "modelo": "otro-modelo"})[0], 200)
            self.assertEqual(self.pedir(ia, {"proveedor": "otro", "url": "https://ia.example.net/v1"})[0], 200)
        r = self.pedir("/api/v1/ajustes/feeds", {}, "GET")[1]["ia"]["respaldo"]
        self.assertEqual((r["proveedor"], r["url"], r["tiene_clave"], r["modelo"]),
                         ("otro", "https://ia.example.net/v1", False, ""))


if __name__ == "__main__":
    unittest.main()
