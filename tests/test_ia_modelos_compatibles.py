"""Ajustes → IA: el selector solo ofrece modelos que esa cuenta puede usar (el user, 2026-12-26).

Tipo: mejora. Con el reparto instalado salían modelos que luego fallaban: OpenCode con un modelo
del saldo y la cuenta solo con la suscripción Go (HTTP 402), OpenRouter con una clave que no existe
(HTTP 401: /models no pide clave). Ahora la lista se filtra por cuenta y protocolo, y un modelo se
prueba con una llamada de chat ANTES de guardarlo.
Datos de ejemplo: example.net, claves falsas.
"""
import http.client
import io
import json
import os
import sys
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
GO = "https://opencode.ai/inference/go/openai/v1"
SALDO = "https://opencode.ai/inference/openai/v1"


def respuesta(obj):
    return io.BytesIO(json.dumps(obj).encode())


def error_http(url, codigo, mensaje=""):
    cuerpo = json.dumps({"error": {"message": mensaje}}).encode() if mensaje else b""
    return urllib.error.HTTPError(url, codigo, "x", {}, io.BytesIO(cuerpo))


def m_opencode(mid, apis, base=GO, tipo="chat", salida=("text",)):
    return {"id": mid, "type": tipo, "modalities": {"input": ["text"], "output": list(salida)},
            "api": {a: {"base_url": base} for a in apis}, "limit": {"context": 128000}}


CATALOGO_GO = {"object": "list", "data": [
    m_opencode("deepseek-v4.1-flash", ["chat-completions"]),
    m_opencode("kimi-k3", ["chat-completions"]),
    m_opencode("gpt-6-luna", ["responses"]),                     # otro protocolo
    m_opencode("claude-haiku-5-5", ["messages"]),                # otro protocolo
    m_opencode("iceman-contributor-free", ["chat-completions"]),  # gratis: solo en su app
    m_opencode("qwen3-embedding-8b", ["embeddings"], tipo="embedding"),
    m_opencode("raro", ["chat-completions"], base="https://ia.example.net/v1"),   # base ajena
]}

CATALOGO_OPENROUTER = {"data": [
    {"id": "vendor/gratis:free", "pricing": {"prompt": "0", "completion": "0"},
     "architecture": {"output_modalities": ["text"]}, "supported_parameters": ["response_format", "tools"]},
    {"id": "vendor/gratis-sin-sufijo", "pricing": {"prompt": "0", "completion": "0"},
     "architecture": {"output_modalities": ["text"]}, "supported_parameters": ["structured_outputs"]},
    {"id": "vendor/de-pago", "pricing": {"prompt": "0.000002", "completion": "0.000008"},
     "architecture": {"output_modalities": ["text"]}, "supported_parameters": ["response_format"]},
    {"id": "vendor/sin-json", "pricing": {"prompt": "0", "completion": "0"},
     "architecture": {"output_modalities": ["text"]}, "supported_parameters": ["tools"]},
    {"id": "vendor/imagenes", "pricing": {"prompt": "0", "completion": "0"},
     "architecture": {"output_modalities": ["image"]}, "supported_parameters": ["response_format"]},
    {"id": "openrouter/auto", "pricing": {"prompt": "-1", "completion": "-1"},
     "architecture": {"output_modalities": ["text"]}, "supported_parameters": ["response_format"]},
]}


class Filtrado(unittest.TestCase):
    """ia_proveedores.filtrar_compatibles, sin red."""

    def test_opencode_solo_chat_completions_con_base_de_opencode(self):
        out, ocultos = ia_proveedores.filtrar_compatibles("opencode", CATALOGO_GO, catalogo="go")
        self.assertEqual([m["id"] for m in out], ["deepseek-v4.1-flash", "kimi-k3"])
        self.assertEqual(ocultos, 5)
        self.assertTrue(all(m["chat"] == GO and m["catalogo"] == "go" for m in out))
        self.assertEqual(out[0]["contexto"], 128000)

    def test_opencode_sin_metadatos_usa_la_base_del_catalogo(self):
        out, _ = ia_proveedores.filtrar_compatibles("opencode", {"data": [{"id": "m1"}, {"id": "m2-free"}]},
                                                    catalogo="saldo")
        self.assertEqual([(m["id"], m["chat"]) for m in out], [("m1", SALDO)])

    def test_openrouter_cuenta_de_pago_y_gratis(self):
        out, ocultos = ia_proveedores.filtrar_compatibles("openrouter", CATALOGO_OPENROUTER)
        self.assertEqual([m["id"] for m in out], ["openrouter/auto", "vendor/de-pago",
                                                  "vendor/gratis-sin-sufijo", "vendor/gratis:free"])
        self.assertEqual(ocultos, 2)                     # sin JSON e imágenes
        out, ocultos = ia_proveedores.filtrar_compatibles("openrouter", CATALOGO_OPENROUTER, solo_gratis=True)
        self.assertEqual([m["id"] for m in out], ["vendor/gratis-sin-sufijo", "vendor/gratis:free"])
        self.assertEqual(ocultos, 4)

    def test_groq_fuera_los_que_no_son_de_chat(self):
        datos = {"data": [{"id": "llama-3.3-70b-versatile"}, {"id": "whisper-large-v3"},
                          {"id": "meta-llama/llama-guard-4-12b"}, {"id": "viejo", "active": False}]}
        out, ocultos = ia_proveedores.filtrar_compatibles("groq", datos)
        self.assertEqual(([m["id"] for m in out], ocultos), (["llama-3.3-70b-versatile"], 3))
        self.assertEqual(ia_proveedores.filtrar_modelos("groq", datos), out)

    def test_openrouter_solo_gratis(self):
        f = ia_proveedores.openrouter_solo_gratis
        self.assertTrue(f({"data": {"is_free_tier": True, "limit_remaining": None}}))
        self.assertTrue(f({"data": {"is_free_tier": False, "limit_remaining": 0}}))
        self.assertFalse(f({"data": {"is_free_tier": False, "limit_remaining": 12.5}}))
        self.assertFalse(f({"data": {"is_free_tier": False, "limit_remaining": None}}))
        self.assertFalse(f({"choices": []}))

    def test_base_de_opencode(self):
        self.assertTrue(ia_proveedores.es_base_opencode(GO))
        for mala in ("https://opencode.ai.example.net/inference/x", "http://opencode.ai/inference/go",
                     "https://opencode.ai/inference/go?x=1", "https://ia.example.net/v1", ""):
            self.assertFalse(ia_proveedores.es_base_opencode(mala), mala)

    def test_la_ficha_de_opencode_usa_la_base_guardada(self):
        conf = {ia_proveedores.MIGRADO: "1", "IA_OPENCODE_KEY": "k", "IA_OPENCODE_MODEL": "kimi-k3",
                "IA_OPENCODE_URL": GO}
        r = ia_proveedores.entrada("opencode", lambda c: conf.get(c, ""))
        self.assertEqual((r["chat"], r["url"]), (GO, ""))
        conf["IA_OPENCODE_URL"] = "https://ia.example.net/v1"          # nunca otra máquina
        self.assertEqual(ia_proveedores.entrada("opencode", lambda c: conf.get(c, ""))["chat"], SALDO)


class ApiModelos(unittest.TestCase):
    """POST /api/v1/ajustes/ia/{id}/modelos y PUT /api/v1/ajustes/ia/{id} con red simulada."""

    def setUp(self):
        self.panel = PanelP()
        self.addCleanup(self.panel.cerrar)
        self.cookie = self.panel.entrar("ana")
        self.d = self.panel.d
        self.d.ia_dominios._PAUSA.clear()
        self.addCleanup(self.d.ia_dominios._PAUSA.clear)
        self.urls = []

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

    def red(self, go=None, saldo=None, chat=None, key=None, modelos_or=None):
        """urlopen simulado: cada valor es un dict (JSON) o un código HTTP de error."""
        def abrir(req, timeout=None):
            url = req.full_url
            self.urls.append(url)
            for patron, valor in (("/inference/go/v1/models", go), ("/inference/v1/models", saldo),
                                  ("/api/v1/key", key), ("openrouter.ai/api/v1/models", modelos_or),
                                  ("/chat/completions", chat)):
                if patron in url:
                    if isinstance(valor, int):
                        raise error_http(url, valor, "This model is billed from your balance" if valor == 402 else "")
                    return respuesta(valor if valor is not None else CHAT_OK)
            raise AssertionError("URL inesperada: " + url)
        return mock.patch.object(self.d.urllib.request, "urlopen", side_effect=abrir)

    def test_opencode_con_go_ofrece_solo_los_de_go(self):
        with self.red(go=CATALOGO_GO, saldo={"data": [{"id": "claude-opus-5"}]}):
            estado, datos = self.pedir("/api/v1/ajustes/ia/opencode/modelos", {"clave": "clave-oc"}, "POST")
        self.assertEqual(estado, 200, datos)
        self.assertEqual([m["id"] for m in datos["modelos"]], ["deepseek-v4.1-flash", "kimi-k3"])
        self.assertEqual(datos["ocultos"], 5)
        self.assertNotIn("chat", datos["modelos"][0])            # la pantalla solo ve id/dueño/contexto
        self.assertFalse(any("/inference/v1/models" in u for u in self.urls))

    def test_opencode_sin_go_cae_al_saldo(self):
        with self.red(go=403, saldo={"data": [m_opencode("claude-opus-5", ["chat-completions"], base=SALDO)]}):
            estado, datos = self.pedir("/api/v1/ajustes/ia/opencode/modelos", {"clave": "clave-oc"}, "POST")
        self.assertEqual([m["id"] for m in datos["modelos"]], ["claude-opus-5"])

    def test_guardar_un_modelo_de_go_usa_su_base(self):
        with self.red(go=CATALOGO_GO):
            estado, datos = self.pedir("/api/v1/ajustes/ia/opencode", {"clave": "clave-oc", "modelo": "kimi-k3"})
            self.assertEqual(estado, 200, datos)
            self.assertTrue(self.pedir("/api/v1/ajustes/ia/opencode/comprobar", {}, "POST")[1]["ok"])
        chats = [u for u in self.urls if u.endswith("/chat/completions")]
        self.assertTrue(chats and all(u == GO + "/chat/completions" for u in chats), chats)
        self.assertEqual(self.ficha("opencode")["modelo"], "kimi-k3")

    def test_un_402_al_probar_no_se_guarda(self):
        with self.red(go=403, saldo={"data": [m_opencode("claude-opus-5", ["chat-completions"], base=SALDO)]},
                      chat=402):
            estado, datos = self.pedir("/api/v1/ajustes/ia/opencode", {"clave": "clave-oc", "modelo": "claude-opus-5"})
        self.assertEqual(estado, 422, datos)
        self.assertIn("402", json.dumps(datos, ensure_ascii=False))
        self.assertEqual(self.ficha("opencode")["modelo"], "")

    def test_un_429_al_probar_se_guarda_avisando(self):
        with self.red(go=CATALOGO_GO, chat=429):
            estado, datos = self.pedir("/api/v1/ajustes/ia/opencode", {"clave": "clave-oc", "modelo": "kimi-k3"})
        self.assertEqual(estado, 200, datos)
        self.assertIn("Aviso", datos["mensaje"])
        self.assertEqual(self.ficha("opencode")["modelo"], "kimi-k3")

    def test_un_modelo_de_otro_protocolo_no_se_guarda(self):
        with self.red(go=CATALOGO_GO):
            estado, datos = self.pedir("/api/v1/ajustes/ia/opencode", {"clave": "clave-oc", "modelo": "gpt-6-luna"})
        self.assertEqual(estado, 422, datos)
        self.assertFalse(any(u.endswith("/chat/completions") for u in self.urls))

    def test_openrouter_clave_inexistente(self):
        with self.red(key=401, modelos_or=CATALOGO_OPENROUTER):
            estado, datos = self.pedir("/api/v1/ajustes/ia/openrouter/modelos", {"clave": "sk-or-x"}, "POST")
            self.assertEqual((estado, datos["ok"], datos["modelos"]), (200, False, []))
            self.assertIn("rechazó la clave", datos["msg"])
            estado, datos = self.pedir("/api/v1/ajustes/ia/openrouter", {"clave": "sk-or-x"})
        self.assertEqual(estado, 422, datos)
        self.assertFalse(self.ficha("openrouter")["tiene_clave"])

    def test_openrouter_free_tier_solo_gratis(self):
        with self.red(key={"data": {"is_free_tier": True, "limit_remaining": None}}, modelos_or=CATALOGO_OPENROUTER):
            estado, datos = self.pedir("/api/v1/ajustes/ia/openrouter/modelos", {"clave": "sk-or-x"}, "POST")
            self.assertEqual([m["id"] for m in datos["modelos"]], ["vendor/gratis-sin-sufijo", "vendor/gratis:free"])
            self.assertEqual(datos["ocultos"], 4)
            self.assertIn("solo puede usar los gratis", datos["msg"])
            estado, datos = self.pedir("/api/v1/ajustes/ia/openrouter", {"clave": "sk-or-x", "modelo": "vendor/de-pago"})
        self.assertEqual(estado, 422, datos)


if __name__ == "__main__":
    unittest.main()
