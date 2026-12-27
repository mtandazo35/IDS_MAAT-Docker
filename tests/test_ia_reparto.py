"""Reparto entre todas las IAs (el user, 2026-12-26).

Tipo: mejora. Se acaba el esquema principal/respaldo: cada IA de «IAs soportadas» (Groq, OpenCode,
OpenRouter, Ollama y Otro) tiene su ficha con clave, modelo, tope e interruptor «En el reparto». Cada
consulta va a la IA útil con MÁS cupo restante en porcentaje; las «preferidas» (cualquier IA) primero
mientras tengan cupo; un 429 o el tope gastado deja fuera solo a esa IA y la consulta pasa a la
siguiente. La configuración vieja y los contadores de hoy pasan a las fichas sin perder nada.
Datos de ejemplo: example.net, 10.0.0.x, claves falsas.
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


def error_http(codigo, mensaje, url="https://example.net"):
    cuerpo = json.dumps({"error": {"message": mensaje}}).encode()
    return urllib.error.HTTPError(url, codigo, "x", {}, io.BytesIO(cuerpo))


def limpiar_averias(d):
    for eid in ia_proveedores.ENTRADAS:
        d.ia_dominios.reparar(eid)
    d.ia_dominios._AVERIAS.clear()


def ficha(eid, cuota=10, preferida=False, activa=True):
    chat = "https://%s.example.net/v1" % eid
    return {"ranura": eid, "id": eid, "proveedor": ia_proveedores.PROVEEDOR_ENTRADA[eid],
            "nombre": ia_proveedores.NOMBRE_ENTRADA[eid], "url": "", "chat": chat,
            "modelos_url": chat + "/models", "key": "clave-" + eid, "modelo": "modelo-" + eid,
            "cuota": cuota, "activa": activa, "preferida": preferida}


class Datos(unittest.TestCase):
    """ia_proveedores: fichas, orden del reparto y migración, sin red."""

    def test_fichas_sin_configurar(self):
        for eid in ia_proveedores.ENTRADAS:
            r = ia_proveedores.entrada(eid, lambda c: "")
            self.assertEqual((r["ranura"], r["key"], r["modelo"], r["activa"], r["preferida"]),
                             (eid, "", "", True, False))
            self.assertEqual(r["cuota"], ia_proveedores.CUOTA_ENTRADA[eid])
            self.assertFalse(ia_proveedores.en_reparto(r))
        self.assertIsNone(ia_proveedores.entrada("principal", lambda c: ""))
        # las claves de las fichas van cifradas
        for eid in ("opencode", "openrouter", "ollama", "otro"):
            self.assertIn("IA_%s_KEY" % eid.upper(), ia_proveedores.SECRETOS)

    def test_orden_por_porcentaje_restante(self):
        lista = [ficha("groq", 90), ficha("opencode", 45), ficha("openrouter", 10)]
        gastadas = {"groq": 45, "opencode": 9, "openrouter": 1}          # 50 %, 80 %, 90 %
        orden = ia_proveedores.ordenar_reparto(lista, lambda r: gastadas[r["ranura"]], lambda r: False)
        self.assertEqual([r["ranura"] for r in orden], ["openrouter", "opencode", "groq"])

    def test_preferida_primero_mientras_tenga_cupo(self):
        lista = [ficha("groq", 10), ficha("ollama", 10, preferida=True)]
        gastadas = {"groq": 0, "ollama": 9}
        orden = ia_proveedores.ordenar_reparto(lista, lambda r: gastadas[r["ranura"]], lambda r: False)
        self.assertEqual(orden[0]["ranura"], "ollama")
        gastadas["ollama"] = 10                                           # sin cupo: va al final
        orden = ia_proveedores.ordenar_reparto(lista, lambda r: gastadas[r["ranura"]], lambda r: False)
        self.assertEqual([r["ranura"] for r in orden], ["groq", "ollama"])

    def test_cualquier_ia_puede_ser_preferida(self):
        """Tipo: nueva (el user, 2026-12-27): antes solo Ollama y Otro; entre preferidas manda el %."""
        conf = {"IA_REPARTO_MIGRADO": "1"}
        for eid in ia_proveedores.ENTRADAS:
            conf[ia_proveedores.CAMPOS_ENTRADA[eid]["preferida"]] = "1"
            self.assertTrue(ia_proveedores.entrada(eid, lambda c: conf.get(c, ""))["preferida"], eid)
        self.assertTrue(all(x["preferible"] for x in ia_proveedores.lista_entradas()))
        lista = [ficha("groq", 10, preferida=True), ficha("opencode", 10, preferida=True), ficha("openrouter", 10)]
        gastadas = {"groq": 6, "opencode": 1, "openrouter": 0}
        orden = ia_proveedores.ordenar_reparto(lista, lambda r: gastadas[r["ranura"]], lambda r: False)
        self.assertEqual([r["ranura"] for r in orden], ["opencode", "groq", "openrouter"])

    def test_pausada_al_final(self):
        lista = [ficha("groq"), ficha("opencode")]
        orden = ia_proveedores.ordenar_reparto(lista, lambda r: 0, lambda r: r["ranura"] == "groq")
        self.assertEqual([r["ranura"] for r in orden], ["opencode", "groq"])

    def test_apagada_no_entra(self):
        self.assertFalse(ia_proveedores.en_reparto(ficha("groq", activa=False)))
        self.assertTrue(ia_proveedores.en_reparto(ficha("groq")))

    def test_migracion_groq_principal_y_opencode_de_respaldo(self):
        """El caso del .149: Groq de principal y OpenCode de respaldo sin modelo."""
        conf = {"GROQ_API_KEY": "gsk_x", "GROQ_MODEL": "m-groq", "IA_PRINCIPAL_CUOTA": "80",
                "IA_RESPALDO_PROVEEDOR": "opencode", "IA_RESPALDO_KEY": "clave-oc"}
        leer = lambda c: conf.get(c, "")                                   # noqa: E731
        # antes de migrar ya se lee lo viejo
        self.assertEqual(ia_proveedores.entrada("opencode", leer)["key"], "clave-oc")
        self.assertEqual(ia_proveedores.alias("respaldo", leer), "opencode")
        self.assertEqual(ia_proveedores.alias("principal", leer), "groq")
        escrito = {}

        def guardar(c, v):
            escrito[c] = v
            conf[c] = v
            return True
        self.assertTrue(ia_proveedores.migrar(leer, guardar))
        self.assertEqual(escrito, {"IA_OPENCODE_KEY": "clave-oc", "IA_GROQ_CUOTA": "80",
                                   ia_proveedores.MIGRADO: "1"})
        # nada de lo viejo se borra
        for c in ("GROQ_API_KEY", "GROQ_MODEL", "IA_RESPALDO_PROVEEDOR", "IA_RESPALDO_KEY"):
            self.assertTrue(conf[c])
        g, o = ia_proveedores.entrada("groq", leer), ia_proveedores.entrada("opencode", leer)
        self.assertEqual((g["key"], g["modelo"], g["cuota"], ia_proveedores.en_reparto(g)), ("gsk_x", "m-groq", 80, True))
        self.assertEqual((o["key"], o["modelo"], ia_proveedores.en_reparto(o)), ("clave-oc", "", False))
        # una segunda vez no escribe nada
        escrito.clear()
        self.assertTrue(ia_proveedores.migrar(leer, guardar))
        self.assertEqual(escrito, {})

    def test_migracion_principal_no_groq_y_ollama(self):
        conf = {"IA_PRINCIPAL_PROVEEDOR": "opencode", "GROQ_API_KEY": "clave-oc", "GROQ_MODEL": "m-oc",
                "IA_RESPALDO_PROVEEDOR": "otro", "IA_RESPALDO_URL": "http://10.0.0.5:11434/v1",
                "IA_RESPALDO_KEY": "ollama", "IA_RESPALDO_MODEL": "qwen3:4b"}
        leer = lambda c: conf.get(c, "")                                   # noqa: E731

        def guardar(c, v):
            conf[c] = v
            return True
        self.assertEqual(ia_proveedores.entrada("groq", leer)["key"], "")  # no es de Groq
        self.assertTrue(ia_proveedores.migrar(leer, guardar))
        self.assertEqual((conf["IA_OPENCODE_KEY"], conf["IA_OPENCODE_MODEL"]), ("clave-oc", "m-oc"))
        self.assertEqual((conf["IA_OLLAMA_URL"], conf["IA_OLLAMA_KEY"], conf["IA_OLLAMA_MODEL"]),
                         ("http://10.0.0.5:11434/v1", "ollama", "qwen3:4b"))
        self.assertEqual((conf["GROQ_API_KEY"], conf["GROQ_MODEL"]), ("", ""))   # copiada antes a OpenCode
        self.assertTrue(ia_proveedores.en_reparto(ia_proveedores.entrada("opencode", leer)))
        self.assertTrue(ia_proveedores.en_reparto(ia_proveedores.entrada("ollama", leer)))
        self.assertFalse(ia_proveedores.en_reparto(ia_proveedores.entrada("groq", leer)))

    def test_migracion_sin_clave_maestra_se_reintenta(self):
        conf = {"GROQ_API_KEY": "gsk_x", "IA_RESPALDO_PROVEEDOR": "openrouter", "IA_RESPALDO_KEY": "k"}
        leer = lambda c: conf.get(c, "")                                   # noqa: E731
        self.assertFalse(ia_proveedores.migrar(leer, lambda c, v: False if c.endswith("_KEY") else True))
        self.assertNotIn(ia_proveedores.MIGRADO, conf)
        self.assertEqual(ia_proveedores.entrada("openrouter", leer)["key"], "k")   # se sigue leyendo lo viejo


class Reparto(unittest.TestCase):
    """_ia_chat sobre varias IAs: % restante, preferida, 429, todas agotadas y contadores."""

    def setUp(self):
        self.panel = PanelP()
        self.addCleanup(self.panel.cerrar)
        self.d = self.panel.d
        self.d.ia_dominios._PAUSA.clear()
        self.addCleanup(self.d.ia_dominios._PAUSA.clear)
        limpiar_averias(self.d)
        self.addCleanup(limpiar_averias, self.d)

    def _con(self, *fichas):
        tabla = {x["ranura"]: x for x in fichas}
        return mock.patch.object(self.d, "ia_ranura", side_effect=lambda n: tabla.get(n))

    def _estado(self, **campos):
        self.d._ia_guardar_estado(dict({"dia": time.strftime("%Y-%m-%d"), "reparto": 1}, **campos))

    def _urls(self, fallan=()):
        urls = []

        def abrir(req, timeout=None):
            urls.append(req.full_url.split("//")[1].split(".")[0])
            if urls[-1] in fallan:
                raise error_429(req.full_url)
            return respuesta(CHAT_OK)
        return urls, abrir

    def test_va_a_la_de_mas_cupo_restante(self):
        self._estado(gastadas=5, gastadas_opencode=2)                    # groq 50 %, opencode 80 %
        urls, abrir = self._urls()
        with self._con(ficha("groq"), ficha("opencode")), \
                mock.patch.object(self.d.urllib.request, "urlopen", side_effect=abrir):
            self.assertEqual(self.d._ia_chat({"messages": []})[1]["ranura"], "opencode")
        self.assertEqual(urls, ["opencode"])

    def test_preferida_primero(self):
        self._estado(gastadas_ollama=8)                                  # ollama 20 %, groq 100 %
        urls, abrir = self._urls()
        with self._con(ficha("groq"), ficha("ollama", preferida=True)), \
                mock.patch.object(self.d.urllib.request, "urlopen", side_effect=abrir):
            self.assertEqual(self.d._ia_chat({"messages": []})[1]["ranura"], "ollama")

    def test_429_pausa_solo_esa_y_pasa_a_la_siguiente(self):
        urls, abrir = self._urls(fallan=("groq",))
        with self._con(ficha("groq"), ficha("opencode"), ficha("openrouter")), \
                mock.patch.object(self.d.urllib.request, "urlopen", side_effect=abrir):
            self.assertEqual(self.d._ia_chat({"messages": []})[1]["ranura"], "opencode")
            self.assertEqual(urls, ["groq", "opencode"])
            self.assertGreater(self.d.ia_dominios.pausa_restante("groq"), 0)
            self.assertEqual(self.d.ia_dominios.pausa_restante("opencode"), 0)
            self.assertEqual(self.d.ia_dominios.pausa_restante("openrouter"), 0)
            # ahora OpenCode tiene menos % que OpenRouter: la siguiente va a OpenRouter
            urls.clear()
            self.assertEqual(self.d._ia_chat({"messages": []})[1]["ranura"], "openrouter")
            self.assertEqual(urls, ["openrouter"])
            est = self.d._ia_estado()
            self.assertEqual((est.get("atendidas_opencode"), est.get("atendidas_openrouter")), (1, 1))

    def test_todas_agotadas_no_pregunta(self):
        self._estado(gastadas=10, gastadas_opencode=10)
        with self._con(ficha("groq"), ficha("opencode")), \
                mock.patch.object(self.d.urllib.request, "urlopen") as abrir:
            self.assertEqual(self.d._ia_chat({"messages": []}), (None, None))
            abrir.assert_not_called()
            self.assertFalse(self.d.ia_con_cupo())
            self.assertEqual(self.d.ia_restantes(), 0)

    def test_apagada_no_recibe_consultas(self):
        urls, abrir = self._urls()
        with self._con(ficha("groq", activa=False), ficha("opencode")), \
                mock.patch.object(self.d.urllib.request, "urlopen", side_effect=abrir):
            self.d._ia_chat({"messages": []})
            self.d._ia_chat({"messages": []})
        self.assertEqual(urls, ["opencode", "opencode"])

    def test_contadores_de_hoy_pasan_a_su_ficha(self):
        self.assertTrue(self.d._feeds_conf_set("IA_RESPALDO_PROVEEDOR", "opencode"))
        self.d._ia_guardar_estado({"dia": time.strftime("%Y-%m-%d"), "gastadas": 7, "gastadas_respaldo": 3})
        est = self.d._ia_estado()
        self.assertEqual((est["gastadas"], est["gastadas_opencode"]), (7, 3))
        self.assertNotIn("gastadas_respaldo", est)


    def _fallan(self, errores):
        """`errores` = {ia: excepción}; las demás contestan bien."""
        urls = []

        def abrir(req, timeout=None):
            urls.append(req.full_url.split("//")[1].split(".")[0])
            if urls[-1] in errores:
                raise errores[urls[-1]]
            return respuesta(CHAT_OK)
        return urls, abrir

    def test_fallo_de_cuenta_saca_a_esa_ia_del_reparto(self):
        """Tipo: error (el user, 2026-12-26). Un 402 de saldo de OpenCode: la consulta la contesta la
        siguiente, OpenCode sale del reparto con el motivo, el intento no gasta su cupo y la siguiente
        consulta ya no la prueba."""
        self._estado(gastadas=5)                                         # groq 50 %: opencode va primero
        urls, abrir = self._fallan({"opencode": error_http(402, "Insufficient balance for this model")})
        oc = dict(ficha("opencode"), chat="https://opencode.ai/inference/openai/v1")
        with self._con(ficha("groq"), oc), \
                mock.patch.object(self.d.urllib.request, "urlopen", side_effect=abrir):
            self.assertEqual(self.d._ia_chat({"messages": []})[1]["ranura"], "groq")
            self.assertEqual(urls, ["opencode", "groq"])
            a = self.d.ia_dominios.averia("opencode")
            self.assertEqual((a["motivo"], a["codigo"]), (ia_proveedores.OPENCODE_SIN_SALDO, 402))
            self.assertAlmostEqual(a["hasta"] - time.time(), ia_proveedores.AVERIA_REINTENTO, delta=5)
            self.assertEqual(int(self.d._ia_estado().get("gastadas_opencode", 0)), 0)   # no cuenta
            self.assertEqual(self.d.ia_dominios.pausa_restante("opencode"), 0)          # no es un 429
            self.assertEqual([r["ranura"] for r in self.d.ia_ranuras_utiles()], ["groq"])
            urls.clear()
            self.d._ia_chat({"messages": []})
            self.assertEqual(urls, ["groq"])

    def test_402_de_otro_proveedor_no_habla_de_opencode(self):
        self._estado(gastadas=5)                                         # groq 50 %: openrouter primero
        urls, abrir = self._fallan({"openrouter": error_http(402, "Insufficient credits")})
        with self._con(ficha("openrouter"), ficha("groq")), \
                mock.patch.object(self.d.urllib.request, "urlopen", side_effect=abrir):
            self.assertEqual(self.d._ia_chat({"messages": []})[1]["ranura"], "groq")
        self.assertEqual(self.d.ia_dominios.averia("openrouter")["motivo"],
                         "OpenRouter respondió HTTP 402: Insufficient credits")

    def test_todas_averiadas_no_pregunta_y_lo_dice(self):
        urls, abrir = self._fallan({"groq": error_http(401, "Invalid API Key"),
                                    "opencode": error_http(404, "model not found")})
        with self._con(ficha("groq"), ficha("opencode")), \
                mock.patch.object(self.d.urllib.request, "urlopen", side_effect=abrir):
            self.assertEqual(self.d._ia_chat({"messages": []}), (None, None))
            self.assertEqual(sorted(urls), ["groq", "opencode"])
            urls.clear()
            self.assertEqual(self.d._ia_chat({"messages": []}), (None, None))
            self.assertEqual(urls, [])
            self.assertFalse(self.d.ia_con_cupo())

    def test_reintento_a_la_hora_y_reparar(self):
        urls, abrir = self._fallan({})
        with self._con(ficha("groq"), ficha("opencode")), \
                mock.patch.object(self.d.urllib.request, "urlopen", side_effect=abrir):
            self.d.ia_dominios.averiar("opencode", "OpenCode respondió HTTP 401", 401)
            self.assertEqual([r["ranura"] for r in self.d.ia_ranuras_utiles()], ["groq"])
            # pasada la hora vuelve sola al reparto (si vuelve a fallar, otra hora fuera)
            self.d.ia_dominios.averiar("opencode", "OpenCode respondió HTTP 401", 401, reintento=-1)
            self.assertIsNone(self.d.ia_dominios.averia("opencode"))
            self.assertIn("opencode", [r["ranura"] for r in self.d.ia_ranuras_utiles()])
            # y reparar (guardar clave/modelo, «Comprobar» bien o una respuesta buena) la devuelve ya
            self.d.ia_dominios.averiar("opencode", "OpenCode respondió HTTP 401", 401)
            self.d.ia_dominios.reparar("opencode")
            self.assertIn("opencode", [r["ranura"] for r in self.d.ia_ranuras_utiles()])

    def test_respuesta_buena_repara(self):
        self.d.ia_dominios.averiar("opencode", "x", 401, reintento=-1)   # le toca el reintento
        urls, abrir = self._fallan({})
        with self._con(ficha("opencode")), \
                mock.patch.object(self.d.urllib.request, "urlopen", side_effect=abrir):
            self.assertEqual(self.d._ia_chat({"messages": []})[1]["ranura"], "opencode")
        self.assertNotIn("opencode", self.d.ia_dominios._averias_leer())

    def test_5xx_y_timeout_pasan_a_la_siguiente_sin_sacarla(self):
        self._estado(gastadas=5)                                         # opencode primero
        urls, abrir = self._fallan({"opencode": error_http(503, "upstream unavailable")})
        with self._con(ficha("groq"), ficha("opencode")), \
                mock.patch.object(self.d.urllib.request, "urlopen", side_effect=abrir):
            self.assertEqual(self.d._ia_chat({"messages": []})[1]["ranura"], "groq")
        self.assertEqual(urls, ["opencode", "groq"])
        self.assertIsNone(self.d.ia_dominios.averia("opencode"))
        self.assertEqual(self.d.ia_dominios.pausa_restante("opencode"), 0)
        self.assertEqual(int(self.d._ia_estado().get("gastadas_opencode", 0)), 1)   # el intento sí cuenta
        urls, abrir = self._fallan({"opencode": TimeoutError("timed out")})
        with self._con(ficha("groq"), ficha("opencode")), \
                mock.patch.object(self.d.urllib.request, "urlopen", side_effect=abrir):
            self.assertEqual(self.d._ia_chat({"messages": []})[1]["ranura"], "groq")
        self.assertEqual(urls, ["opencode", "groq"])
        self.assertIsNone(self.d.ia_dominios.averia("opencode"))


class Averias(unittest.TestCase):
    """Qué fallos sacan a una IA del reparto (ia_proveedores.es_averia) y el lote de dominios."""

    def test_tabla_de_codigos(self):
        casos = [(401, "", True), (402, "", True), (403, "error code: 1010", True), (404, "", True),
                 (302, "", True), (307, "", True),
                 (400, "Request is missing x-opencode-session and cannot be routed", True),
                 (400, "model `foo` does not exist", True),
                 (400, "model_not_found The model `viejo` has been decommissioned", True),
                 (400, "invalid_request_error param=reasoning_format reasoning_format is not supported", True),
                 (400, "This model's maximum context length is 8192 tokens", False),
                 (400, "Request too large for model", False),
                 # 2026-12-27: un JSON mal cerrado en UNA respuesta (Groq) no es la cuenta
                 (400, "json_validate_failed invalid_request_error Failed to validate JSON. Please adjust "
                       "your prompt. See 'failed_generation' for more details.", False),
                 (400, "Failed to validate JSON. Please adjust your prompt.", False),
                 (400, "Generated JSON does not match the expected schema", False),
                 (400, "content filter triggered", False), (400, "", False),
                 (403, "Your input was flagged by moderation", False),
                 (403, "Forbidden", True),
                 (429, "", False), (500, "", False), (502, "", False), (503, "", False), (None, "", False),
                 (True, "", False), ("401", "", False)]
        for codigo, detalle, esperado in casos:
            self.assertEqual(ia_proveedores.es_averia(codigo, detalle), esperado, (codigo, detalle))

    def test_textos_de_opencode(self):
        self.assertEqual(ia_proveedores.texto_opencode(400, "Request is missing x-opencode-session"),
                         ia_proveedores.GO_SOLO_AGENTES)
        self.assertEqual(ia_proveedores.texto_opencode(402, "Insufficient balance"), ia_proveedores.OPENCODE_SIN_SALDO)
        self.assertEqual(ia_proveedores.texto_opencode(401, "Invalid API Key"), "")
        self.assertEqual(ia_proveedores.texto_opencode(402, "Insufficient credits", "https://openrouter.ai/api/v1"), "")
        self.assertEqual(ia_proveedores.texto_opencode(402, "Insufficient balance", "https://opencode.ai/inference/openai/v1"),
                         ia_proveedores.OPENCODE_SIN_SALDO)

    def test_en_reparto_mira_la_averia(self):
        r = ficha("groq")
        self.assertTrue(ia_proveedores.en_reparto(r))
        r["averia"] = {"motivo": "x", "codigo": 401, "hasta": int(time.time()) + 60}
        self.assertFalse(ia_proveedores.en_reparto(r))

    def test_lote_de_dominios_salta_la_averiada_y_devuelve_el_cupo(self):
        import ia_dominios
        import tempfile
        viejo = ia_dominios.AVERIAS_RUTA
        ia_dominios.AVERIAS_RUTA = None
        ia_dominios._AVERIAS.clear()
        ia_dominios._PAUSA.clear()

        def limpiar():
            ia_dominios._AVERIAS.clear()
            ia_dominios.AVERIAS_RUTA = viejo
        self.addCleanup(limpiar)
        llamadas, devueltas = [], []

        def abrir(req, timeout=None):
            quien = req.full_url.split("//")[1].split(".")[0]
            llamadas.append(quien)
            if quien == "groq":
                raise error_http(401, "Invalid API Key clave-groq", req.full_url)
            mensaje = json.loads(json.loads(req.data)["messages"][1]["content"])
            datos = {d: {"veredicto": "dudoso", "motivo": "Sin certeza"} for d in mensaje["dominios"]}
            return respuesta({"choices": [{"message": {"content": json.dumps({"dominios": datos})}}]})

        def prov(eid):
            return {"ranura": eid, "nombre": ia_proveedores.NOMBRE_ENTRADA[eid], "url": "https://%s.example.net/v1" % eid,
                    "key": "clave-" + eid, "modelo": "m", "reservar": lambda: True,
                    "devolver": lambda: devueltas.append(eid)}
        with tempfile.TemporaryDirectory() as carpeta, \
                mock.patch.object(ia_dominios.urllib.request, "urlopen", side_effect=abrir):
            ruta = os.path.join(carpeta, "cache.json")
            res = ia_dominios.revisar(["uno.example.net"], "prueba", ruta=ruta, timeout=1,
                                      proveedores=[prov("groq"), prov("opencode")])
            self.assertEqual(set(res), {"uno.example.net"})
            self.assertEqual((llamadas, devueltas), (["groq", "opencode"], ["groq"]))
            a = ia_dominios.averia("groq")
            self.assertEqual(a["codigo"], 401)
            self.assertNotIn("clave-groq", a["motivo"])                      # la clave nunca sale
            llamadas.clear()
            ia_dominios.revisar(["dos.example.net"], "prueba", ruta=ruta, timeout=1,
                                proveedores=[prov("groq"), prov("opencode")])
            self.assertEqual(llamadas, ["opencode"])                        # la averiada ni se prueba


class ApiReparto(unittest.TestCase):
    """Interruptor «En el reparto» (todas a la vez), contador recortado y mensajes viejos limpios."""

    def setUp(self):
        self.panel = PanelP()
        self.addCleanup(self.panel.cerrar)
        self.cookie = self.panel.entrar("ana")
        self.d = self.panel.d
        self.d.ia_dominios._PAUSA.clear()
        self.addCleanup(self.d.ia_dominios._PAUSA.clear)
        limpiar_averias(self.d)
        self.addCleanup(limpiar_averias, self.d)

    def pedir(self, ruta, cuerpo, metodo="PUT"):
        conexion = http.client.HTTPConnection("127.0.0.1", self.panel.puerto, timeout=30)
        conexion.request(metodo, ruta, json.dumps(cuerpo),
                         {"Content-Type": "application/json", "Cookie": self.cookie})
        r = conexion.getresponse()
        estado, datos = r.status, json.loads(r.read())
        conexion.close()
        return estado, datos

    def ia(self):
        return self.pedir("/api/v1/ajustes/feeds", {}, "GET")[1]["ia"]

    @staticmethod
    def abrir(req, timeout=None):
        if req.full_url.endswith("/models"):
            return respuesta({"data": [{"id": "modelo-a"}]})
        return respuesta(CHAT_OK)

    def test_todas_en_el_reparto_a_la_vez_y_apagar_una(self):
        base = "/api/v1/ajustes/ia/"
        with mock.patch.object(self.d.urllib.request, "urlopen", side_effect=self.abrir):
            for eid, clave in (("groq", "gsk_prueba"), ("opencode", "clave-1"), ("openrouter", "clave-2")):
                estado, datos = self.pedir(base + eid, {"clave": clave, "modelo": "modelo-a"})
                self.assertEqual(estado, 200, datos)
        self.assertEqual(self.ia()["orden"], ["groq", "opencode", "openrouter"])
        estado, datos = self.pedir(base + "opencode/reparto", {"activa": False})
        self.assertEqual((estado, datos["mensaje"]), (200, "OpenCode queda fuera del reparto."))
        ia = self.ia()
        self.assertEqual(ia["orden"], ["groq", "openrouter"])
        oc = next(x for x in ia["ias"] if x["id"] == "opencode")
        self.assertEqual((oc["activa"], oc["en_reparto"], oc["tiene_clave"]), (False, False, True))
        self.assertEqual(self.pedir(base + "opencode/reparto", {"activa": True})[0], 200)
        self.assertEqual(self.ia()["orden"], ["groq", "opencode", "openrouter"])
        self.assertEqual(self.pedir(base + "opencode/reparto", {"activa": "no"})[0], 422)
        self.assertEqual(self.pedir(base + "opencode/reparto", {})[0], 422)
        self.assertEqual(self.pedir(base + "nada/reparto", {"activa": True})[0], 404)

    def test_contador_recortado_atendidas_y_mensajes_sin_ids(self):
        self.d._ia_guardar_estado({"dia": time.strftime("%Y-%m-%d"), "reparto": 1, "gastadas_opencode": 60,
                                   "atendidas_opencode": 40})
        with mock.patch.object(self.d.urllib.request, "urlopen", side_effect=self.abrir):
            self.assertEqual(self.pedir("/api/v1/ajustes/ia/opencode", {"clave": "clave-1", "modelo": "modelo-a"})[0], 200)
        self.d.claves_estado_set("ia_modelo_opencode", "invalida",
                                 "Rate limit in organization `org_01abcdefghijklmnopqrstuv` (user_AbCdEf123456)")
        oc = next(x for x in self.ia()["ias"] if x["id"] == "opencode")
        self.assertEqual((oc["gastadas"], oc["cuota"], oc["atendidas"]), (45, 45, 40))   # nunca «60 de 45»
        self.assertNotIn("org_01abcdefghijklmnopqrstuv", oc["modelo_estado"]["msg"])
        self.assertNotIn("user_AbCdEf123456", oc["modelo_estado"]["msg"])

    def test_ficha_fuera_del_reparto_por_error_y_guardar_la_arregla(self):
        base = "/api/v1/ajustes/ia/"
        with mock.patch.object(self.d.urllib.request, "urlopen", side_effect=self.abrir):
            for eid, clave in (("groq", "gsk_prueba"), ("opencode", "clave-1")):
                self.assertEqual(self.pedir(base + eid, {"clave": clave, "modelo": "modelo-a"})[0], 200)
        self.d.ia_dominios.averiar("opencode", ia_proveedores.OPENCODE_SIN_SALDO, 402)
        ia = self.ia()
        oc = next(x for x in ia["ias"] if x["id"] == "opencode")
        self.assertEqual(ia["orden"], ["groq"])
        self.assertEqual((oc["activa"], oc["en_reparto"]), (True, False))      # el interruptor no se toca
        self.assertEqual((oc["averia"]["motivo"], oc["averia"]["codigo"]), (ia_proveedores.OPENCODE_SIN_SALDO, 402))
        self.assertTrue(oc["averia"]["hasta"])
        self.assertNotIn("clave-1", json.dumps(ia))
        self.assertIsNone(next(x for x in ia["ias"] if x["id"] == "groq")["averia"])
        with mock.patch.object(self.d.urllib.request, "urlopen", side_effect=self.abrir):
            self.assertEqual(self.pedir(base + "opencode", {"clave": "clave-2"})[0], 200)
        ia = self.ia()
        self.assertEqual(ia["orden"], ["groq", "opencode"])
        self.assertIsNone(next(x for x in ia["ias"] if x["id"] == "opencode")["averia"])

    def test_migracion_desde_la_api(self):
        """Con Groq de principal y OpenCode de respaldo (como el .149), el GET ya enseña las dos fichas
        y lo viejo sigue en feeds.conf."""
        d = self.d
        for c, v in (("GROQ_API_KEY", "gsk_x"), ("GROQ_MODEL", "m-groq"), ("IA_RESPALDO_PROVEEDOR", "opencode"),
                     ("IA_RESPALDO_KEY", "clave-oc")):
            self.assertTrue(d._feeds_conf_set(c, v))
        ia = self.ia()
        fichas = {x["id"]: x for x in ia["ias"]}
        self.assertEqual((fichas["groq"]["modelo"], fichas["groq"]["en_reparto"]), ("m-groq", True))
        self.assertEqual((fichas["opencode"]["tiene_clave"], fichas["opencode"]["modelo"],
                          fichas["opencode"]["en_reparto"]), (True, "", False))
        self.assertEqual(ia["orden"], ["groq"])
        self.assertEqual(d._feeds_conf_get(ia_proveedores.MIGRADO), "1")
        self.assertEqual(d._feeds_conf_get("IA_OPENCODE_KEY"), "clave-oc")
        self.assertEqual(d._feeds_conf_get("IA_RESPALDO_KEY"), "clave-oc")       # nada se borra
        self.assertNotIn("clave-oc", json.dumps(ia))


if __name__ == "__main__":
    unittest.main()
