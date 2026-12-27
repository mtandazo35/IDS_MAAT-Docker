"""Fallos de UNA consulta frente a averías de la IA (el user, 2026-12-27).

Tipo: error. Un 400 «Failed to validate JSON» de Groq (gpt-oss cortó el JSON en una respuesta) sacaba a
Groq una hora del reparto como si la cuenta estuviera mal, y con ella fuera el panel se quedaba sin IA.
Ahora solo es avería lo que dice que la cuenta o la configuración está mal; el JSON mal cerrado, la
moderación, una respuesta vacía o un corte a media respuesta son fallos de esa consulta: se repite sin
modo JSON (una vez) o pasa a la siguiente IA, y la IA sigue en el reparto. Además: «780ms» son 0,78 s,
«Comprobar modelo» con 429/5xx no marca el modelo como inválido, el aviso de «ninguna IA» dice la verdad
y la prueba de la ruta antigua de Groq la devuelve al reparto.
Datos de ejemplo: example.net, claves falsas.
"""
import http.client
import io
import json
import os
import sys
import tempfile
import time
import unittest
import urllib.error
from unittest import mock

AQUI = os.path.dirname(os.path.abspath(__file__))
LIB = os.path.join(os.path.dirname(AQUI), "images", "panel", "rootfs", "usr", "local", "lib", "ids-panel")
for ruta in (AQUI, LIB):
    if ruta not in sys.path:
        sys.path.insert(0, ruta)

import ia_dominios  # noqa: E402
import ia_esquema  # noqa: E402
import ia_proveedores  # noqa: E402
from fixtures.panel2._dash_p import PanelP  # noqa: E402

CHAT_OK = {"choices": [{"message": {"content": '{"ok": true}'}}]}
JSON_FALLIDO = {"error": {"message": "Failed to validate JSON. Please adjust your prompt. See 'failed_generation' "
                                     "for more details.", "type": "invalid_request_error",
                          "code": "json_validate_failed", "failed_generation": "{\"ok\": tr"}}


def respuesta(obj):
    return io.BytesIO(json.dumps(obj).encode())


def error_cuerpo(codigo, cuerpo, url="https://example.net", cabeceras=None):
    return urllib.error.HTTPError(url, codigo, "x", cabeceras or {}, io.BytesIO(json.dumps(cuerpo).encode()))


def error_http(codigo, mensaje, url="https://example.net"):
    return error_cuerpo(codigo, {"error": {"message": mensaje}}, url)


def ficha(eid, cuota=10, activa=True, chat=None):
    chat = chat or "https://%s.example.net/v1" % eid
    return {"ranura": eid, "id": eid, "proveedor": ia_proveedores.PROVEEDOR_ENTRADA[eid],
            "nombre": ia_proveedores.NOMBRE_ENTRADA[eid], "url": "", "chat": chat,
            "modelos_url": chat + "/models", "key": "clave-" + eid, "modelo": "modelo-" + eid,
            "cuota": cuota, "activa": activa, "preferida": False}


def quien(req):
    return req.full_url.split("//")[1].split(".")[0]


class Clasificacion(unittest.TestCase):
    """ia_proveedores sin red."""

    def test_json_fallido_y_texto_completo(self):
        texto = ia_proveedores.texto_clasificar(json.dumps(JSON_FALLIDO))
        self.assertIn("json_validate_failed", texto)
        self.assertTrue(ia_proveedores.es_json_fallido(400, texto))
        self.assertFalse(ia_proveedores.es_averia(400, texto))
        self.assertFalse(ia_proveedores.es_json_fallido(500, texto))
        self.assertTrue(ia_proveedores.es_averia(400, ia_proveedores.texto_clasificar(
            json.dumps({"error": {"message": "x", "param": "reasoning_effort", "code": "unsupported_parameter"}}))))
        self.assertEqual(ia_proveedores.texto_clasificar("error code: 1010"), "error code: 1010")

    def test_gpt_oss_en_groq_razona_poco_y_con_margen(self):
        groq = ia_proveedores.PROVEEDORES["groq"]["chat"]
        pet = {"max_tokens": 300, "response_format": {"type": "json_object"}}
        out = ia_proveedores.ajustar_peticion(pet, groq, "openai/gpt-oss-20b")
        self.assertEqual((out["reasoning_effort"], out["max_tokens"]), ("low", ia_proveedores.TOKENS_RAZONA))
        self.assertEqual(ia_proveedores.ajustar_peticion(pet, groq, "openai/gpt-oss-20b", minimo=4000)["max_tokens"], 4000)
        self.assertIs(ia_proveedores.ajustar_peticion(pet, groq, "llama-x"), pet)
        self.assertIs(ia_proveedores.ajustar_peticion(pet, "https://openrouter.ai/api/v1", "openai/gpt-oss-20b"), pet)
        self.assertNotIn("response_format", ia_proveedores.sin_formato(pet))
        self.assertIn("response_format", pet)                      # la original no se toca

    def test_objeto_json(self):
        self.assertTrue(ia_esquema.es_objeto_json('{"a": 1}'))
        self.assertTrue(ia_esquema.es_objeto_json('```json\n{"a": 1}\n```'))
        for malo in ("", "  ", "no", "[1]", None):
            self.assertFalse(ia_esquema.es_objeto_json(malo), malo)


class _Panel(unittest.TestCase):
    """Panel de prueba con la red simulada (sin pruebas propias)."""

    def setUp(self):
        self.panel = PanelP()
        self.addCleanup(self.panel.cerrar)
        self.d = self.panel.d
        self._limpiar()
        self.addCleanup(self._limpiar)
        self.cuerpos = []

    def _limpiar(self):
        for eid in ia_proveedores.ENTRADAS:
            self.d.ia_dominios.reparar(eid)
        self.d.ia_dominios._AVERIAS.clear()
        self.d.ia_dominios._PAUSA.clear()

    def _con(self, *fichas):
        tabla = {x["ranura"]: x for x in fichas}
        return mock.patch.object(self.d, "ia_ranura", side_effect=lambda n: tabla.get(n))

    def _estado(self, **campos):
        self.d._ia_guardar_estado(dict({"dia": time.strftime("%Y-%m-%d"), "reparto": 1}, **campos))

    def _red(self, por_ia):
        """`por_ia` = {ia: [respuesta u excepción, ...]} en orden; sin lista, CHAT_OK."""
        urls = []

        def abrir(req, timeout=None):
            q = quien(req)
            urls.append(q)
            self.cuerpos.append((q, json.loads(req.data)))
            cola = por_ia.get(q)
            valor = cola.pop(0) if cola else CHAT_OK
            if isinstance(valor, BaseException):
                raise valor
            return respuesta(valor)
        return urls, mock.patch.object(self.d.urllib.request, "urlopen", side_effect=abrir)



class Chat(_Panel):
    """_ia_chat (fichas, plan, denuncias)."""

    PET = {"response_format": {"type": "json_object"}, "max_tokens": 100,
           "messages": [{"role": "system", "content": "s"}, {"role": "user", "content": "u"}]}

    def test_json_fallido_repite_sin_modo_json_en_la_misma_y_no_la_saca(self):
        urls, red = self._red({"groq": [error_cuerpo(400, JSON_FALLIDO)]})
        with self._con(ficha("groq")), red:
            txt, r = self.d._ia_chat(dict(self.PET))
        self.assertEqual((txt, r["ranura"], urls), ('{"ok": true}', "groq", ["groq", "groq"]))
        self.assertIn("response_format", self.cuerpos[0][1])
        self.assertNotIn("response_format", self.cuerpos[1][1])
        self.assertIsNone(self.d.ia_dominios.averia("groq"))
        self.assertEqual(int(self.d._ia_estado().get("atendidas_groq", 0)), 1)

    def test_json_fallido_dos_veces_pasa_a_la_siguiente_sin_sacarla(self):
        self._estado(gastadas_opencode=5)                       # groq 100 %, opencode 50 %: groq primero
        urls, red = self._red({"groq": [error_cuerpo(400, JSON_FALLIDO), error_cuerpo(400, JSON_FALLIDO)]})
        with self._con(ficha("groq"), ficha("opencode")), red:
            txt, r = self.d._ia_chat(dict(self.PET))
            self.assertIn("groq", [x["ranura"] for x in self.d.ia_ranuras_utiles()])   # sigue en el reparto
        self.assertEqual((r["ranura"], urls), ("opencode", ["groq", "groq", "opencode"]))
        self.assertIsNone(self.d.ia_dominios.averia("groq"))

    def test_moderacion_y_400_de_contenido_no_la_sacan(self):
        for error in (error_http(403, "Your input was flagged by moderation"), error_http(400, "content filter")):
            with self.subTest(codigo=error.code):
                self._limpiar()
                self._estado(gastadas_opencode=5)
                urls, red = self._red({"groq": [error]})
                with self._con(ficha("groq"), ficha("opencode")), red:
                    self.assertEqual(self.d._ia_chat(dict(self.PET))[1]["ranura"], "opencode")
                self.assertIsNone(self.d.ia_dominios.averia("groq"))

    def test_400_de_configuracion_si_la_saca(self):
        self._estado(gastadas_opencode=5)
        urls, red = self._red({"groq": [error_http(400, "The model `viejo` has been decommissioned")]})
        with self._con(ficha("groq"), ficha("opencode")), red:
            self.assertEqual(self.d._ia_chat(dict(self.PET))[1]["ranura"], "opencode")
        self.assertEqual(self.d.ia_dominios.averia("groq")["codigo"], 400)

    def test_respuesta_vacia_con_error_o_sin_json_pasa_a_la_siguiente(self):
        malas = ({"choices": [{"message": {"content": ""}}]},
                 {"error": {"message": "upstream error"}, "choices": []},
                 {"choices": [{"message": {"content": "no es json"}}]})
        for mala in malas:
            with self.subTest(mala=mala):
                self._limpiar()
                self._estado(gastadas_opencode=5)
                urls, red = self._red({"groq": [mala]})
                with self._con(ficha("groq"), ficha("opencode")), red:
                    self.assertEqual(self.d._ia_chat(dict(self.PET))[1]["ranura"], "opencode")
                est = self.d._ia_estado()
                self.assertEqual(int(est.get("atendidas_groq", 0)), 0)      # no cuenta como atendida
                self.assertEqual(int(est.get("atendidas_opencode", 0)), 1)
                self.assertIsNone(self.d.ia_dominios.averia("groq"))

    def test_corte_a_media_respuesta_pasa_a_la_siguiente(self):
        self._estado(gastadas_opencode=5)
        urls, red = self._red({"groq": [http.client.IncompleteRead(b"{\"cho")]})
        with self._con(ficha("groq"), ficha("opencode")), red:
            self.assertEqual(self.d._ia_chat(dict(self.PET))[1]["ranura"], "opencode")
        self.assertEqual(urls, ["groq", "opencode"])

    def test_reintento_del_esquema_va_a_otra_ia(self):
        self._estado(gastadas_opencode=5)                       # groq primero
        mala = {"choices": [{"message": {"content": json.dumps({"veredicto": "bloquear", "explicacion": "a"})}}]}
        buena = {"choices": [{"message": {"content": json.dumps({"veredicto": "sospechoso", "explicacion": "Hay señales."})}}]}
        urls, red = self._red({"groq": [mala, buena], "opencode": [buena]})
        with self._con(ficha("groq"), ficha("opencode")), red:
            d, error = ia_esquema.pedir(self.d._ia_chat, dict(self.PET), ia_esquema.FICHA)
        self.assertEqual((d["veredicto"], error, urls), ("sospechoso", None, ["groq", "opencode"]))

    def test_gpt_oss_en_groq_va_con_razonamiento_low(self):
        groq = dict(ficha("groq", chat=ia_proveedores.PROVEEDORES["groq"]["chat"]), modelo="openai/gpt-oss-20b")
        urls, red = self._red({})
        with self._con(groq), red:
            self.d._ia_chat(dict(self.PET))
        cuerpo = self.cuerpos[0][1]
        self.assertEqual((cuerpo["reasoning_effort"], cuerpo["max_tokens"]), ("low", ia_proveedores.TOKENS_RAZONA))


class Comprobar(_Panel):
    """«Comprobar modelo», guardar el modelo y la prueba antigua de Groq."""

    def test_429_no_marca_invalido_y_pausa(self):
        cabeceras = {"retry-after": "120"}
        urls, red = self._red({"opencode": [error_cuerpo(429, {"error": {"message": "Rate limit"}},
                                                         cabeceras=cabeceras)]})
        with self._con(ficha("opencode")), red:
            r = self.d.ia_probar_modelo_ranura("opencode")
        self.assertFalse(r["ok"])
        est = self.d.claves_estado().get("ia_modelo_opencode", {})
        self.assertEqual(est.get("estado"), "sin_comprobar")
        self.assertTrue(100 <= self.d.ia_dominios.pausa_restante("opencode") <= 120)
        self.assertIsNone(self.d.ia_dominios.averia("opencode"))

    def test_5xx_y_red_no_marcan_invalido(self):
        for error in (error_http(503, "busy"), urllib.error.URLError("sin ruta")):
            with self.subTest(error=type(error).__name__):
                urls, red = self._red({"opencode": [error]})
                with self._con(ficha("opencode")), red:
                    self.d.ia_probar_modelo_ranura("opencode")
                self.assertEqual(self.d.claves_estado()["ia_modelo_opencode"]["estado"], "sin_comprobar")

    def test_401_si_marca_invalido_y_saca(self):
        urls, red = self._red({"opencode": [error_http(401, "Invalid API Key")]})
        with self._con(ficha("opencode")), red:
            self.d.ia_probar_modelo_ranura("opencode")
        self.assertEqual(self.d.claves_estado()["ia_modelo_opencode"]["estado"], "invalida")
        self.assertEqual(self.d.ia_dominios.averia("opencode")["codigo"], 401)

    def test_json_fallido_se_repite_y_responde(self):
        urls, red = self._red({"groq": [error_cuerpo(400, JSON_FALLIDO)]})
        with self._con(ficha("groq")), red:
            r = self.d.ia_probar_modelo_ranura("groq")
        self.assertTrue(r["ok"], r)
        self.assertEqual(urls, ["groq", "groq"])

    def test_bien_sobre_una_averiada_la_devuelve(self):
        self.d.ia_dominios.averiar("opencode", "OpenCode respondió HTTP 401", 401)
        urls, red = self._red({})
        with self._con(ficha("opencode")), red:
            self.assertTrue(self.d.ia_probar_modelo_ranura("opencode")["ok"])
        self.assertIsNone(self.d.ia_dominios.averia("opencode"))

    def test_json_fallido_no_impide_guardar(self):
        self.assertFalse(self.d.ia_modelo_rechazado(False, "Groq respondió HTTP 400: Failed to validate JSON", 400,
                                                    False))
        self.assertTrue(self.d.ia_modelo_rechazado(False, "OpenCode respondió HTTP 400: x", 400, True))
        self.assertTrue(self.d.ia_modelo_rechazado(False, "x", 402, False))
        self.assertFalse(self.d.ia_modelo_rechazado(False, "x", 429, None))

    def test_prueba_antigua_de_groq_la_devuelve_al_reparto(self):
        self.d.ia_dominios.averiar("groq", "Groq respondió HTTP 401", 401)
        urls, red = self._red({})
        with mock.patch.object(self.d, "groq_key", return_value="clave-groq"), \
                mock.patch.object(self.d, "groq_modelo", return_value="modelo-groq"), red:
            self.assertTrue(self.d.groq_probar_modelo("modelo-groq")["ok"])
        self.assertIsNone(self.d.ia_dominios.averia("groq"))


class ReglaAnterior(_Panel):
    """Lo guardado con una regla anterior no se sigue enseñando tras actualizar."""

    def test_averia_sin_version_no_cuenta_y_la_nueva_si(self):
        dom = self.d.ia_dominios
        vieja = {"motivo": "Groq respondió HTTP 400: Failed to validate JSON", "codigo": 400,
                 "desde": 1, "hasta": int(time.time()) + 3000}
        for regla in (None, ia_proveedores.REGLA_AVERIAS - 1):
            with self.subTest(regla=regla):
                dom._averias_guardar({"groq": dict(vieja, **({} if regla is None else {"regla": regla}))})
                self.assertIsNone(dom.averia("groq"))
        dom.averiar("groq", "clave mala", 401)
        self.assertEqual(dom.averia("groq")["codigo"], 401)
        self.assertGreater(dom.averia("groq")["desde"], 1)      # no hereda la fecha de la vieja

    def test_modelo_invalido_guardado_antes_se_ensena_sin_comprobar(self):
        def vieja(msg, **extra):
            return dict({"estado": "invalida", "msg": msg, "ts": 1}, **extra)
        for msg in ("Groq respondió HTTP 429: Rate limit reached", "OpenRouter respondió HTTP 503: busy",
                    "No se pudo contactar con Groq o se agotó el tiempo de espera",
                    "Groq respondió HTTP 400: Failed to validate JSON",
                    "OpenRouter respondió HTTP 403: flagged by moderation"):
            with self.subTest(msg=msg):
                self.assertEqual(self.d.ia_estado_modelo(vieja(msg))["estado"], "sin_comprobar")
        for msg in ("OpenRouter respondió HTTP 401: User not found.",
                    "Groq respondió HTTP 400: The model has been decommissioned",
                    "Ese modelo no es de chat"):
            with self.subTest(msg=msg):
                self.assertEqual(self.d.ia_estado_modelo(vieja(msg))["estado"], "invalida")
        actual = vieja("Groq respondió HTTP 429: x", regla=ia_proveedores.REGLA_AVERIAS)
        self.assertEqual(self.d.ia_estado_modelo(actual)["estado"], "invalida")

    def test_la_version_solo_se_anota_en_las_comprobaciones_de_modelo(self):
        self.d.claves_estado_set("ia_modelo_opencode", "valida", "ok")
        self.d.claves_estado_set("ia_opencode", "valida", "ok")
        est = self.d.claves_estado()
        self.assertEqual(est["ia_modelo_opencode"]["regla"], ia_proveedores.REGLA_AVERIAS)
        self.assertNotIn("regla", est["ia_opencode"])


class Aviso(_Panel):
    """El texto de «ninguna IA disponible» de la API según el estado real."""

    def test_todas_fuera_por_error(self):
        self.d.ia_dominios.averiar("groq", "Groq respondió HTTP 401", 401)
        self.d.ia_dominios.averiar("opencode", "sin saldo", 402)
        fichas = [dict(ficha("groq"), averia={"motivo": "x", "codigo": 401}),
                  dict(ficha("opencode"), averia={"motivo": "y", "codigo": 402})]
        with mock.patch.object(self.d, "ia_fichas", return_value=fichas), \
                mock.patch.object(self.d, "ia_ranuras_utiles", return_value=[]):
            txt = self.d.ia_no_disponible_txt()
        self.assertIn("quedaron fuera por un error (Groq, OpenCode)", txt)
        self.assertIn("Comprobar modelo", txt)

    def test_todas_en_pausa_apagadas_o_sin_configurar(self):
        fichas = [ficha("groq"), ficha("opencode")]
        self.d.ia_dominios.pausar(600, "groq")
        self.d.ia_dominios.pausar(900, "opencode")
        with mock.patch.object(self.d, "ia_fichas", return_value=fichas), \
                mock.patch.object(self.d, "ia_ranuras_utiles", return_value=fichas):
            self.assertRegex(self.d.ia_no_disponible_txt(), r"en pausa por límite \(429\); la primera se reanuda a las \d\d:\d\d")
        with mock.patch.object(self.d, "ia_fichas", return_value=[ficha("groq", activa=False)]), \
                mock.patch.object(self.d, "ia_ranuras_utiles", return_value=[]):
            self.assertIn("apagadas", self.d.ia_no_disponible_txt())
        with mock.patch.object(self.d, "ia_fichas", return_value=[]), \
                mock.patch.object(self.d, "ia_ranuras_utiles", return_value=[]):
            self.assertIn("falta la clave o el modelo", self.d.ia_no_disponible_txt())


class Dominios(unittest.TestCase):
    """ia_dominios.revisar con varias IAs."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ruta = os.path.join(self.tmp.name, "cache.json")
        viejo = ia_dominios.AVERIAS_RUTA
        ia_dominios.AVERIAS_RUTA = None
        ia_dominios._AVERIAS.clear()
        ia_dominios._PAUSA.clear()

        def limpiar():
            ia_dominios._AVERIAS.clear()
            ia_dominios._PAUSA.clear()
            ia_dominios.AVERIAS_RUTA = viejo
        self.addCleanup(limpiar)
        p = mock.patch.object(ia_dominios.sys, "stderr", io.StringIO())
        self.err = p.start()
        self.addCleanup(p.stop)
        self.cuerpos = []

    def prov(self, eid):
        return {"ranura": eid, "nombre": ia_proveedores.NOMBRE_ENTRADA[eid], "url": "https://%s.example.net/v1" % eid,
                "key": "clave-" + eid, "modelo": "m", "reservar": lambda: True}

    def _red(self, por_ia):
        """`por_ia` = {ia: «bien» | «mal» | [valores en orden]}: «bien» contesta el lote, «mal» fuera del esquema."""
        llamadas = []

        def abrir(req, timeout=None):
            q = quien(req)
            llamadas.append(q)
            cuerpo = json.loads(req.data)
            self.cuerpos.append((q, cuerpo))
            modo = por_ia.get(q, "bien")
            if isinstance(modo, list):
                modo = modo.pop(0) if modo else "bien"
            if isinstance(modo, BaseException):
                raise modo
            if modo == "mal":
                return respuesta({"choices": [{"message": {"content": '{"dominios": "no"}'}}]})
            lote = json.loads(cuerpo["messages"][1]["content"])["dominios"]
            datos = {d: {"veredicto": "dudoso", "motivo": "Sin certeza"} for d in lote}
            return respuesta({"choices": [{"message": {"content": json.dumps({"dominios": datos})}}]})
        return llamadas, mock.patch.object(ia_dominios.urllib.request, "urlopen", side_effect=abrir)

    def test_json_fallido_repite_sin_modo_json_y_no_la_saca(self):
        llamadas, red = self._red({"groq": [error_cuerpo(400, JSON_FALLIDO), "bien"]})
        with red:
            res = ia_dominios.revisar(["uno.example.net"], "prueba", ruta=self.ruta, timeout=1,
                                      proveedores=[self.prov("groq"), self.prov("opencode")])
        self.assertEqual((set(res), llamadas), ({"uno.example.net"}, ["groq", "groq"]))
        self.assertNotIn("response_format", self.cuerpos[1][1])
        self.assertIsNone(ia_dominios.averia("groq"))

    def test_fuera_del_esquema_pasa_a_otra_y_siguen_los_lotes(self):
        dominios = ["d%d.example.net" % n for n in range(25)]           # dos lotes
        llamadas, red = self._red({"groq": "mal"})
        with red:
            res = ia_dominios.revisar(dominios, "prueba", ruta=self.ruta, timeout=1,
                                      proveedores=[self.prov("groq"), self.prov("opencode")])
        self.assertEqual(set(res), set(dominios))
        self.assertEqual(llamadas, ["groq", "opencode", "opencode"])    # a la mala no se le manda otro lote
        self.assertIsNone(ia_dominios.averia("groq"))

    def test_las_dos_mal_queda_pendiente_sin_marcar(self):
        llamadas, red = self._red({"groq": "mal", "opencode": "mal"})
        with red:
            res = ia_dominios.revisar(["p.example.net"], "prueba", ruta=self.ruta, timeout=1,
                                      proveedores=[self.prov("groq"), self.prov("opencode")])
        self.assertEqual((res, llamadas), ({}, ["groq", "opencode"]))
        self.assertEqual(ia_dominios.intentos_recientes(["p.example.net"], self.ruta), set())

    def test_gpt_oss_en_groq_lleva_margen_en_los_lotes(self):
        p = dict(self.prov("groq"), url=ia_proveedores.PROVEEDORES["groq"]["chat"], modelo="openai/gpt-oss-20b")
        llamadas, red = self._red({})
        with red:
            ia_dominios.revisar(["uno.example.net"], "prueba", ruta=self.ruta, timeout=1, proveedores=[p])
        self.assertEqual((self.cuerpos[0][1]["reasoning_effort"], self.cuerpos[0][1]["max_tokens"]), ("low", 4000))


if __name__ == "__main__":
    unittest.main()
