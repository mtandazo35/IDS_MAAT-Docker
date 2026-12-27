"""Reparto entre todas las IAs (el user, 2026-12-26).

Tipo: mejora. Se acaba el esquema principal/respaldo: cada IA de «IAs soportadas» (Groq, OpenCode,
OpenRouter, Ollama y Otro) tiene su ficha con clave, modelo, tope e interruptor «En el reparto». Cada
consulta va a la IA útil con MÁS cupo restante en porcentaje; las «preferidas» (Ollama/Otro) primero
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


class ApiReparto(unittest.TestCase):
    """Interruptor «En el reparto» (todas a la vez), contador recortado y mensajes viejos limpios."""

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
