"""El contador diario de la IA nunca pasa del tope y los errores no enseñan la cuenta (issue #18).

Tipo: corrección de defecto. En el servidor Ajustes → IA mostró «92 de 90 consultas hoy»: el tope bajó
de 300 a 90 a mitad del día (a7a90a2) con 92 ya gastadas. Además, leer-sumar-escribir ia-estado.json
solo tenía cerrojo de hilo, y el mensaje del HTTP 429 de Groq se guardaba entero con el
identificador de la organización.
Datos de ejemplo: example.net, claves y org_ inventados.
"""
import io
import json
import os
import subprocess
import sys
import textwrap
import time
import unittest
import urllib.error
from unittest import mock

AQUI = os.path.dirname(os.path.abspath(__file__))
LIB = os.path.join(os.path.dirname(AQUI), "images", "panel", "rootfs", "usr", "local", "lib", "ids-panel")
for ruta in (AQUI, LIB):
    if ruta not in sys.path:
        sys.path.insert(0, ruta)

import ia_cupo  # noqa: E402
import ia_proveedores  # noqa: E402
from fixtures.panel2._dash_p import PanelP  # noqa: E402

ORG = "org_01abcdefghijklmnopqrstuv"
CHAT_OK = {"choices": [{"message": {"content": json.dumps(
    {"veredicto": "sospechoso", "explicacion": "Hay señales.", "accion": "Revisar.", "motivo_falso_positivo": ""})}}]}


def ranura(nombre, cuota):
    chat = "https://%s.example.net/v1" % nombre
    return {"ranura": "groq" if nombre == "principal" else nombre, "proveedor": "groq", "nombre": ia_proveedores.PROVEEDORES["groq"]["nombre"],
            "url": "", "chat": chat, "modelos_url": chat + "/models", "key": "clave-" + nombre,
            "modelo": "modelo-" + nombre, "cuota": cuota}


def error_429():
    cuerpo = json.dumps({"error": {"message": "Rate limit reached for model `m` in organization `%s` "
                                              "service tier on_demand on requests per day" % ORG}})
    return urllib.error.HTTPError("https://example.net", 429, "Too Many", {}, io.BytesIO(cuerpo.encode()))


class Puras(unittest.TestCase):

    def test_visible_nunca_pasa_del_tope(self):
        self.assertEqual([ia_cupo.visible(g, c) for g, c in ((92, 90), (5, 90), (0, 0), ("x", 9), (-3, 9))],
                         [90, 5, 0, 0, 0])

    def test_limpiar_ids(self):
        t = "Rate limit in organization `%s` (user_AbCdEf123456, proj_zzzzzz99) para el modelo m" % ORG
        limpio = ia_cupo.limpiar_ids(t)
        for x in (ORG, "user_AbCdEf123456", "proj_zzzzzz99"):
            self.assertNotIn(x, limpio)
        self.assertIn("para el modelo m", limpio)
        self.assertEqual(ia_cupo.limpiar_ids("modelo openai/gpt-oss-20b"), "modelo openai/gpt-oss-20b")


class Panel(unittest.TestCase):

    def setUp(self):
        self.panel = PanelP()
        self.addCleanup(self.panel.cerrar)
        self.d = self.panel.d
        self.d.ia_dominios._PAUSA.clear()
        self.addCleanup(self.d.ia_dominios._PAUSA.clear)
        self.principal = ranura("principal", 5)

    def _ranuras(self, respaldo=None):
        return mock.patch.object(self.d, "ia_ranura",
                                 side_effect=lambda n: self.principal if n in ("groq", "principal") else respaldo)

    def test_mas_consultas_que_el_tope_por_todas_las_rutas(self):
        llamadas = []

        def abrir(req, timeout=None):
            llamadas.append(req.full_url)
            usuario = json.loads(json.loads(req.data)["messages"][1]["content"])
            if "contexto" in usuario:          # lote de ia_dominios (la ficha también lleva «dominios»)
                lote = usuario["dominios"]
                datos = {"dominios": {x: {"veredicto": "dudoso", "motivo": "Sin indicio"} for x in lote}}
                return io.BytesIO(json.dumps({"choices": [{"message": {"content": json.dumps(datos)}}]}).encode())
            return io.BytesIO(json.dumps(CHAT_OK).encode())

        with self._ranuras(), mock.patch.object(self.d.urllib.request, "urlopen", side_effect=abrir), \
                mock.patch.object(self.d.ia_dominios.sys, "stderr", io.StringIO()):
            for i in range(4):          # fichas distintas: sin caché
                self.d.ia_preguntar({"banda": "rojo", "total_alertas": i + 1, "destinos": 1, "reputacion": [],
                                     "pruebas": [{"sig": "ET MALWARE beacon %d" % i, "rrname": "c2-%d.example.net" % i,
                                                  "dport": 443}], "evidencias": []})
            # 30 dominios = 2 lotes de 20 y 10
            self.d.ia_revisar_dominios(["d%02d.example.net" % i for i in range(30)], "prueba")
            for i in range(3):
                self.d._ia_chat({"messages": [{"role": "system", "content": "s"},
                                              {"role": "user", "content": json.dumps({"n": i})}]})
        self.assertEqual(self.d._ia_estado()["gastadas"], 5)
        self.assertEqual(len(llamadas), 5)              # ni una petición más que el tope

    def test_tope_bajado_a_mitad_del_dia(self):
        self.d._ia_guardar_estado({"dia": time.strftime("%Y-%m-%d"), "gastadas": 92})
        self.principal = ranura("principal", 90)
        with self._ranuras(), mock.patch.object(self.d.urllib.request, "urlopen") as abrir, \
                mock.patch.object(self.d, "groq_configurada", return_value=True), \
                mock.patch.object(self.d, "groq_modelo", return_value="modelo-principal"):
            self.assertEqual(self.d._ia_chat({"messages": [{"role": "system", "content": "s"},
                                                            {"role": "user", "content": "u"}]}), (None, None))
            abrir.assert_not_called()
            _nivel, frase = self.d.ia_estado_txt()
        self.assertNotIn("92", frase)
        self.assertIn("quedan 0 de 90", frase)
        self.assertEqual(self.d.ia_cupo.visible(self.d._ia_estado()["gastadas"], 90), 90)

    def test_429_sin_id_de_la_organizacion(self):
        with self._ranuras(), mock.patch.object(self.d.urllib.request, "urlopen", side_effect=error_429()):
            r = self.d.ia_probar_modelo_ranura("principal", "modelo-principal")
        ok, mensaje = r["ok"], r["msg"]
        self.assertFalse(ok)
        self.assertIn("HTTP 429", mensaje)
        self.assertNotIn(ORG, mensaje)
        self.d._ia_apuntar(False, "Groq: %s" % ORG)
        self.assertNotIn(ORG, json.dumps(self.d._ia_estado()))


@unittest.skipUnless(ia_cupo.fcntl is not None, "sin fcntl (Windows)")
class DosProcesos(unittest.TestCase):
    """Dos procesos reservando a la vez sobre el mismo ia-estado.json: ni se pierde una consulta ni
    se pasa del tope."""

    HIJO = textwrap.dedent("""
        import json, os, sys, threading, time
        sys.path.insert(0, sys.argv[1])
        import ia_cupo
        ruta, n, tope = sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
        lock = threading.Lock()
        def reservar():
            with lock, ia_cupo.cerrojo(ruta):
                try:
                    d = json.load(open(ruta))
                except (OSError, ValueError):
                    d = {"gastadas": 0}
                if d["gastadas"] >= tope:
                    return False
                d["gastadas"] += 1
                time.sleep(0.002)            # agranda la ventana de carrera
                tmp = "%s.%d.tmp" % (ruta, os.getpid())
                json.dump(d, open(tmp, "w"))
                os.replace(tmp, ruta)
                return True
        print(sum(1 for _ in range(n) if reservar()))
    """)

    def test_dos_procesos(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            ruta = os.path.join(tmp, "ia-estado.json")
            hijos = [subprocess.Popen([sys.executable, "-c", self.HIJO, LIB, ruta, "80", "100"],
                                      stdout=subprocess.PIPE, text=True) for _ in range(2)]
            hechas = sum(int(h.communicate(timeout=120)[0].strip()) for h in hijos)
            final = json.load(open(ruta))["gastadas"]
        self.assertEqual(hechas, 100)
        self.assertEqual(final, 100)


if __name__ == "__main__":
    unittest.main()
