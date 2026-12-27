"""Pruebas de revisión consultiva con Groq simulado."""
import io
import http.client
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "images", "panel", "rootfs", "usr", "local", "lib", "ids-panel"))
import ia_dominios


class RevisionDominios(unittest.TestCase):
    def test_lotes_cache_cuota_y_respuesta_filtrada(self):
        with tempfile.TemporaryDirectory() as carpeta:
            ruta = os.path.join(carpeta, "cache.json")
            dominios = ["ejemplo-%d.test" % n for n in range(25)]
            llamadas = []

            def abrir(req, timeout):
                # el cortafuegos de Groq da 403 «error code: 1010» al User-Agent de Python (2026-12-24)
                self.assertNotIn("python", (req.get_header("User-agent") or "python").lower())
                mensaje = json.loads(json.loads(req.data)["messages"][1]["content"])
                llamadas.append(mensaje["dominios"])
                datos = {d: {"veredicto": "dudoso", "motivo": "Sin certeza"} for d in mensaje["dominios"]}
                datos["ajeno.test"] = {"veredicto": "malicioso", "motivo": "Ajeno"}
                return io.BytesIO(json.dumps({"choices": [{"message": {"content": json.dumps({"dominios": datos})}}]}).encode())

            args = dict(key="clave-prueba", modelo="modelo", ruta=ruta, url="https://example.com", timeout=1, reservar=lambda: True)
            with patch.object(ia_dominios.urllib.request, "urlopen", side_effect=abrir):
                resultado = ia_dominios.revisar(dominios + ["192.0.2.1", "inválido"], "prueba", **args)
                self.assertEqual([len(x) for x in llamadas], [20, 5])
                self.assertEqual(set(resultado), set(dominios))
                self.assertEqual(os.stat(ruta).st_mode & 0o777, 0o600)
                ia_dominios.revisar(dominios, "prueba", **args)
                self.assertEqual(len(llamadas), 2)
                args["reservar"] = lambda: False
                self.assertEqual(ia_dominios.revisar(["nuevo.test"], "prueba", **args), {})
                with open(ruta, encoding="utf-8") as archivo:
                    cache = json.load(archivo)
                cache[dominios[0]]["revisado"] = int(time.time()) - 7 * 86400
                with open(ruta, "w", encoding="utf-8") as archivo:
                    json.dump(cache, archivo)
                self.assertEqual(ia_dominios.revisar(dominios[:1], "prueba", **args), {})
                args["reservar"] = lambda: True
                self.assertIn(dominios[0], ia_dominios.revisar(dominios[:1], "prueba", **args))
                self.assertEqual(llamadas[-1], dominios[:1])
                self.assertEqual(len(llamadas), 3)

    def test_cache_solo_lectura(self):
        with tempfile.TemporaryDirectory() as carpeta:
            ruta = os.path.join(carpeta, "cache.json")
            self.assertEqual(ia_dominios.consultar_cache(["ejemplo.test"], ruta), {})
            self.assertFalse(os.path.exists(ruta))
            dato = {"veredicto": "dudoso", "motivo": "Sin certeza", "modelo": "modelo", "revisado": int(time.time())}
            with open(ruta, "w", encoding="utf-8") as archivo:
                json.dump({"ejemplo.test": dato}, archivo)
            antes = os.stat(ruta)
            with patch.object(ia_dominios.os, "replace", side_effect=AssertionError("Escritura inesperada")):
                self.assertEqual(ia_dominios.consultar_cache(["ejemplo.test"], ruta), {"ejemplo.test": dato})
            despues = os.stat(ruta)
            self.assertEqual((antes.st_ino, antes.st_mtime_ns), (despues.st_ino, despues.st_mtime_ns))

    def test_consultas_simultaneas_conservan_ambos_veredictos(self):
        with tempfile.TemporaryDirectory() as carpeta:
            ruta = os.path.join(carpeta, "cache.json")
            barrera = threading.Barrier(2)
            errores = []

            def abrir(req, timeout):
                dominio = json.loads(json.loads(req.data)["messages"][1]["content"])["dominios"][0]
                barrera.wait(timeout=5)
                datos = {dominio: {"veredicto": "dudoso", "motivo": "Sin certeza"}}
                return io.BytesIO(json.dumps({"choices": [{"message": {"content": json.dumps({"dominios": datos})}}]}).encode())

            def trabajo(dominio):
                try:
                    ia_dominios.revisar([dominio], "prueba", key="clave", modelo="modelo", ruta=ruta,
                                        url="https://example.com", timeout=1, reservar=lambda: True)
                except (AssertionError, threading.BrokenBarrierError) as error:
                    errores.append(error)

            with patch.object(ia_dominios.urllib.request, "urlopen", side_effect=abrir):
                hilos = [threading.Thread(target=trabajo, args=(d,)) for d in ("uno.test", "dos.test")]
                for hilo in hilos:
                    hilo.start()
                for hilo in hilos:
                    hilo.join(timeout=8)
            self.assertFalse(errores)
            self.assertTrue(all(not hilo.is_alive() for hilo in hilos))
            self.assertEqual(set(ia_dominios.consultar_cache(["uno.test", "dos.test"], ruta)), {"uno.test", "dos.test"})

    def test_cache_con_criterio(self):
        """Tipo: mejora (el user, 2026-12-26). Con criterio, solo cuentan los veredictos de ese
        criterio; sin criterio, todos (la revisión manual y la de phishing siguen igual)."""
        with tempfile.TemporaryDirectory() as carpeta:
            ruta = os.path.join(carpeta, "cache.json")
            ahora = int(time.time())
            with open(ruta, "w", encoding="utf-8", newline="\n") as f:
                json.dump({"viejo.test": {"veredicto": "malicioso", "revisado": ahora},
                           "nuevo.test": {"veredicto": "dudoso", "revisado": ahora,
                                          "criterio": ia_dominios.CRITERIO}}, f)
            self.assertEqual(set(ia_dominios.consultar_cache(["viejo.test", "nuevo.test"], ruta)),
                             {"viejo.test", "nuevo.test"})
            self.assertEqual(set(ia_dominios.consultar_cache(["viejo.test", "nuevo.test"], ruta,
                                                             ia_dominios.CRITERIO)), {"nuevo.test"})

    def test_error_de_red_no_produce_veredicto(self):
        with tempfile.TemporaryDirectory() as carpeta, patch.object(ia_dominios.urllib.request, "urlopen", side_effect=TimeoutError):
            self.assertEqual(ia_dominios.revisar(["ejemplo.test"], "prueba", key="clave", modelo="modelo",
                ruta=os.path.join(carpeta, "cache.json"), url="https://example.com", timeout=1, reservar=lambda: True), {})

    def test_fallos_y_respuesta_incompleta_esperan_seis_horas(self):
        with tempfile.TemporaryDirectory() as carpeta:
            ruta = os.path.join(carpeta, "cache.json")
            cuota = []
            args = dict(key="clave", modelo="modelo", ruta=ruta, url="https://example.com", timeout=1,
                        reservar=lambda: cuota.append(1) or True)
            with patch.object(ia_dominios.urllib.request, "urlopen", side_effect=http.client.IncompleteRead(b"corto")) as abrir:
                self.assertEqual(ia_dominios.revisar(["fallo.test"], "prueba", **args), {})
                self.assertEqual(ia_dominios.revisar(["fallo.test"], "prueba", **args), {})
                self.assertEqual((len(cuota), abrir.call_count), (1, 1))
            datos = {"bien.test": {"veredicto": "legitimo", "motivo": "Servicio\n  conocido\t seguro"},
                     "mal.test": {"veredicto": "desconocido", "motivo": "Sin certeza"}}
            respuesta = {"choices": [{"message": {"content": json.dumps({"dominios": datos})}}]}
            with patch.object(ia_dominios.urllib.request, "urlopen", return_value=io.BytesIO(json.dumps(respuesta).encode())):
                resultado = ia_dominios.revisar(["bien.test", "mal.test", "omitido.test"], "prueba", **args)
            self.assertEqual(resultado["bien.test"]["motivo"], "Servicio conocido seguro")
            self.assertEqual(set(resultado), {"bien.test"})
            self.assertEqual(ia_dominios.intentos_recientes(["fallo.test", "mal.test", "omitido.test"], ruta),
                             {"fallo.test", "mal.test", "omitido.test"})
            ahora = time.time()
            with patch.object(ia_dominios.time, "time", return_value=ahora + 6 * 3600):
                with patch.object(ia_dominios.urllib.request, "urlopen", side_effect=TimeoutError) as abrir:
                    ia_dominios.revisar(["fallo.test"], "prueba", **args)
                    self.assertEqual(abrir.call_count, 1)
            self.assertEqual(len(cuota), 3)

    def test_poda_de_veredictos_e_intentos_al_guardar(self):
        with tempfile.TemporaryDirectory() as carpeta:
            ruta = os.path.join(carpeta, "cache.json")
            ahora = int(time.time())
            cache = {"viejo.test": {"veredicto": "dudoso", "revisado": ahora - 7 * 86400},
                     "intento-viejo.test": {"intento": ahora - 6 * 3600},
                     "intento-nuevo.test": {"intento": ahora - 10},
                     "valido.test": {"veredicto": "dudoso", "revisado": ahora - 10, "intento": ahora - 6 * 3600},
                     "mixto.test": {"veredicto": "dudoso", "revisado": ahora - 7 * 86400, "intento": ahora - 10}}
            with open(ruta, "w", encoding="utf-8") as archivo:
                json.dump(cache, archivo)
            ia_dominios._guardar_cache(ruta, {"nuevo.test": {"intento": ahora}})
            with open(ruta, encoding="utf-8") as archivo:
                guardada = json.load(archivo)
            self.assertEqual(set(guardada), {"intento-nuevo.test", "valido.test", "mixto.test", "nuevo.test"})
            self.assertNotIn("intento", guardada["valido.test"])
            self.assertEqual(guardada["mixto.test"], {"intento": ahora - 10})


class Pausa429(unittest.TestCase):
    """Tipo: error (el user, 2026-12-26). Groq dio HTTP 429 (límite diario de la cuenta) y el
    panel lo tragaba sin log, marcando los dominios 6 h como intento fallido: la re-revisión de lo
    bloqueado no llegaba. Ahora el 429 pausa toda la IA el tiempo que diga Groq y no marca nada."""

    def setUp(self):
        ia_dominios._PAUSA.clear()
        self.addCleanup(ia_dominios._PAUSA.clear)

    def _error(self, cuerpo=b"", cabeceras=None):
        import email.message
        msg = email.message.Message()
        for k, v in (cabeceras or {}).items():
            msg[k] = v
        return ia_dominios.urllib.error.HTTPError("https://example.com", 429, "Too Many", msg, io.BytesIO(cuerpo))

    def test_espera_segun_groq(self):
        self.assertEqual(ia_dominios.espera_429(self._error(b'{"error":{"message":"... Please try again in 14m24s."}}')), 864)
        self.assertEqual(ia_dominios.espera_429(self._error(b"try again in 1h2m3.5s")), 3723.5)
        self.assertEqual(ia_dominios.espera_429(self._error(b"", {"Retry-After": "120"})), 120)
        self.assertEqual(ia_dominios.espera_429(self._error(b"sin pista")), ia_dominios.PAUSA_DEFECTO)
        self.assertEqual(ia_dominios.espera_429(self._error(b"try again in 30h")), ia_dominios.PAUSA_MAX)
        # 2026-12-27: «780ms» son 0,78 s, no 780 minutos (que dejaban la IA 6 horas en pausa)
        self.assertAlmostEqual(ia_dominios.espera_429(self._error(b"Please try again in 780ms.")), 0.78)
        self.assertAlmostEqual(ia_dominios.espera_429(self._error(b"try again in 2m30.5s")), 150.5)

    def test_429_pausa_y_no_marca_intento(self):
        with tempfile.TemporaryDirectory() as carpeta:
            ruta = os.path.join(carpeta, "cache.json")
            cuota = []
            args = dict(key="clave", modelo="modelo", ruta=ruta, url="https://example.com", timeout=1,
                        reservar=lambda: cuota.append(1) or True)
            dominios = ["d%d.example.net" % n for n in range(25)]
            with patch.object(ia_dominios.urllib.request, "urlopen",
                              side_effect=self._error(b"Please try again in 2m0s.")) as abrir, \
                    patch.object(ia_dominios.sys, "stderr", io.StringIO()) as err:
                self.assertEqual(ia_dominios.revisar(dominios, "prueba", **args), {})
                self.assertEqual(abrir.call_count, 1)          # el segundo lote ya no se pide
                self.assertIn("429", err.getvalue())
                self.assertTrue(110 <= ia_dominios.pausa_restante() <= 120)
                self.assertEqual(ia_dominios.intentos_recientes(dominios, ruta), set())
                ia_dominios.revisar(dominios, "prueba", **args)  # en pausa: ni cuota ni petición
                self.assertEqual((abrir.call_count, len(cuota)), (1, 1))
            datos = {d: {"veredicto": "dudoso", "motivo": "Sin indicio"} for d in dominios[:20]}
            respuesta = {"choices": [{"message": {"content": json.dumps({"dominios": datos})}}]}
            with patch.object(ia_dominios.time, "time", return_value=time.time() + 121), \
                    patch.object(ia_dominios.urllib.request, "urlopen",
                                 side_effect=lambda *a, **k: io.BytesIO(json.dumps(respuesta).encode())):
                self.assertEqual(ia_dominios.pausa_restante(), 0)
                self.assertEqual(len(ia_dominios.revisar(dominios[:20], "prueba", **args)), 20)

    def test_otros_errores_dejan_log(self):
        with tempfile.TemporaryDirectory() as carpeta, \
                patch.object(ia_dominios.urllib.request, "urlopen", side_effect=TimeoutError("lento")), \
                patch.object(ia_dominios.sys, "stderr", io.StringIO()) as err:
            ia_dominios.revisar(["x.example.net"], "prueba", key="clave", modelo="modelo",
                                ruta=os.path.join(carpeta, "cache.json"), url="https://example.com",
                                timeout=1, reservar=lambda: True)
            self.assertIn("TimeoutError", err.getvalue())
            self.assertEqual(ia_dominios.pausa_restante(), 0)


if __name__ == "__main__":
    unittest.main()
