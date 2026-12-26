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
