"""Pruebas del estado, los formatos y la zona RPZ del DNS del IDS."""
import importlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

LIB = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                   "images", "panel", "rootfs", "usr", "local", "lib", "ids-panel")


class DnsIds(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="ids-dnsids-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        env = mock.patch.dict(os.environ, {"IDS_PANEL_DIR": os.path.join(self.tmp, "panel"),
                                          "IDS_DATOS": os.path.join(self.tmp, "datos"),
                                          "IDS_RUN": os.path.join(self.tmp, "run")})
        env.start()
        self.addCleanup(env.stop)
        if LIB not in sys.path:
            sys.path.insert(0, LIB)
        import nodos
        import dns_ids
        self.n = importlib.reload(nodos)
        self.d = importlib.reload(dns_ids)
        os.makedirs(self.n.CONF, exist_ok=True)
        os.makedirs(os.path.join(self.n.FEEDS, "src"), exist_ok=True)

    def escribir(self, ruta, contenido):
        with open(ruta, "w", encoding="utf-8") as f:
            f.write(contenido)

    def test_migracion(self):
        self.escribir(self.d.ruta(), json.dumps({"activo": True, "dns_propio": True,
                                                "token_hash": "anterior", "dominios": {"a.example": {}}}))
        estado = self.d.cargar()
        self.assertTrue(estado["activo"] and estado["dns_propio"])
        self.assertEqual(estado["listas"][0]["id"], "hagezi-tif-medium")
        self.assertTrue(estado["listas"][0]["activa"])
        with open(self.d.ruta(), encoding="utf-8") as f:
            guardado = json.load(f)
        self.assertNotIn("token_hash", guardado)
        self.assertNotIn("dominios", guardado)
        self.assertTrue(guardado["dns_propio"])
        self.d.poner_activo(False)

    def test_formatos_y_entradas_invalidas(self):
        lineas = ["# comentario", "$ORIGIN rpz.example.", "uno.example CNAME .",
                  "*.uno.example CNAME .", "dos.example. 60 IN CNAME .",
                  "0.0.0.0 tres.example cuatro.example # comentario", "::1 cinco.example",
                  "||seis.example^", "SIETE.EXAMPLE", "*.siete.example", "invalido.example.",
                  "||rota.example^$script", "a..example", "x" * 64 + ".example"]
        dominios, invalidos = self.d.interpretar_lista(lineas)
        self.assertEqual(dominios, {"uno.example", "dos.example", "tres.example", "cuatro.example",
                                    "cinco.example", "seis.example", "siete.example"})
        self.assertEqual(invalidos, 4)

    def test_descarga_intervalo_y_error_conserva_copia(self):
        respuesta = io.BytesIO(b"||uno.example^\ninvalido..example\n")
        respuesta.headers = {}
        abrir = mock.Mock(return_value=respuesta)
        self.d.descargar_listas(abrir=abrir)
        fuente = self.d.fuentes()[1]
        self.assertEqual((fuente["estado"], fuente["dominios"], fuente["invalidos"]), ("ok", 1, 1))
        self.d.descargar_listas(abrir=abrir)
        self.assertEqual(abrir.call_count, 1)
        self.d.descargar_listas(forzar=True, abrir=mock.Mock(side_effect=OSError("fallo")))
        self.assertEqual(self.d.fuentes()[1]["estado"], "error")
        self.assertEqual(self.d._leer(self.d._ruta_lista("hagezi-tif-medium")), {"uno.example"})

    def test_zona_fuentes_dedupe_y_tope(self):
        self.escribir(os.path.join(self.n.FEEDS, "domains.lst"), "dos.example\turlhaus\nuno.example\tthreatfox\n")
        self.escribir(self.d._ruta_lista("hagezi-tif-medium"), "uno.example\ntres.example\n")
        zona = os.path.join(self.tmp, "ids.zone")
        self.assertEqual(self.d.regenerar(zona), (True, True))
        with open(zona, encoding="utf-8") as f:
            contenido = f.read()
        self.assertEqual(contenido.count("uno.example CNAME ."), 2)
        self.assertEqual(self.d.cargar()["zona"]["dominios"], 3)
        with mock.patch.object(self.d, "TOPE_PUBLICADOS", 2):
            self.assertEqual(self.d.regenerar(zona), (True, True))
            with open(zona, encoding="utf-8") as f:
                contenido = f.read()
            self.assertIn("dos.example CNAME .", contenido)
            self.assertIn("tres.example CNAME .", contenido)
            self.assertNotIn("uno.example CNAME .", contenido)
            self.assertTrue(self.d.cargar()["zona"]["recortada"])
            with mock.patch.object(self.d.os, "replace", wraps=self.d.os.replace) as reemplazar:
                self.assertEqual(self.d.regenerar(zona), (True, False))
                reemplazar.assert_not_called()
        self.d.cambiar_lista("feeds", activa=False)
        self.assertEqual(self.d.regenerar(zona), (True, True))
        self.assertEqual(self.d.cargar()["zona"]["dominios"], 2)

    def test_estado_de_feeds_refleja_error_con_copia_vigente(self):
        self.escribir(os.path.join(self.n.FEEDS, "domains.lst"), "uno.example\turlhaus\n")
        meta = {"generated": 123, "sources": {"urlhaus": {"estado": "error"},
                                              "threatfox": {"estado": "valido"}}}
        self.escribir(os.path.join(self.n.FEEDS, "reputation.meta"), json.dumps(meta))
        fuente = self.d.fuentes()[0]
        self.assertEqual((fuente["estado"], fuente["dominios"], fuente["actualizada"]), ("error", 1, 123))
        self.assertIn("urlhaus", fuente["error"])


if __name__ == "__main__":
    unittest.main()
