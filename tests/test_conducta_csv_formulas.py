"""El CSV de conducta no deja colar fórmulas de hoja de cálculo (escaneo F7, CWE-1236).

Las firmas, destinos y dominios del CSV salen del tráfico: un abonado puede consultar un dominio
que empiece por «=», «+», «-» o «@», y Excel o LibreOffice lo ejecutarían como fórmula al abrir
el archivo. Esas celdas salen con un apóstrofo delante (texto); el resto, igual que antes.
"""
import os
import sys
import tempfile
import time
import unittest

TESTS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(TESTS, "fixtures", "panel2"))
import _dash  # noqa: E402

PELIGROSOS = ['=HYPERLINK("http://198.51.100.9/x","ver")', "+cmd|' /C calc'!A0", "-2+3", "@SUM(A1:A9)",
              "\tdominio.example"]


def fila(ip, dominios, firmas=(("ET INFO prueba", 3),)):
    ahora = int(time.time())
    return {"ip": ip, "nodo": "p001", "alertas": 3, "eventos": 5, "dias": 1, "destinos_n": 1,
            "puertos_n": 1, "primera": ahora - 3600, "ultima": ahora, "firmas": list(firmas),
            "destinos": [("203.0.113.9", 2)], "puertos": [("443", 2)], "dominios": list(dominios)}


class CsvSinFormulas(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.a = _dash.Arbol(cls.tmp.name, puntos={"p001": _dash.punto("norte", 1)})
        cls.d = _dash.cargar(cls.a)

    @classmethod
    def tearDownClass(cls):
        _dash.restaurar()
        cls.tmp.cleanup()

    def celdas(self, rep):
        lineas = self.d.conducta_csv(rep).decode("utf-8").lstrip("\ufeff").split("\n")
        return [ln.split(";") for ln in lineas[1:]]

    def test_ninguna_celda_empieza_por_formula(self):
        filas = [fila("10.0.0.%d" % (i + 2), [(p, 1)], firmas=[(p, 2)]) for i, p in enumerate(PELIGROSOS)]
        for celdas in self.celdas({"filas": filas}):
            for c in celdas:
                limpio = c[1:] if c.startswith('"') else c          # una celda entre comillas
                self.assertFalse(limpio[:1] in ("=", "+", "-", "@", "\t", "\r"), (c, celdas))

    def test_lo_peligroso_sale_como_texto_y_entero(self):
        csv = self.d.conducta_csv({"filas": [fila("10.0.0.2", [('=HYPERLINK("http://198.51.100.9/x")', 1)])]})
        texto = csv.decode("utf-8")
        self.assertIn("'=HYPERLINK(", texto)                           # con su apóstrofo
        self.assertIn("198.51.100.9", texto)                          # no se pierde nada

    def test_lo_normal_no_cambia(self):
        c = self.celdas({"filas": [fila("10.0.0.2", [("ejemplo.example", 4)])]})[0]
        self.assertEqual(c[0], "10.0.0.2")
        self.assertEqual(c[-1], "ejemplo.example (4)")
        self.assertEqual(c[-2], "443 (2)")
        self.assertEqual(c[2:4], ["3", "5"])                          # números sin apóstrofo


if __name__ == "__main__":
    unittest.main()
