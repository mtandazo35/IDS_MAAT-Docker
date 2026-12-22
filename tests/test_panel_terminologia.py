"""Un nombre por cosa en la interfaz (QA U-11).

- El producto se llama «IDS MAAT» en la barra, la entrada y la pestaña del navegador (decisión del
  dueño, 2026-12-22); «Suricata» queda solo como el motor (y en los comentarios de las reglas del
  MikroTik, que el panel reconoce por ese prefijo).
- Los permisos se llaman como sus pestañas: «Consultar IP» y «Reporte».
"""
import os
import re
import sys
import tempfile
import unittest

TESTS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(TESTS, "fixtures", "panel2"))
import _dash  # noqa: E402


class Terminologia(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.a = _dash.Arbol(cls.tmp.name, puntos={"p001": _dash.punto("norte", 1)})
        cls.d = _dash.cargar(cls.a)
        cls.src = open(cls.d.__file__, encoding="utf-8").read()

    @classmethod
    def tearDownClass(cls):
        _dash.restaurar()
        cls.tmp.cleanup()

    def test_entrada_con_el_nombre_del_producto(self):
        h = self.d.login_page()
        self.assertIn("<title>Entrar - IDS MAAT</title>", h)
        self.assertIn('alt="IDS MAAT"', h)
        self.assertNotIn("Suricata", h)

    def test_barra_y_pestanas_del_navegador(self):
        self.assertIn(">IDS MAAT</span>", self.src)
        self.assertNotIn("Estadísticas Suricata", self.src)
        self.assertEqual(re.findall(r"<title>Suricata[^<]*</title>", self.src), [])

    def test_las_reglas_del_mikrotik_conservan_su_prefijo(self):
        self.assertIn('"Suricata:%s:%02d"', self.src)   # lo que reconcilia las reglas ya puestas

    def test_permisos_como_sus_pestanas(self):
        p = self.d.permisos
        grupos = {g: t for g, t, _ps in p.CATALOGO}
        self.assertEqual(grupos["reputacion"], "Consultar IP")
        etiquetas = {k: e for _g, _t, ps in p.CATALOGO for k, e, _gl in ps}
        self.assertIn("Reporte", etiquetas["resumen.conducta"])
        self.assertIn("reporte", etiquetas["resumen.conducta_generar"])
        pestanas = dict(self.d._NAV_LINKS)
        self.assertEqual(pestanas["/conducta"], "Reporte")
        self.assertEqual(pestanas["/reputacion"], "Consultar IP")


if __name__ == "__main__":
    unittest.main()
