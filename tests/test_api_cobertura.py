"""Cobertura del inventario y correspondencia con los módulos disponibles."""
import importlib.util
import pathlib
import re
import unittest

from api_cobertura import COBERTURA
from fixtures.panel2._dash_p import PanelP, RAIZ


class CoberturaApi(unittest.TestCase):
    def test_rutas_explicitas_del_inventario(self):
        inventario = pathlib.Path(RAIZ, "docs/separacion/inventario-rutas.md").read_text(encoding="utf-8")
        # Las filas del inventario escriben el método y la primera ruta en la misma celda.
        for metodo, ruta in re.findall(r"`(GET|POST)\s+(/[^`\s,]+)", inventario):
            ruta = ruta.split("?")[0].rstrip("[")
            if ruta.endswith("otro"):
                continue
            with self.subTest(metodo=metodo, ruta=ruta):
                self.assertIn(metodo + ":" + ruta, COBERTURA)

    def test_destinos_de_modulos_existentes(self):
        panel = PanelP()
        self.addCleanup(panel.cerrar)
        import api_v1
        rutas = {(r.metodo, r.patron) for r in api_v1.rutas()}
        for antigua, (modulo, destinos) in COBERTURA.items():
            with self.subTest(ruta=antigua):
                self.assertTrue(destinos)
                if modulo is None:
                    self.assertIsInstance(destinos, str)
                elif importlib.util.find_spec(modulo) is not None:
                    for destino in destinos:
                        self.assertIn(destino, rutas, (antigua, modulo))
