"""Avisos de terceros: todo lo que se distribuye está en THIRD-PARTY-NOTICES.md (issue #25)."""
import importlib.util
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("avisos_terceros", REPO / "scripts" / "avisos_terceros.py")
V = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(V)


class Avisos(unittest.TestCase):
    def test_al_dia(self):
        self.assertEqual(V.problemas(), [])

    def test_nginx_los_sirve(self):
        conf = (REPO / "images/web/rootfs/usr/local/share/ids-web/nginx.conf").read_text(encoding="utf-8")
        self.assertIn("location = /avisos-terceros.txt {", conf)

    def test_lee_los_dockerfile(self):
        self.assertLessEqual({"suricata", "openvpn", "unbound", "nginx", "python3-reportlab"}, V.paquetes_apt())

    def test_pieza_nueva_sin_aviso(self):
        with mock.patch.object(V, "paquetes_apt", return_value=set(V.DEBIAN) | {"paquete-nuevo"}):
            self.assertIn("paquete-nuevo: se instala y no está en los avisos", V.problemas())
        with mock.patch.object(V, "paquetes_npm", return_value=[("x", "1.0.0", "?", "node_modules/x")]):
            self.assertEqual(len(V.problemas()), 2)


if __name__ == "__main__":
    unittest.main()
