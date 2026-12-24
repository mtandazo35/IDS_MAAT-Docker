"""Contrato de la imagen DNS y generación de la configuración sin Docker."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]
IMAGEN = RAIZ / "images" / "dns"
ENTRYPOINT = IMAGEN / "rootfs/usr/local/bin/entrypoint-dns"


class ImagenDns(unittest.TestCase):
    def test_dockerfile_y_configuracion(self):
        dockerfile = (IMAGEN / "Dockerfile").read_text(encoding="utf-8")
        script = ENTRYPOINT.read_text(encoding="utf-8")
        self.assertIn("FROM ${BASE_IMAGE}", dockerfile)
        self.assertIn("groupadd -g 10530 ids-dns", dockerfile)
        self.assertIn("useradd -u 10530 -g 10530", dockerfile)
        self.assertIn("trust-anchor-file:", script)
        self.assertNotIn("auto-trust-anchor-file", script)
        self.assertIn("interface: ${TUN_SENSOR}", script)
        self.assertIn("access-control: ${TUN_MK}/32 allow", script)
        self.assertIn("access-control: ${TUN_SENSOR}/32 allow", script)
        self.assertIn("zonefile: /dns/ids.zone", script)
        self.assertIn('module-config: "respip validator iterator"', script)
        self.assertIn("ln -s /run/unbound/unbound.conf /etc/unbound/unbound.conf", dockerfile)
        self.assertIn("unbound-control status", (IMAGEN / "rootfs/usr/local/bin/salud-dns").read_text(encoding="utf-8"))

    def test_generacion_y_validacion(self):
        with tempfile.TemporaryDirectory() as temporal:
            raiz = Path(temporal)
            (raiz / "run").mkdir()
            (raiz / "dns").mkdir()
            (raiz / "dns/ids.zone").write_text("zona de prueba\n", encoding="utf-8")
            binario = raiz / "bin"
            binario.mkdir()
            unbound = binario / "unbound"
            unbound.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            unbound.chmod(0o755)
            script = ENTRYPOINT.read_text(encoding="utf-8")
            script = script.replace("/run", str(raiz / "run")).replace("/dns/ids.zone", str(raiz / "dns/ids.zone"))
            entorno = dict(os.environ, PATH=str(binario) + os.pathsep + os.environ["PATH"],
                           PUNTO="p001", TUN_SENSOR="100.64.1.1", TUN_MK="100.64.1.2")
            resultado = subprocess.run(["sh", "-c", script], env=entorno, capture_output=True, text=True)
            self.assertEqual(resultado.returncode, 0, resultado.stderr)
            config = (raiz / "run/unbound/unbound.conf").read_text(encoding="utf-8")
            for linea in ("interface: 100.64.1.1", "access-control: 100.64.1.2/32 allow",
                          "access-control: 100.64.1.1/32 allow", "name: rpz-ids.local",
                          "zonefile: " + str(raiz / "dns/ids.zone"), "ip-freebind: yes"):
                self.assertIn(linea, config)
            # sin log de cada bloqueo: las estadísticas ya los cuentan y con ~283k dominios
            # llenaría journald
            self.assertIn("rpz-log: no", config)
            self.assertNotIn("rpz-log: yes", config)
            for linea in ("extended-statistics: yes", "statistics-cumulative: yes",
                          "statistics-interval: 0", "control-interface: " + str(raiz / "run/unbound.ctl")):
                self.assertIn(linea, config)
            for campo, valor in (("TUN_MK", "256.1.1.1"), ("TUN_SENSOR", "1.2.3"), ("PUNTO", "")):
                malo = dict(entorno, **{campo: valor})
                resultado = subprocess.run(["sh", "-c", script], env=malo, capture_output=True, text=True)
                self.assertNotEqual(resultado.returncode, 0)
                self.assertIn(campo, resultado.stderr)
            (raiz / "dns/ids.zone").unlink()
            resultado = subprocess.run(["sh", "-c", script], env=entorno, capture_output=True, text=True)
            self.assertNotEqual(resultado.returncode, 0)
            self.assertIn("ids.zone", resultado.stderr)


if __name__ == "__main__":
    unittest.main()
