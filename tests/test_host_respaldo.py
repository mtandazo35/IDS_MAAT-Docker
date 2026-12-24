"""Respaldo diario (QA D-16, 2026-12-21): orquestador/ids-respaldo.sh, el que lanza ids-respaldo.timer.

Antes solo había respaldo al pulsar «Actualizar». Se ejecuta el script REAL sobre un árbol temporal
(IDS_RAIZ) con bases SQLite reales en WAL y se mira el tar: lleva conf, estado, PKI y una copia
consistente de cada base; NUNCA la clave maestra; respeta la retención y no llena el disco.
"""
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "orquestador" / "ids-respaldo.sh"
LINUX = sys.platform.startswith("linux")
HERRAMIENTAS = all(shutil.which(x) for x in ("bash", "tar", "gzip", "python3", "df", "du", "setpriv"))


def base(ruta, filas):
    ruta.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(ruta)
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("CREATE TABLE IF NOT EXISTS t(n INTEGER)")
    c.executemany("INSERT INTO t VALUES(?)", [(i,) for i in range(filas)])
    c.commit()
    return c                    # abierta: como el panel, con el WAL vivo


@unittest.skipUnless(LINUX and HERRAMIENTAS, "Linux con bash, tar, gzip, python3 y setpriv")
class Respaldo(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp(prefix="ids-resp-"))
        self.addCleanup(shutil.rmtree, self.d, True)
        R = self.R = self.d / "raiz"
        for rel, txt in (("etc/ids-maat/master.key", "0" * 64), ("etc/ids-maat/imagenes.json", "{}"),
                         ("srv/ids/panel/conf/usuarios.json", "[]"), ("srv/ids/panel/estado/x.json", "{}"),
                         ("srv/ids/pki/ca.crt", "CA"), ("srv/ids/puntos/p001/compose.yml", "x: 1")):
            (R / rel).parent.mkdir(parents=True, exist_ok=True)
            (R / rel).write_text(txt, encoding="utf-8")
        self.conns = [base(R / "srv/ids/panel/nodos/p001/historial.db", 500),
                      base(R / "srv/ids/estado/orq.db", 7)]
        self.addCleanup(lambda: [c.close() for c in self.conns])

    def correr(self, **env):
        e = dict(os.environ, IDS_RAIZ=str(self.R), IDS_RESPALDO_LIBRE_MB="0")
        e.update({k: str(v) for k, v in env.items()})
        return subprocess.run(["bash", str(SCRIPT)], capture_output=True, text=True, timeout=120, env=e)

    def respaldos(self):
        return sorted((self.R / "root/backups").glob("ids-maat-diario-*.tar.gz"))

    def diario(self):
        return [json.loads(x) for x in (self.R / "srv/ids/estado/orq.jsonl").read_text(encoding="utf-8").splitlines()]

    def test_respaldo_completo_sin_la_clave_y_con_las_bases_consistentes(self):
        """Capacidad nueva: un tar 0600 con conf, estado, PKI, puntos y copia de cada base (que se
        abre y tiene las filas, aunque la original siga abierta en WAL); sin master.key."""
        r = self.correr()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        [f] = self.respaldos()
        self.assertEqual(oct(f.stat().st_mode & 0o777), "0o600")
        with tarfile.open(f) as t:
            nombres = t.getnames()
            self.assertFalse([n for n in nombres if n.endswith("master.key")], nombres)
            for fin in ("etc/ids-maat/imagenes.json", "srv/ids/panel/conf/usuarios.json", "srv/ids/pki/ca.crt",
                        "srv/ids/puntos/p001/compose.yml"):
                self.assertTrue([n for n in nombres if n.endswith(fin)], (fin, nombres))
            # las bases vivas no van tal cual: solo la copia de bd/
            self.assertFalse([n for n in nombres if n.endswith(".db") and not n.startswith("bd/")], nombres)
            dst = self.d / "x"
            t.extractall(dst)
        for rel, filas in (("srv/ids/panel/nodos/p001/historial.db", 500), ("srv/ids/estado/orq.db", 7)):
            c = sqlite3.connect(dst / "bd" / rel)            # bd/<ruta dentro de la raíz>
            self.assertEqual(c.execute("SELECT COUNT(*) FROM t").fetchone()[0], filas, rel)
            c.close()
        self.assertEqual(self.diario()[-1]["codigo"], "OK")
        self.assertEqual(self.diario()[-1]["orden"], "sistema.respaldo")

    def test_retencion(self):
        """Capacidad nueva: se guardan IDS_RESPALDO_DIAS diarios; los demás respaldos no se tocan."""
        (self.R / "root/backups").mkdir(parents=True)
        otro = self.R / "root/backups/ids-maat-actualizar-viejo.tar.gz"
        otro.write_bytes(b"x")
        for i in range(4):
            v = self.R / ("root/backups/ids-maat-diario-2026010%dT000000Z.tar.gz" % (i + 1))
            v.write_bytes(b"x")
            os.utime(v, (1_700_000_000 + i, 1_700_000_000 + i))
        r = self.correr(IDS_RESPALDO_DIAS=2)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(len(self.respaldos()), 2)
        self.assertTrue(otro.exists())

    def test_sin_espacio_no_se_hace(self):
        """Corrección de defecto evitado: si no queda el margen libre, no se hace (y se anota): un
        respaldo no puede llenar el disco de un servidor que analiza tráfico."""
        r = self.correr(IDS_RESPALDO_LIBRE_MB=10 ** 9)
        self.assertEqual(r.returncode, 1)
        self.assertEqual(self.respaldos(), [])
        ult = self.diario()[-1]
        self.assertEqual(ult["codigo"], "FALLO")
        self.assertIn("libres", ult["mensaje"])
        self.assertFalse(list((self.R / "root/backups").iterdir()))

    @unittest.skipUnless(LINUX and getattr(os, "geteuid", lambda: 1)() == 0, "hay que ser root para crear bases de otro usuario")
    def test_base_de_otro_usuario_con_root_cerrado(self):
        """Corrección de defecto (2026-12-24): con /root 0700, como en un servidor real, ids-panel no
        llegaba al temporal de /root/backups y el diario fallaba siempre."""
        self.d.chmod(0o755)
        (self.R / "root").mkdir(mode=0o700, exist_ok=True)
        (self.R / "root").chmod(0o700)
        nodo = self.R / "srv/ids/panel/nodos/p001"
        for p in [nodo, *nodo.iterdir()]:
            os.chown(p, 10500, 10500)
        r = self.correr()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        [f] = self.respaldos()
        with tarfile.open(f) as t:
            self.assertIn("bd/srv/ids/panel/nodos/p001/historial.db", t.getnames())
        self.assertEqual(list((self.R / "var/tmp").iterdir()), [])       # no deja copias por ahí

    def test_ayuda_y_sintaxis(self):
        self.assertEqual(subprocess.run(["bash", "-n", str(SCRIPT)]).returncode, 0)
        r = subprocess.run(["bash", str(SCRIPT), "--help"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertIn("IDS_RESPALDO_DIAS", r.stdout)


if __name__ == "__main__":
    unittest.main()
