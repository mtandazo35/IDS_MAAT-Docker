"""La pantalla de entrada avisa cuando el panel se abre en HTTP plano desde la red (escaneo F2/F3).

El panel solo habla HTTP y el acceso lo decide el cliente: no se cierra nada, se avisa. El aviso lo
decide el navegador con su propia dirección:
- http://<servidor>:5637            -> aviso (la clave cruza la red en claro)
- https://ids.empresa.example        -> sin aviso (proxy con HTTPS delante)
- http://localhost:5637, 127.0.0.1   -> sin aviso (túnel SSH: no cruza la red)
Se ejecuta el JS de verdad de login_page() con node (sin node esa parte se omite).
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

TESTS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(TESTS, "fixtures", "panel2"))
import _dash  # noqa: E402

ARNES = r"""
const JS = %s;
const out = {};
for (const [nombre, proto, host] of %s) {
  const caja = {style: {display: 'none'}};
  global.location = {protocol: proto, hostname: host};
  global.document = {getElementById: (id) => id === 'sincifrar' ? caja : null};
  eval(JS);
  out[nombre] = caja.style.display;
}
console.log(JSON.stringify(out));
"""

CASOS = [["directo", "http:", "203.0.113.10"], ["nombre", "http:", "ids.empresa.example"],
         ["proxy", "https:", "ids.empresa.example"], ["tunel", "http:", "localhost"],
         ["tunel4", "http:", "127.0.0.1"], ["tunel6", "http:", "[::1]"]]


class LoginSinCifrar(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.a = _dash.Arbol(cls.tmp.name, puntos={"p001": _dash.punto("norte", 1)})
        cls.d = _dash.cargar(cls.a)
        cls.html = cls.d.login_page()

    @classmethod
    def tearDownClass(cls):
        _dash.restaurar()
        cls.tmp.cleanup()

    def test_el_aviso_esta_oculto_y_dice_que_hacer(self):
        self.assertIn('id="sincifrar"', self.html)
        self.assertIn("<code>--dominio</code>", self.html)               # v0.1.27: ya no hay --proxy
        self.assertNotIn("--proxy", self.html)
        self.assertIn("Conexión sin cifrar (HTTP)", self.html)
        self.assertIn("túnel SSH", self.html)
        self.assertRegex(self.html, r"\.sincifrar\{display:none")      # sin JS no estorba

    def test_el_formulario_no_cambia(self):
        self.assertIn('<form method=post action="/login">', self.html)
        self.assertIn("name=clave type=password", self.html)

    def test_solo_avisa_en_http_que_cruza_la_red(self):
        if not shutil.which("node"):
            self.skipTest("sin node")
        m = re.search(r"<script>(.*?)</script>", self.html, re.S)
        self.assertIsNotNone(m)
        r = subprocess.run(["node", "-e", ARNES % (json.dumps(m.group(1)), json.dumps(CASOS))],
                           capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        o = json.loads(r.stdout)
        self.assertEqual(o, {"directo": "block", "nombre": "block", "proxy": "none",
                             "tunel": "none", "tunel4": "none", "tunel6": "none"})


if __name__ == "__main__":
    unittest.main()
