"""Los errores que ve el usuario salen en español y la interfaz dice «Punto» (QA U-07, U-08, U-11).

- `error_es`: «[Errno 111] Connection refused», «timed out» o «[SSL: CERTIFICATE_VERIFY_FAILED]»
  salen redactados; los mensajes del panel (ValueError, IOError sin errno) pasan tal cual; un fallo
  de programación no enseña su traza en la pantalla.
- Las reglas MikroTik de Ajustes: con la sesión caducada o sin permiso lo dicen, en vez de pintar
  el HTML del login como si fueran reglas; un fallo de red no sale como «TypeError: Failed to fetch».
  Se ejecuta el JS de verdad con node (sin node esa parte se omite).
- El diagnóstico de «Probar la conexión» (puntos_web) reconoce los textos ya traducidos.
- El selector de la barra («Punto», «Todos los puntos») lo comprueban test_panel_todos_grupo y
  test_panel_alcance.
"""
import errno
import importlib
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import unittest

TESTS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(TESTS, "fixtures", "panel2"))
import _dash  # noqa: E402


class ErroresEs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.a = _dash.Arbol(cls.tmp.name, puntos={"p001": _dash.punto("norte", 1),
                                                  "p002": _dash.punto("sur", 2)})
        cls.d = _dash.cargar(cls.a)

    @classmethod
    def tearDownClass(cls):
        _dash.restaurar()
        cls.tmp.cleanup()

    def test_red_certificado_y_disco_en_espanol(self):
        e = self.d.error_es
        casos = [
            (ConnectionRefusedError(errno.ECONNREFUSED, "Connection refused"), "rechazó la conexión"),
            (socket.timeout("timed out"), "no respondió a tiempo"),
            (TimeoutError("timed out"), "no respondió a tiempo"),
            (ssl.SSLCertVerificationError(1, "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed"),
             "certificado"),
            (ssl.SSLError(1, "[SSL: WRONG_VERSION_NUMBER] wrong version number"), "TLS"),
            (PermissionError(errno.EACCES, "Permission denied", "/data/x.json"), "sin permiso"),
            (OSError(errno.ENOSPC, "No space left on device"), "disco del servidor está lleno"),
            (ConnectionResetError(errno.ECONNRESET, "Connection reset by peer"), "cortó la conexión"),
            (socket.gaierror(-2, "Name or service not known"), "resolver el nombre"),
        ]
        for ex, frase in casos:
            with self.subTest(ex=repr(ex)):
                t = e(ex)
                self.assertIn(frase, t)
                for ingles in ("Errno", "refused", "timed out", "SSL:", "denied", "/data/", "reset by"):
                    self.assertNotIn(ingles, t)

    def test_mensajes_del_panel_pasan_tal_cual(self):
        e = self.d.error_es
        self.assertEqual(e(ValueError("La IP 192.0.2.300 no es válida")), "La IP 192.0.2.300 no es válida")
        self.assertEqual(e(IOError("TLS handshake falló — revisa la API-SSL")), "TLS handshake falló — revisa la API-SSL")
        self.assertEqual(e(self.d.PuntoEnBaja("el punto se está dando de baja")), "el punto se está dando de baja")

    def test_fallo_de_programacion_sin_traza_en_pantalla(self):
        t = self.d.error_es(KeyError("clave_interna"))
        self.assertIn("error interno", t)
        self.assertNotIn("clave_interna", t)

    def test_probar_conexion_sin_ingles(self):
        """mk_probar con el router caído ya no dice «No conectó: timed out»."""
        def caido(_d):
            raise socket.timeout("timed out")
        orig_conectar, orig_cargar = self.d.mk_conectar, self.d.cargar_mk_de
        self.d.mk_conectar = caido
        self.d.cargar_mk_de = lambda _r: {"USER": "api", "PASS": "x"}
        try:
            ok, msg = self.d.mk_probar("p001")
        finally:
            self.d.mk_conectar, self.d.cargar_mk_de = orig_conectar, orig_cargar
        self.assertFalse(ok)
        self.assertEqual(msg, "No conectó: el equipo no respondió a tiempo")

    def test_diagnostico_de_la_ficha_reconoce_los_textos_traducidos(self):
        pw = importlib.import_module("puntos_web")
        p = {"id": "p001", "mk_ip": "192.0.2.1"}
        casos = [("No conectó: el equipo no respondió a tiempo", "no contestó a tiempo"),
                 ("No conectó: el equipo rechazó la conexión (puerto cerrado o servicio apagado)",
                  "no pudo abrir el relé"),
                 ("No conectó: el equipo cortó la conexión", "cortó la conexión")]
        for msg, frase in casos:
            with self.subTest(msg=msg):
                texto, _ordenes = pw._guia_fallo(msg, {}, p)
                self.assertIn(frase, texto)


ARNES = r"""
const JS = %s;
global.document = {getElementById: () => null};
let caja = '';
eval(JS.replace(/^<script>|<\/script>$/g, ''));
_accBox = (h) => { caja = h; };
_accRid = () => 'p001';
global.URLSearchParams = function () { this.set = () => {}; this.toString = () => ''; };
function resp(tipo) {
  if (tipo === 'red') return Promise.reject(new TypeError('Failed to fetch'));
  return Promise.resolve({ok: tipo === 'bien', status: tipo === '403' ? 403 : (tipo === '500' ? 500 : 200),
    redirected: tipo === 'login', url: tipo === 'login' ? 'http://x/login' : 'http://x/mikrotik/reglas/ver',
    text: () => Promise.resolve(tipo === 'login' ? '<html>Entrar</html>' : 'OK reglas')});
}
const tic = () => new Promise((ok) => setImmediate(ok));
(async () => {
  const out = {};
  for (const t of ['bien', 'login', '403', '500', 'red']) {
    caja = ''; let leido = null;
    global.fetch = () => resp(t);
    _accPost('/mikrotik/reglas/ver', 'x', (x) => { leido = x; });
    for (let i = 0; i < 5; i++) await tic();
    out[t] = {caja, leido};
  }
  console.log(JSON.stringify(out));
})();
"""


class ReglasJs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not shutil.which("node"):
            raise unittest.SkipTest("sin node")
        lib = os.path.join(TESTS, "..", "images", "panel", "rootfs", "usr", "local", "lib", "ids-panel")
        src = open(os.path.join(lib, "dashboard.py"), encoding="utf-8").read()
        i = src.index("function _accEsc(")
        j = src.index("function reglasVerificar(", i)
        # el trozo del modulo es una concatenacion de literales de Python: se evalua tal cual
        trozo = src[src.rindex("\n", 0, i):src.rindex("\n", 0, j)]
        lineas = [ln.strip() for ln in trozo.splitlines() if ln.strip().startswith('"')]
        cls.js = "".join(eval(ln) for ln in lineas)  # noqa: S307 (literales del propio repo)

    def test_sesion_permiso_y_red(self):
        r = subprocess.run(["node", "-e", ARNES % json.dumps(self.js)], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        o = json.loads(r.stdout)
        self.assertEqual(o["bien"]["leido"], "OK reglas")
        self.assertIn("La sesión caducó", o["login"]["caja"])
        self.assertIsNone(o["login"]["leido"])
        self.assertIn("no tiene permiso", o["403"]["caja"])
        self.assertIn("respondió con un error", o["500"]["caja"])
        self.assertIn("No se pudo hablar con el panel", o["red"]["caja"])
        for t in ("login", "403", "500", "red"):
            self.assertNotIn("TypeError", o[t]["caja"])
            self.assertNotIn("Entrar", o[t]["caja"])


if __name__ == "__main__":
    unittest.main()
