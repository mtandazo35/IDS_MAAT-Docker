"""Un punto directo no recibe la clave de ids-api sin un certificado confirmado (escaneo F1).

En un punto directo no hay túnel: la API del MikroTik se alcanza por la LAN, y sin un certificado
confirmado nadie autentica al router; quien esté en medio se llevaría la clave. Ahora:
- directo + API-SSL sin huella fijada: no hay /login; la huella que presenta queda vista para que
  la ficha ofrezca confirmarla.
- directo + huella fijada que coincide: /login como siempre.
- directo + API sin SSL (8728): nunca /login, ni siquiera para crear el certificado.
- punto por VPN: igual que antes (el túnel protege la clave).
- «Probar la conexión» explica qué hacer.
"""
import hashlib
import importlib
import os
import sys
import tempfile
import unittest

TESTS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(TESTS, "fixtures", "panel2"))
import _dash  # noqa: E402

CERT = b"certificado-de-prueba"
FP = hashlib.sha256(CERT).hexdigest()


class _Sock:
    def __init__(self, cert=CERT):
        self.cert, self.cerrado = cert, False
    def getpeercert(self, binary_form=False):
        return self.cert
    def settimeout(self, _t):
        pass
    def close(self):
        self.cerrado = True


class DirectoHuella(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.a = _dash.Arbol(cls.tmp.name, puntos={"p001": _dash.punto("norte", 1)})
        cls.d = _dash.cargar(cls.a)

    @classmethod
    def tearDownClass(cls):
        _dash.restaurar()
        cls.tmp.cleanup()

    def setUp(self):
        d = self.d
        self.enviado, self.abiertos, self.sock = [], [], _Sock()
        self.orig = {k: getattr(d, k) for k in ("_punto_directo", "_mk_tls_wrap", "_mk_abrir_unix",
                                                 "_mk_send", "_mk_reply")}
        self.directo = True
        d._punto_directo = lambda pid: self.directo
        d._mk_tls_wrap = lambda host, port, timeout, con_certificado=False: (self.abiertos.append("tls"), self.sock)[1]
        d._mk_abrir_unix = lambda ruta, timeout: (self.abiertos.append("claro"), self.sock)[1]
        d._mk_send = lambda s, w: self.enviado.append(list(w))
        d._mk_reply = lambda s: (True, [["!done"]], "")

    def tearDown(self):
        for k, v in self.orig.items():
            setattr(self.d, k, v)

    def conf(self, **extra):
        c = {"ROUTER_ID": "p001", "USER": "ids-api", "PASS": "CLAVE-NO-REAL", "PORT": "8729"}
        c.update(extra)
        return c

    def logins(self):
        return [w for w in self.enviado if w and w[0] == "/login"]

    def test_directo_sin_huella_no_manda_la_clave(self):
        with self.assertRaises(self.d.HuellaNoConfirmada) as cm:
            self.d.mk_conectar(self.conf())
        self.assertEqual(cm.exception.motivo, "sin_directo")
        self.assertEqual(self.logins(), [])
        self.assertTrue(self.sock.cerrado)
        self.assertEqual(self.d.huella_vista("p001"), FP)               # la ficha puede confirmarla
        self.assertIn("es directo (sin VPN)", str(cm.exception))
        self.assertNotIn("CLAVE-NO-REAL", str(cm.exception))

    def test_directo_con_la_huella_confirmada_entra(self):
        self.d.mk_conectar(self.conf(CERT_FP=FP, CERT_FP_QUIEN="admin"))
        self.assertEqual(len(self.logins()), 1)

    def test_directo_con_otra_huella_no_entra(self):
        with self.assertRaises(self.d.HuellaNoConfirmada) as cm:
            self.d.mk_conectar(self.conf(CERT_FP="ab" * 32, CERT_FP_QUIEN="admin"))
        self.assertEqual(cm.exception.motivo, "distinta")
        self.assertEqual(self.logins(), [])

    def test_directo_por_la_api_sin_ssl_nunca(self):
        with self.assertRaises(self.d.HuellaNoConfirmada) as cm:
            self.d.mk_conectar(self.conf(TLS="0", PORT="8728"))
        self.assertEqual(cm.exception.motivo, "claro_directo")
        self.assertEqual(self.abiertos, [])                             # ni se abre el relé
        self.assertEqual(self.logins(), [])

    def test_directo_tampoco_crea_el_certificado_por_la_api_normal(self):
        rele = self.d.nodos.api_sock_claro("p001")
        with self.assertRaises(self.d.HuellaNoConfirmada):
            self.d.mk_conectar(self.conf(TLS="0", PORT="8728"), rele=rele)
        self.assertEqual(self.logins(), [])

    def test_punto_por_vpn_igual_que_antes(self):
        self.directo = False
        self.d.mk_conectar(self.conf())                                 # sin huella: entra (túnel)
        self.d.mk_conectar(self.conf(TLS="0", PORT="8728"))             # API normal: entra
        self.assertEqual(len(self.logins()), 2)

    def test_punto_directo_se_lee_del_estado(self):
        d = self.d
        d._punto_directo = self.orig["_punto_directo"]
        orig = d.nodos.leer_estado
        try:
            d.nodos.leer_estado = lambda: {"puntos": {"p001": {"modo": "directo"}, "p002": {"modo": "vpn"}}}
            self.assertTrue(d._punto_directo("p001"))
            self.assertFalse(d._punto_directo("p002"))
            self.assertFalse(d._punto_directo("p009"))
        finally:
            d.nodos.leer_estado = orig

    def test_la_ficha_explica_que_hacer(self):
        pw = importlib.import_module("puntos_web")
        p = {"id": "p001", "modo": "directo", "mk_ip": "192.0.2.1"}
        for motivo, frase in (("sin_directo", "La huella coincide: confirmar"), ("claro_directo", "API-SSL (8729)")):
            msg = "No conectó: " + str(self.d.HuellaNoConfirmada("p001", motivo, ""))
            texto, ordenes = pw._guia_fallo(msg, {}, p)
            self.assertIn("directo (sin VPN)", texto)
            self.assertIn(frase, texto)
            self.assertTrue(any("certificate" in o for o in ordenes), ordenes)


if __name__ == "__main__":
    unittest.main()
