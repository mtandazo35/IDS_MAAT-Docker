"""Feed OSINT de CIRCL (MISP) en Feeds y reputación (issue #21).

Tipo: nueva función. CIRCL publica un manifest y un JSON por evento; se baja dentro del ciclo normal
de feeds (cada 15 min, respetando el intervalo diario de la fuente), solo lo nuevo o cambiado, con
tope por vuelta, y se filtra por TLP white/clear, antigüedad y `to_ids`.
Datos de ejemplo: example.net/example.org, 192.0.2.x y 198.51.100.x, UUIDs inventados.
"""
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

AQUI = os.path.dirname(os.path.abspath(__file__))
LIB = os.path.join(os.path.dirname(AQUI), "images", "panel", "rootfs", "usr", "local", "lib", "ids-panel")
for ruta in (AQUI, LIB):
    if ruta not in sys.path:
        sys.path.insert(0, ruta)

import feed_circl as C  # noqa: E402
import test_feeds_panel as TF  # noqa: E402

AHORA = int(time.time())
HOY = time.strftime("%Y-%m-%d", time.gmtime(AHORA))
VIEJO = time.strftime("%Y-%m-%d", time.gmtime(AHORA - 400 * 86400))
U1 = "11111111-1111-4111-8111-111111111111"     # white, reciente: entra
U2 = "22222222-2222-4222-8222-222222222222"     # amber: no entra
U3 = "33333333-3333-4333-8333-333333333333"     # white pero viejo: no entra
U4 = "44444444-4444-4444-8444-444444444444"     # clear, reciente: entra


def tag(*nombres):
    return [{"name": n} for n in nombres]


def manifest(ts1=100, ts4=100):
    return {U1: {"timestamp": str(ts1), "date": HOY, "Tag": tag("tlp:white", "osint:source-type=\"blog-post\"")},
            U2: {"timestamp": "100", "date": HOY, "Tag": tag("tlp:amber")},
            U3: {"timestamp": "100", "date": VIEJO, "Tag": tag("tlp:white")},
            U4: {"timestamp": str(ts4), "date": HOY, "Tag": tag("tlp:clear")}}


def evento(uuid, attrs, tlp="tlp:white", fecha=HOY, objetos=()):
    return {"Event": {"uuid": uuid, "date": fecha, "Tag": tag(tlp), "Attribute": attrs,
                      "Object": [{"Attribute": list(o)} for o in objetos]}}


def a(tipo, valor, to_ids=True):
    return {"type": tipo, "value": valor, "to_ids": to_ids}


EVENTOS = {
    U1: evento(U1, [a("ip-dst", "192.0.2.10"), a("domain", "c2.example.net"),
                    a("url", "http://descarga.example.org/x.exe"), a("ip-src", "198.51.100.7", to_ids=False),
                    a("domain", "github.com"), a("ip-dst", "10.0.0.5"), a("md5", "d41d8cd98f00b204e9800998ecf8427e"),
                    a("ip-dst|port", "192.0.2.11|4444")],
               objetos=[[a("hostname", "panel.example.net"), a("domain", "contexto.example.net", to_ids=False)]]),
    U2: evento(U2, [a("ip-dst", "192.0.2.20"), a("domain", "ambar.example.net")], tlp="tlp:amber"),
    U3: evento(U3, [a("ip-dst", "192.0.2.30")], fecha=VIEJO),
    U4: evento(U4, [a("domain", "phish.example.org")], tlp="tlp:clear"),
}


def dom_valido(d):
    d = str(d or "").strip().lower().rstrip(".")
    return d if "." in d and d.split(".")[-1].isalpha() else ""


def compartido(d):
    return d == "github.com" or d.endswith(".github.com")


class Puro(unittest.TestCase):
    """feed_circl solo: manifest y eventos inventados, fetch simulado."""

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="circl-"))
        self.estado = str(self.dir / "estado.json")
        self.pedidas = []

    def fetch(self, url):
        self.pedidas.append(url.rsplit("/", 1)[1])
        return json.dumps(EVENTOS[url.rsplit("/", 1)[1][:-5]])

    def vuelta(self, man=None, tope=50):
        return C.actualizar(json.dumps(man or manifest()), "https://feed.example.net/osint/manifest.json",
                            self.fetch, self.estado, AHORA, dom_valido, compartido, dias=180, tope=tope)

    def test_filtros_tlp_antiguedad_to_ids_y_tipos(self):
        items, quedan = self.vuelta()
        self.assertEqual(quedan, 0)
        self.assertEqual(sorted(self.pedidas), [U1 + ".json", U4 + ".json"])   # ni amber ni viejo se bajan
        self.assertEqual(items, {"192.0.2.10", "192.0.2.11", "c2.example.net", "descarga.example.org",
                                 "panel.example.net", "phish.example.org"})
        # fuera: to_ids false, plataforma compartida, red privada, hash, el amber y el viejo
        for fuera in ("198.51.100.7", "contexto.example.net", "github.com", "10.0.0.5", "192.0.2.20",
                      "ambar.example.net", "192.0.2.30"):
            self.assertNotIn(fuera, items)

    def test_solo_baja_lo_cambiado(self):
        self.vuelta()
        self.pedidas.clear()
        items, _ = self.vuelta()
        self.assertEqual(self.pedidas, [])                       # nada cambió: no se baja ningún evento
        self.assertIn("c2.example.net", items)                    # y lo vigente sigue
        self.vuelta(manifest(ts1=200))
        self.assertEqual(self.pedidas, [U1 + ".json"])           # solo el que cambió de timestamp

    def test_tope_por_vuelta_y_pendientes(self):
        items, quedan = self.vuelta(tope=1)
        self.assertEqual((len(self.pedidas), quedan, C.pendientes(self.estado)), (1, 1, 1))
        items, quedan = self.vuelta(tope=1)
        self.assertEqual((len(self.pedidas), quedan, C.pendientes(self.estado)), (2, 0, 0))
        self.assertIn("phish.example.org", items)
        self.assertIn("c2.example.net", items)

    def test_evento_que_sale_del_manifest_o_envejece_se_olvida(self):
        self.vuelta()
        man = manifest()
        del man[U4]
        items, _ = self.vuelta(man)
        self.assertNotIn("phish.example.org", items)

    def test_un_evento_caido_se_reintenta(self):
        def falla(url):
            raise OSError("caído")
        items, quedan = C.actualizar(json.dumps(manifest()), "https://feed.example.net/osint/manifest.json",
                                     falla, self.estado, AHORA, dom_valido, compartido)
        self.assertEqual((items, quedan), (set(), 2))
        items, quedan = self.vuelta()
        self.assertEqual(quedan, 0)
        self.assertIn("c2.example.net", items)

    def test_manifest_roto_es_error(self):
        for malo in ("<html>", "[1, 2]"):
            with self.assertRaises(ValueError):
                C.actualizar(malo, "https://feed.example.net/m.json", self.fetch, self.estado, AHORA,
                             dom_valido, compartido)

    def test_sin_tlp_o_con_dos_tlp_no_entra(self):
        self.assertFalse(C.tlp_ok({"Tag": []}))
        self.assertFalse(C.tlp_ok({"Tag": tag("tlp:white", "tlp:amber")}))
        self.assertTrue(C.tlp_ok({"Tag": tag("TLP:CLEAR")}))


@unittest.skipUnless(TF.HAY_CRYPTO, "falta cryptography (python3-cryptography en la imagen)")
class EnElCiclo(unittest.TestCase):
    """feeds_update.py de verdad contra un servidor local: la fuente se baja SOLA dentro del ciclo de
    15 min cuando le toca (intervalo diario) y no antes; IPs a reputación, dominios a contexto-dominios.lst (no bloquean)."""

    setUpClass = classmethod(TF.Feeds.setUpClass.__func__)
    tearDownClass = classmethod(TF.Feeds.tearDownClass.__func__)
    setUp = TF.Feeds.setUp
    tearDown = TF.Feeds.tearDown
    correr = TF.Feeds.correr
    meta = TF.Feeds.meta

    def poner(self, man):
        extra = {"/circl/manifest.json": json.dumps(man)}
        extra.update({"/circl/%s.json" % u: json.dumps(e) for u, e in EVENTOS.items()})
        TF.Servidor.cuerpos_extra = extra

    def pedidas_circl(self):
        return [p for p, _h in TF.Servidor.vistas if p.startswith("/circl/")]

    def test_baja_cuando_toca_y_no_antes(self):
        self.poner(manifest())
        r = self.correr()
        self.assertEqual(r.returncode, 0, r.stderr)
        s = self.meta()["sources"]["circl-osint"]
        self.assertEqual((s["estado"], s["vigente"], s["categoria"], s["atribucion"]),
                         ("valido", True, "osint", "CIRCL (CC-BY 4.0)"))
        self.assertEqual(sorted(self.pedidas_circl()), ["/circl/%s.json" % U1, "/circl/%s.json" % U4,
                                                        "/circl/manifest.json"])
        feeds = self.panel / "feeds"
        rep = (feeds / "reputation.lst").read_text(encoding="utf-8").splitlines()
        dom = (feeds / "contexto-dominios.lst").read_text(encoding="utf-8").splitlines()
        self.assertIn("192.0.2.10\tcircl-osint", rep)
        self.assertIn("c2.example.net\tcircl-osint", dom)
        self.assertNotIn("192.0.2.10\tcircl-osint", dom)
        self.assertFalse(any(l.startswith("github.com") for l in dom))
        # solo contexto: los dominios de CIRCL no entran en la lista que bloquea el DNS
        bloquea = (feeds / "domains.lst").read_text(encoding="utf-8") if (feeds / "domains.lst").exists() else ""
        self.assertNotIn("circl-osint", bloquea)

        # siguiente vuelta del ciclo (15 min después): dentro del intervalo diario, no se pide nada
        TF.Servidor.vistas = []
        self.correr()
        self.assertEqual(self.pedidas_circl(), [])
        self.assertIn("c2.example.net\tcircl-osint",
                      (feeds / "contexto-dominios.lst").read_text(encoding="utf-8").splitlines())

        # pasado el día: le toca; baja el manifest y solo el evento que cambió
        ruta_meta = feeds / "reputation.meta"
        m = json.loads(ruta_meta.read_text(encoding="utf-8"))
        m["sources"]["circl-osint"]["fetched_valid"] -= 25 * 3600
        ruta_meta.write_text(json.dumps(m), encoding="utf-8")
        self.poner(manifest(ts1=200))
        TF.Servidor.vistas = []
        self.correr()
        self.assertEqual(sorted(self.pedidas_circl()), ["/circl/%s.json" % U1, "/circl/manifest.json"])

    def test_con_pendientes_sigue_en_la_vuelta_siguiente(self):
        """Si la vuelta anterior dejó eventos sin bajar (tope por vuelta), la siguiente vuelta del
        ciclo sigue aunque no haya pasado el día; sin pendientes, espera."""
        self.poner(manifest())
        self.correr()
        estado = self.panel / "feeds" / "src" / "circl-osint.estado.json"
        d = json.loads(estado.read_text(encoding="utf-8"))
        d["pendientes"] = 3
        estado.write_text(json.dumps(d), encoding="utf-8")
        TF.Servidor.vistas = []
        self.correr()
        self.assertIn("/circl/manifest.json", self.pedidas_circl())

    def test_caida_conserva_lo_anterior_y_reintenta(self):
        self.poner(manifest())
        self.correr()
        ruta_meta = self.panel / "feeds" / "reputation.meta"
        m = json.loads(ruta_meta.read_text(encoding="utf-8"))
        m["sources"]["circl-osint"]["fetched_valid"] -= 25 * 3600
        ruta_meta.write_text(json.dumps(m), encoding="utf-8")
        TF.Servidor.caidas = {"/circl/manifest.json"}
        self.correr()
        s = self.meta()["sources"]["circl-osint"]
        self.assertEqual((s["estado"], s["vigente"]), ("error", True))    # dentro del TTL de 72 h
        self.assertIn("c2.example.net\tcircl-osint",
                      (self.panel / "feeds" / "contexto-dominios.lst").read_text(encoding="utf-8").splitlines())


if __name__ == "__main__":
    unittest.main()
