"""Phishing.Database e IPsum en Feeds y reputación (issue #20).

Tipo: nueva función. Dos fuentes abiertas más, que se bajan SOLAS dentro de la vuelta de feeds de
siempre (feeds_update.py, cada 15 min, respetando el intervalo de cada fuente):
- Phishing.Database: dominios de phishing activos, nombre exacto (x.pages.dev sí, pages.dev nunca),
  descarga condicional (ETag → 304 conserva la copia) y un tope que se dice en la tabla.
- IPsum nivel 3: IPs en 3 o más listas públicas, como CONTEXTO (no suma riesgo ni entra en los
  destinos a cortar), y la primera en reputation.lst para que cualquier otro feed gane.
Las fuentes se sirven desde el HTTP local de test_feeds_panel: nada sale a internet.
Datos de ejemplo: 192.0.2.x, 198.51.100.x, dominios .test.
"""
import ast
import json
import unittest

import test_feeds_panel as base

PHISHDB = ("# Phishing.Database ACTIVE\n"
           "x.pages.dev\n"            # subdominio de plataforma: es del atacante, entra
           "pages.dev\n"              # la raíz de la plataforma: nunca
           "malo.vercel.app\n"
           "github.com\n"             # compartido: nunca
           "phish-uno.test\n"
           "phish-dos.test\n"
           "x.pages.dev\n")           # repetido
IPSUM = "# IPsum nivel 3\n192.0.2.90\n198.51.100.91\n192.0.2.10\n"   # 192.0.2.10 también está en feodo


@unittest.skipUnless(base.HAY_CRYPTO, "falta cryptography (python3-cryptography en la imagen)")
class ListasNuevas(unittest.TestCase):
    setUpClass = base.Feeds.__dict__["setUpClass"]
    tearDownClass = base.Feeds.__dict__["tearDownClass"]
    tearDown = base.Feeds.tearDown
    correr = base.Feeds.correr
    meta = base.Feeds.meta

    def setUp(self):
        base.Feeds.setUp(self)
        base.Servidor.cuerpos_extra = {"/phishdb": PHISHDB, "/ipsum": IPSUM}

    def _conf_extra(self, linea):
        conf = self.panel / "conf" / "feeds.conf"
        conf.write_text(conf.read_text(encoding="utf-8") + linea + "\n", encoding="utf-8")

    def _envejecer(self, fuente, segundos):
        """Como si la última descarga de `fuente` hubiera sido hace `segundos` más."""
        ruta = self.panel / "feeds" / "reputation.meta"
        m = json.loads(ruta.read_text(encoding="utf-8"))
        s = m["sources"][fuente]
        for k in ("intentado", "fetched_valid"):
            if s.get(k):
                s[k] = int(s[k]) - segundos
        s["expira"] = int(s.get("fetched_valid") or 0) + int(s["ttl_horas"]) * 3600
        ruta.write_text(json.dumps(m), encoding="utf-8")

    def _pedidas(self, ruta):
        return sum(1 for p, _h in base.Servidor.vistas if p.split("?")[0] == ruta)

    def _lineas(self, nombre):
        return (self.panel / "feeds" / nombre).read_text(encoding="utf-8").splitlines()

    def test_phishing_database_nombre_exacto_sin_plataformas_ni_compartidos(self):
        r = self.correr()
        self.assertEqual(r.returncode, 0, r.stderr)
        ph = [l for l in self._lineas("phishing.lst") if l.endswith("\tphishing-database")]
        self.assertEqual(sorted(ph), ["malo.vercel.app\tphishing-database", "phish-dos.test\tphishing-database",
                                      "phish-uno.test\tphishing-database", "x.pages.dev\tphishing-database"])
        s = self.meta()["sources"]["phishing-database"]
        self.assertEqual((s["estado"], s["categoria"], s["count"], s["publicados"], s["recortada"]),
                         ("valido", "phishing", 4, 4, False))

    def test_tope_en_el_orden_publicado_y_la_tabla_lo_dice(self):
        self._conf_extra("PHISHDB_MAX=2")
        self.assertEqual(self.correr().returncode, 0)
        ph = [l.split("\t")[0] for l in self._lineas("phishing.lst") if l.endswith("\tphishing-database")]
        self.assertEqual(sorted(ph), ["malo.vercel.app", "x.pages.dev"])       # los 2 primeros publicados
        s = self.meta()["sources"]["phishing-database"]
        self.assertEqual((s["count"], s["publicados"], s["recortada"]), (2, 4, True))
        # la tabla de Feeds (feeds_tabla en dashboard.py) enseña «recortada: N de M»
        dash = (base.LIB / "dashboard.py").read_text(encoding="utf-8")
        self.assertIn("recortada: {int(s.get('count') or 0):,} de", dash)

    def test_304_conserva_la_copia_y_la_da_por_fresca(self):
        base.Servidor.etags = {"/phishdb": '"v1"'}
        self.assertEqual(self.correr().returncode, 0)
        self.assertEqual(self.meta()["sources"]["phishing-database"]["etag"], '"v1"')
        antes = self._lineas("phishing.lst")
        self._envejecer("phishing-database", 7 * 3600)        # ya le toca (intervalo 6 h)
        viejo = self.meta()["sources"]["phishing-database"]["fetched_valid"]
        base.Servidor.cuerpos_extra["/phishdb"] = "otro-distinto.test\n"   # no se llega a leer: 304
        base.Servidor.vistas = []
        self.assertEqual(self.correr().returncode, 0)
        pedida = [h for p, h in base.Servidor.vistas if p == "/phishdb"]
        self.assertEqual(len(pedida), 1)
        self.assertEqual({k.lower(): v for k, v in pedida[0].items()}.get("if-none-match"), '"v1"')
        self.assertEqual(self._lineas("phishing.lst"), antes)
        s = self.meta()["sources"]["phishing-database"]
        self.assertEqual((s["estado"], s["count"]), ("valido", 4))
        self.assertGreater(s["fetched_valid"], viejo)

    def test_la_vuelta_de_feeds_las_baja_cuando_les_toca_y_no_antes(self):
        """Lo pide el user: se bajan solas en el ciclo de siempre, con su intervalo (Phishing.Database
        6 h, IPsum 24 h), sin descargas a mano ni temporizadores aparte."""
        self.assertEqual(self.correr().returncode, 0)
        self.assertEqual((self._pedidas("/phishdb"), self._pedidas("/ipsum")), (1, 1))
        # otra vuelta a los 15 min: no les toca
        self.assertEqual(self.correr().returncode, 0)
        self.assertEqual((self._pedidas("/phishdb"), self._pedidas("/ipsum")), (1, 1))
        # pasadas 7 h: le toca a Phishing.Database, todavía no a IPsum
        self._envejecer("phishing-database", 7 * 3600)
        self._envejecer("ipsum", 7 * 3600)
        self.assertEqual(self.correr().returncode, 0)
        self.assertEqual((self._pedidas("/phishdb"), self._pedidas("/ipsum")), (2, 1))
        # pasadas 25 h: también a IPsum
        self._envejecer("ipsum", 18 * 3600)
        self.assertEqual(self.correr().returncode, 0)
        self.assertEqual(self._pedidas("/ipsum"), 2)
        self.assertEqual(self.meta()["sources"]["ipsum"]["estado"], "valido")

    def test_error_reintenta_y_conserva_lo_anterior(self):
        self.assertEqual(self.correr().returncode, 0)
        self._envejecer("phishing-database", 7 * 3600)
        base.Servidor.caidas.add("/phishdb")
        self.assertEqual(self.correr().returncode, 0)
        s = self.meta()["sources"]["phishing-database"]
        self.assertEqual(s["estado"], "error")
        self.assertTrue(s["vigente"])                     # la copia de antes sigue valiendo hasta caducar
        self.assertIn("x.pages.dev\tphishing-database", self._lineas("phishing.lst"))

    def test_ipsum_es_contexto_y_no_bloquea_destinos(self):
        self.assertEqual(self.correr().returncode, 0)
        rep = self._lineas("reputation.lst")
        self.assertIn("192.0.2.90\tipsum", rep)
        # la primera: en reputation.lst «la última línea manda», así que feodo gana en 192.0.2.10
        self.assertLess(rep.index("192.0.2.10\tipsum"), rep.index("192.0.2.10\tfeodo"))
        self.assertEqual(self.meta()["sources"]["ipsum"]["categoria"], "reputacion-agregada")
        # ni en los destinos a cortar ni sumando riesgo: es contexto, como Tor
        arbol = ast.parse((base.LIB / "dashboard.py").read_text(encoding="utf-8"))
        const = {}
        for n in arbol.body:
            if isinstance(n, ast.Assign) and isinstance(n.targets[0], ast.Name) \
                    and n.targets[0].id in ("DST_FEED_OK", "_FAST_REP_C2", "_FAST_REP_CONTEXTO"):
                const[n.targets[0].id] = ast.literal_eval(n.value)
        self.assertNotIn("reputacion-agregada", const["DST_FEED_OK"])
        self.assertNotIn("reputacion-agregada", const["_FAST_REP_C2"])
        self.assertIn("reputacion-agregada", const["_FAST_REP_CONTEXTO"])
        rep_html = (base.LIB / "html_report.py").read_text(encoding="utf-8")
        self.assertIn('REP_CONTEXTO = ("anonimizador", "reputacion-agregada")', rep_html)


if __name__ == "__main__":
    unittest.main()
