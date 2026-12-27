"""DNS en el informe de conducta (el user, 2026-12-26: «Datos de DNS en el informe de conducta»).

Tipo de cada prueba en su docstring. Datos RFC 5737 / 10.x y dominios .example / example.net.

El DNS del IDS no guarda consultas por cliente (log-queries: no, rpz-log: no). Lo que hay por
abonado son las peticiones DNS que ve Suricata en el espejo (dns.json); el histórico las cruza con lo
que bloquea la zona RPZ y el informe enseña, por abonado, las consultas a dominios bloqueados.
"""
import json
import os
import sys
import tempfile
import unittest

AQUI = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, AQUI)
sys.path.insert(0, os.path.join(AQUI, "fixtures", "panel2"))
import _dash  # noqa: E402

LIB = os.path.join(os.path.dirname(AQUI), "images", "panel", "rootfs", "usr", "local", "lib", "ids-panel")
sys.path.insert(0, LIB)
import conducta_dns  # noqa: E402

ABONADO, OTRO, LIMPIO = "10.0.0.21", "10.0.0.22", "10.0.0.23"


def consulta(src, dominio, hace=30, formato="v2"):
    dns = {"v2": {"version": 2, "type": "query", "id": 1, "rrname": dominio, "rrtype": "A"},
           "s8": {"version": 3, "type": "request", "id": 1, "queries": [{"rrname": dominio, "rrtype": "A"}]}}
    ev = {"timestamp": _dash.marca(hace), "event_type": "dns", "src_ip": src, "src_port": 53000,
          "dest_ip": "192.0.2.53", "dest_port": 53, "proto": "UDP", "dns": dns[formato]}
    return json.dumps(ev, separators=(",", ":"))


class Clasificador(unittest.TestCase):
    def test_precedencia_y_padres(self):
        """Funcional: un subdominio de un bloqueado cuenta (la zona publica «*.dominio») y, si está en
        dos fuentes, gana la primera (IA > malware > phishing > listas, como dns_ids.regenerar)."""
        cl = conducta_dns.Clasificador([("ia", {"malo.example"}), ("malware", {"malo.example", "c2.example"}),
                                        ("phishing", {"banco-falso.example.net"})])
        self.assertEqual(cl.fuente("malo.example"), "ia")
        self.assertEqual(cl.fuente("a.b.c2.example."), "malware")
        self.assertEqual(cl.fuente("login.banco-falso.example.net"), "phishing")
        self.assertIsNone(cl.fuente("example"))
        self.assertIsNone(cl.fuente("bien.example"))
        self.assertIsNone(cl.fuente(""))

    def test_nunca_bloquear_manda(self):
        """Conservación: lo que está en «Dominios que nunca se bloquean» no lo bloquea la zona, y el
        informe tampoco lo cuenta."""
        cl = conducta_dns.Clasificador([("phishing", {"compartido.example"})],
                                       excluido=lambda d: d == "compartido.example")
        self.assertIsNone(cl.fuente("x.compartido.example"))

    def test_nombres(self):
        """Funcional: nombre legible; una lista borrada sale como «Lista del usuario», no con su id."""
        cl = conducta_dns.Clasificador([], {"lista:a1": "Mi lista"})
        self.assertEqual(cl.nombre("phishing"), "Phishing")
        self.assertEqual(cl.nombre("lista:a1"), "Mi lista")
        self.assertEqual(cl.nombre("lista:borrada"), "Lista del usuario")


class Armar(unittest.TestCase):
    def test_sin_datos_no_inventa_ceros(self):
        """Corrección de defecto evitado: sin consultas a dominios bloqueados la sección dice que no
        hay datos (hay_datos False), nunca una tabla con 0."""
        self.assertEqual(conducta_dns.armar({}), {"hay_datos": False})
        self.assertEqual(conducta_dns.armar({ABONADO: {"fuentes": {}, "dominios": {}}}), {"hay_datos": False})
        self.assertEqual(conducta_dns.unir([None, {"hay_datos": False}]), {"hay_datos": False})

    def test_totales_top_y_abonados(self):
        """Funcional: total y por fuente salen de «dnsf» (no se pierden al podar), el top ordena por
        consultas, cuenta abonados distintos y guarda primera/última vez."""
        por_cpe = {
            ABONADO: {"fuentes": {"phishing": 7, "malware": 2},
                      "dominios": {("banco-falso.example.net", "phishing"): [6, "2026-12-24", "2026-12-26"],
                                   ("c2.example", "malware"): [2, "2026-12-25", "2026-12-25"]}},
            OTRO: {"fuentes": {"phishing": 3},
                   "dominios": {("banco-falso.example.net", "phishing"): [3, "2026-12-23", "2026-12-24"]}},
        }
        s = conducta_dns.armar(por_cpe, nodo="p001")
        self.assertTrue(s["hay_datos"])
        self.assertEqual(s["total"], 12)
        self.assertEqual(s["abonados_n"], 2)
        self.assertEqual([(x["fuente"], x["consultas"]) for x in s["por_fuente"]], [("phishing", 10), ("malware", 2)])
        primero = s["top"][0]
        self.assertEqual((primero["dominio"], primero["consultas"], primero["abonados"]), ("banco-falso.example.net", 9, 2))
        self.assertEqual((primero["primera"], primero["ultima"]), ("2026-12-23", "2026-12-26"))
        self.assertEqual(s["abonados"][0]["ip"], ABONADO)
        self.assertEqual(s["abonados"][0]["fuentes"], ["phishing", "malware"])
        self.assertEqual(s["abonados"][0]["dominio"], "banco-falso.example.net")
        self.assertEqual(s["abonados"][0]["nodo"], "p001")

    def test_unir_puntos(self):
        """Funcional: «Todos los puntos» suma por fuente y por dominio; la misma IP en dos puntos son
        dos abonados."""
        a = conducta_dns.armar({ABONADO: {"fuentes": {"ia": 2}, "dominios": {("x.example", "ia"): [2, "2026-12-25", "2026-12-25"]}}}, nodo="p001")
        b = conducta_dns.armar({ABONADO: {"fuentes": {"ia": 1}, "dominios": {("x.example", "ia"): [1, "2026-12-26", "2026-12-26"]}}}, nodo="p003")
        u = conducta_dns.unir([a, b, {"hay_datos": False}])
        self.assertEqual(u["total"], 3)
        self.assertEqual(u["abonados_n"], 2)
        self.assertEqual(len(u["abonados"]), 2)
        self.assertEqual((u["top"][0]["consultas"], u["top"][0]["primera"], u["top"][0]["ultima"]),
                         (3, "2026-12-25", "2026-12-26"))


class Informe(unittest.TestCase):
    """Integración con el panel: ingesta del histórico, lectura y recolección directa."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.a = _dash.Arbol(self.tmp.name, puntos={"p001": _dash.punto("norte", 1)})
        lineas = [_dash.alerta(src=ABONADO, hace=60 + i) for i in range(3)]
        lineas += [consulta(ABONADO, "login.banco-falso.example.net", hace=40 + i) for i in range(4)]
        lineas += [consulta(ABONADO, "c2.example", hace=35, formato="s8")]
        lineas += [consulta(OTRO, "banco-falso.example.net", hace=33)]       # sin alertas: también cuenta
        lineas += [consulta(LIMPIO, "bien.example", hace=32)]
        lineas += [consulta(OTRO, "compartido.example", hace=31)]           # en «nunca bloquear»
        self.a.eve("p001", lineas)
        self.d = _dash.cargar(self.a)
        self.n = self.d.nodos
        self.n.asegurar_dirs()
        os.makedirs(self.n.FEEDS, exist_ok=True)
        with open(os.path.join(self.n.FEEDS, "domains.lst"), "w", encoding="utf-8") as f:
            f.write("c2.example\tthreatfox\n")
        with open(os.path.join(self.n.FEEDS, "phishing.lst"), "w", encoding="utf-8") as f:
            f.write("banco-falso.example.net\topenphish\ncompartido.example\topenphish\n")
        self.d.dns_ids.agregar_nunca("compartido.example", "prueba", "ana")
        conducta_dns._cache["firma"] = None

    def tearDown(self):
        self.n.quitar_nodo()
        _dash.restaurar()
        self.tmp.cleanup()

    def informes(self):
        with self.n.contexto("p001"):
            self.d.hist_ingerir()
            return {"base": self.d.hist_conducta(), "eve": self.d.conducta_recolectar()}

    def test_seccion_dns_en_base_y_en_eve(self):
        """Funcional: la sección DNS sale igual del histórico y de la lectura directa: phishing 5
        (4 del abonado + 1 del otro, que no tiene alertas), malware 1 (formato de Suricata 8), lo de
        «nunca bloquear» y lo limpio fuera."""
        for via, rep in self.informes().items():
            with self.subTest(via=via):
                s = rep["dns"]
                self.assertTrue(s["hay_datos"], s)
                self.assertEqual({x["fuente"]: x["consultas"] for x in s["por_fuente"]}, {"phishing": 5, "malware": 1})
                ips = {x["ip"] for x in s["abonados"]}
                self.assertEqual(ips, {ABONADO, OTRO})
                doms = {x["dominio"] for x in s["top"]}
                self.assertNotIn("compartido.example", doms)
                self.assertNotIn("bien.example", doms)
                self.assertIn("login.banco-falso.example.net", doms)

    def test_api_devuelve_la_seccion_y_todos_la_une(self):
        """Funcional: guardar_conducta/cargar_conducta llevan la sección, y en «Todos» se une."""
        with self.n.contexto("p001"):
            self.d.hist_ingerir()
            self.d.guardar_conducta(self.d.hist_conducta(), "p001")
        rep = self.d.cargar_conducta(self.n.TODOS)
        self.assertTrue(rep["dns"]["hay_datos"])
        self.assertEqual(rep["dns"]["total"], 6)

    def test_sin_listas_no_hay_datos(self):
        """Conservación: sin nada bloqueado (feeds vacíos) la sección dice que no hay datos."""
        for nombre in ("domains.lst", "phishing.lst"):
            os.remove(os.path.join(self.n.FEEDS, nombre))
        conducta_dns._cache["firma"] = None
        for via, rep in self.informes().items():
            with self.subTest(via=via):
                self.assertEqual(rep["dns"], {"hay_datos": False})


if __name__ == "__main__":
    unittest.main()
