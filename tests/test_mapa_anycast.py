"""Mapa: los DNS públicos anycast no se dibujan en el país de la base GeoIP (issue #17).

Tipo: corrección de defecto. 1.1.1.0/24 figura en APNIC (Australia) y el mapa sumaba cientos de
alertas «hacia Australia» que iban a un nodo cercano de Cloudflare. Ahora esas IPs (catálogo por IP
exacta, IPv4 e IPv6) van a «Infraestructura global (anycast)», sin país físico, y sus alertas se
conservan y suman al total. Una IP que no está en el catálogo sigue con su país GeoIP.
Datos: base GeoIP de mentira (1.x.x.x = AU), CPEs en 10.0.0.0/24 y las IPs públicas de los resolutores.
"""
import glob
import importlib.util
import json
import os
import sys
import unittest

AQUI = os.path.dirname(os.path.abspath(__file__))
LIB = os.path.join(os.path.dirname(AQUI), "images", "panel", "rootfs", "usr", "local", "lib", "ids-panel")
for ruta in (AQUI, LIB):
    if ruta not in sys.path:
        sys.path.insert(0, ruta)

import anycast  # noqa: E402
from test_hrep_nodos import Entorno, alerta  # noqa: E402


def _geo_base():
    spec = importlib.util.spec_from_file_location("geo_base_anycast", os.path.join(LIB, "geo_base.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def csv_geo_au(n=1200):
    """n rangos /24 desde 1.0.0.0, todos AU (cubre 1.0.0.x y 1.1.1.x), como el CSV de dbip."""
    filas = []
    for i in range(n):
        a, b = divmod(i, 256)
        filas.append("1.%d.%d.0,1.%d.%d.255,AU" % (a, b, a, b))
    return "\n".join(filas) + "\n"


class Catalogo(unittest.TestCase):
    """anycast.py: funciones puras, sin red."""

    def test_ip_exacta_ipv4_e_ipv6(self):
        self.assertEqual(anycast.servicio("1.1.1.2")["proveedor"], "Cloudflare")
        self.assertEqual(anycast.servicio("1.1.1.2")["servicio"], "DNS que bloquea malware")
        # IPv6 escrita de cualquier forma: se normaliza
        for v6 in ("2606:4700:4700::1112", "2606:4700:4700:0:0:0:0:1112", "2606:4700:4700::1112%eth0",
                   "2606:4700:4700:0000:0000:0000:0000:1112".upper()):
            self.assertEqual((anycast.servicio(v6) or {}).get("proveedor"), "Cloudflare", v6)
        for ip in ("8.8.8.8", "2001:4860:4860::8844", "9.9.9.9", "2620:fe::fe", "208.67.222.123",
                   "2620:119:53::53"):
            self.assertIsNotNone(anycast.servicio(ip), ip)

    def test_fuera_del_catalogo_no_es_anycast(self):
        # misma /24 de Cloudflare pero no publicada como resolutor: no se clasifica
        for ip in ("1.1.1.9", "8.8.8.9", "2606:4700:4700::9999", "192.0.2.10", "", "basura", None):
            self.assertIsNone(anycast.servicio(ip), ip)

    def test_es_anycast_rapido(self):
        for ip in ("1.1.1.2", "2606:4700:4700::1112", "2606:4700:4700:0:0:0:0:1112"):
            self.assertTrue(anycast.es_anycast(ip), ip)
        for ip in ("1.1.1.9", "", None, "?", "2606:4700:4700::9999"):
            self.assertFalse(anycast.es_anycast(ip), ip)

    def test_etiquetas_del_panel(self):
        e = anycast.etiquetas()
        self.assertEqual(e["1.1.1.2"], "Cloudflare (bloquea malware)")
        self.assertEqual(e["208.67.220.123"], "OpenDNS FamilyShield")
        self.assertIn("2606:4700:4700::1111", e)
        self.assertNotIn("2606:4700:4700::1111", anycast.etiquetas(solo_ipv4=True))


class MapaDelReporte(Entorno):
    """El generador (html_report.py como subproceso) con una base GeoIP de mentira."""

    def setUp(self):
        super().setUp()
        G = _geo_base()
        G.escribir(G.construir(csv_geo_au())[1], os.path.join(self.panel, "geo", "ipv4.bin"))

    def reporte(self, nodo):
        js = glob.glob(os.path.join(self.panel, "nodos", nodo, "report-*.json"))
        self.assertEqual(len(js), 1, js)
        with open(js[0], encoding="utf-8") as f:
            return json.load(f)

    def test_anycast_sin_pais_fisico_y_total_intacto(self):
        evs = ([alerta("10.0.0.5", "1.1.1.2", dport=53, flow_id=100 + i) for i in range(6)]
               + [alerta("10.0.0.6", "2606:4700:4700::1112", dport=53, flow_id=200 + i) for i in range(2)]
               + [alerta("10.0.0.7", "1.1.1.9", dport=443, flow_id=300 + i) for i in range(3)])
        self.eventos("p001", "eve.json", evs)
        self.ok("60", "--nodo", "p001")
        mapa = self.reporte("p001")["resumen"]["mapa"]
        # 1.1.1.9 no está en el catálogo: sigue en Australia; los resolutores no
        self.assertEqual(mapa["paises"], {"AU": 3})
        self.assertNotIn("1.1.1.2", json.dumps(mapa["detalle"]))
        any_ = mapa["anycast"]
        self.assertEqual(any_["categoria"], "Infraestructura global (anycast)")
        self.assertEqual(any_["total"], 8)
        por_ip = {s["ip"]: s for s in any_["servicios"]}
        self.assertEqual(set(por_ip), {"1.1.1.2", "2606:4700:4700::1112"})
        self.assertEqual(por_ip["1.1.1.2"]["alertas"], 6)
        self.assertEqual(por_ip["1.1.1.2"]["geoip"], "AU")              # solo como referencia
        self.assertEqual(por_ip["1.1.1.2"]["ubicacion"], "no verificada")
        self.assertEqual(por_ip["1.1.1.2"]["proveedor"], "Cloudflare")
        self.assertEqual(por_ip["2606:4700:4700::1112"]["alertas"], 2)
        # ninguna alerta se pierde: países + anycast = todas las alertas del punto
        self.assertEqual(mapa["total"], 11)
        self.assertEqual(self.reporte("p001")["resumen"]["alertas"], 11)
        # y el HTML del reporte las lista aparte, sin país físico
        doc = self.html("p001")
        self.assertIn("Infraestructura global (anycast)", doc)
        self.assertIn("GeoIP: AU (no es la ubicación física)", doc)
        self.assertIn('window.__ATTACK_GEO={"AU":3}', doc.replace(" ", ""))

    def test_sin_anycast_no_cambia_nada(self):
        self.eventos("p001", "eve.json", [alerta("10.0.0.7", "1.1.1.9", flow_id=400 + i) for i in range(2)])
        self.ok("60", "--nodo", "p001")
        mapa = self.reporte("p001")["resumen"]["mapa"]
        self.assertEqual((mapa["paises"], mapa["total"]), ({"AU": 2}, 2))
        self.assertEqual((mapa["anycast"]["total"], mapa["anycast"]["servicios"]), (0, []))
        self.assertNotIn("mapanycast", self.html("p001"))


if __name__ == "__main__":
    unittest.main()
