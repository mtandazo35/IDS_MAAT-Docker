"""html_report.py: la regla propia de los feeds cuenta como DNS sospechoso (el user, 2026-10-15).

Tipo: corrección de defecto; cada prueba falla sin su arreglo.
- La regla sid 9000050 («LOCAL DNS a dominio fichado en feeds de reputacion») no casaba con
  ninguna palabra de DNS_MAL: sus alertas no sumaban dns_hits. Con los feeds de dominios sin clave
  en el panel (sin domains.lst, sin Camino B), quien solo consultaba dominios fichados no salía
  nunca en «DNS sospechoso» de Cuarentena.
- Conservación: si el panel sí tiene el dominio en domains.lst, esa consulta ya la cuenta el
  Camino B desde dns.json; la alerta de la regla no la suma otra vez (sería la misma prueba
  contada dos veces y bastaría una consulta para ser candidato).
Reusa el entorno de test_hrep_nodos (generador como subproceso, sin red). Datos RFC 5737 / 10.x.
"""
import os
import glob
import json
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_hrep_nodos import Entorno, alerta, consulta_dns  # noqa: E402

FEEDS = "LOCAL DNS a dominio fichado en feeds de reputacion"


def feeds(src, dom, n, desde=0):
    """`n` alertas de la regla de los feeds de `src` por `dom`, una por minuto (su threshold)."""
    return [alerta(src, "192.0.2.53", sig=FEEDS, sid=9000050, dport=53, rrname=dom,
                   hace_s=60 * (i + 1), flow_id=desde + i) for i in range(n)]


class SinListaDeDominios(Entorno):
    def test_la_regla_de_los_feeds_hace_candidato(self):
        self.eventos("p001", "eve.json",
                     feeds("10.0.0.5", "malo.example", 3, 100)               # 3 consultas
                     + feeds("10.0.0.6", "uno.example", 1, 200)              # 2 dominios distintos
                     + feeds("10.0.0.6", "dos.example", 1, 300)
                     + feeds("10.0.0.7", "malo.example", 1, 400))            # una sola: no basta
        self.ok("60", "--nodo", "p001")
        cuar = self.salida("p001", "cuarentena.json")
        self.assertEqual(self.cpes(cuar, "dns_candidatos"), [("p001", "10.0.0.5"), ("p001", "10.0.0.6")])
        c = {x["ip"]: x for x in cuar["dns_candidatos"]}
        self.assertEqual((c["10.0.0.5"]["alertas_dns"], c["10.0.0.5"]["firmas_dns"]), (3, 1))
        self.assertEqual((c["10.0.0.6"]["alertas_dns"], c["10.0.0.6"]["firmas_dns"]), (2, 2))
        self.assertEqual(c["10.0.0.5"]["firma"], "DNS a dominio malo: malo.example")
        dom = {d["dominio"]: d["ips"] for d in self.salida("p001", "dominios-malos.json")["dominios"]}
        self.assertEqual(dom["malo.example"], [["10.0.0.5", 3], ["10.0.0.7", 1]])
        org = {d["dominio"]: (d["origen"], d["sid"]) for d in self.salida("p001", "dominios-malos.json")["dominios"]}
        self.assertEqual(org["malo.example"], ("firma-feed", "9000050"))   # la regla de los feeds es un feed

    def test_origen_firma_de_suricata(self):
        """Capacidad nueva (DNS desde el IDS, fase 1): el JSON dice de donde sale cada dominio y con
        que SID; una firma de Suricata gana a la regla de los feeds para el mismo dominio."""
        mal = "ET MALWARE DNS Query to Known C2 Domain"
        self.eventos("p001", "eve.json",
                     feeds("10.0.0.5", "ambos.example", 2, 100)
                     + [alerta("10.0.0.5", "192.0.2.53", sig=mal, sid=2030001, dport=53, rrname=r,
                               cat="Domain Observed Used for C2 Detected", hace_s=30 + i, flow_id=500 + i)
                        for i, r in enumerate(("c2.example", "c2.example", "ambos.example"))])
        self.ok("60", "--nodo", "p001")
        org = {d["dominio"]: (d["origen"], d["sid"]) for d in self.salida("p001", "dominios-malos.json")["dominios"]}
        self.assertEqual(org["c2.example"], ("firma", "2030001"))
        self.assertEqual(org["ambos.example"], ("firma", "2030001"))
        dm = {d["dominio"]: d for d in self.salida("p001", "dominios-malos.json")["dominios"]}
        # solo lo de la firma: ambos.example tuvo 2 consultas por la regla de los feeds y 1 por la firma
        self.assertEqual((dm["ambos.example"]["consultas"], dm["ambos.example"]["consultas_firma"]), (3, 1))
        self.assertEqual(dm["c2.example"]["consultas_firma"], 2)
        self.assertTrue(dm["ambos.example"]["por_firma"].startswith("firma: ET MALWARE"))


class ConListaDeDominios(Entorno):
    def test_la_misma_consulta_no_cuenta_dos_veces(self):
        self.global_("feeds/reputation.meta", {"generated": time.time(), "sources": {}})
        self.global_("feeds/domains.lst", "malo.example\turlhaus\n")
        # cada consulta sale en dns.json (Camino B) y además como alerta de la regla
        self.eventos("p001", "dns.json", [consulta_dns("10.0.0.5", "malo.example", hace_s=60 * (i + 1))
                                          for i in range(3)])
        self.eventos("p001", "eve.json", feeds("10.0.0.5", "malo.example", 3, 100)
                     # un dominio que el panel no tiene en su lista: solo lo ve la regla
                     + feeds("10.0.0.6", "otro.example", 3, 200))
        self.ok("60", "--nodo", "p001")
        cuar = self.salida("p001", "cuarentena.json")
        c = {x["ip"]: x for x in cuar["dns_candidatos"]}
        self.assertEqual(sorted(c), ["10.0.0.5", "10.0.0.6"])
        self.assertEqual((c["10.0.0.5"]["alertas_dns"], c["10.0.0.5"]["firmas_dns"]), (3, 1))
        self.assertEqual((c["10.0.0.6"]["alertas_dns"], c["10.0.0.6"]["firmas_dns"]), (3, 1))
        dom = {d["dominio"]: d["ips"] for d in self.salida("p001", "dominios-malos.json")["dominios"]}
        self.assertEqual(dom["malo.example"], [["10.0.0.5", 3]])
        self.assertEqual(dom["otro.example"], [["10.0.0.6", 3]])
        org = {d["dominio"]: (d["origen"], d["sid"]) for d in self.salida("p001", "dominios-malos.json")["dominios"]}
        self.assertEqual(org["malo.example"], ("feed", ""))            # Camino B: el feed del panel
        self.assertEqual(org["otro.example"], ("firma-feed", "9000050"))


class VictimasPhishing(Entorno):
    def test_alerta_phishing_entrante_identifica_al_destinatario(self):
        self.eventos("p001", "eve.json", [alerta("198.51.100.4", "10.0.0.5",
                     sig="ET PHISHING ejemplo", sid=2010001, rrname="ejemplo-phish.test", hace_s=30)])
        self.ok("60", "--nodo", "p001")
        reporte = self.salida("p001", "cuarentena.json")
        self.assertEqual([v["ip"] for v in reporte["victimas_phishing"]], ["10.0.0.5"])
        for campo in ("candidatos", "dns_candidatos", "top_riesgo"):
            self.assertEqual(reporte[campo], [])
    def test_exclusiones_respetan_sufijos_y_plataformas(self):
        self.global_("conf/dns-ids.json", {"nunca": [{"dominio": "seguro.example", "nota": "", "por": "", "agregado": 1}]})
        self.global_("feeds/phishing.lst", "seguro.example\tf\nsub.github.io\tf\nlgtvsdp.com\tf\n")
        self.eventos("p001", "dns.json", [consulta_dns("10.0.0.5", "x.seguro.example", hace_s=30),
                                           consulta_dns("10.0.0.6", "x.lgtvsdp.com", hace_s=30),
                                           consulta_dns("10.0.0.7", "sub.github.io", hace_s=30)])
        self.ok("60", "--nodo", "p001")
        victimas = self.salida("p001", "cuarentena.json")["victimas_phishing"]
        self.assertEqual([v["ip"] for v in victimas], ["10.0.0.7"])

    def test_dominio_en_ambos_feeds_gana_phishing(self):
        self.global_("feeds/reputation.meta", {"generated": time.time(), "sources": {}})
        self.global_("feeds/domains.lst", "ejemplo-phish.test\tmalware\n")
        self.global_("feeds/phishing.lst", "ejemplo-phish.test\tphishing\n")
        self.eventos("p001", "eve.json", feeds("10.0.0.5", "ejemplo-phish.test", 3))
        self.eventos("p001", "dns.json", [consulta_dns("10.0.0.5", "ejemplo-phish.test", hace_s=30)])
        self.ok("60", "--nodo", "p001")
        cuar = self.salida("p001", "cuarentena.json")
        self.assertEqual([v["ip"] for v in cuar["victimas_phishing"]], ["10.0.0.5"])
        for campo in ("candidatos", "dns_candidatos", "top_riesgo"):
            self.assertEqual(cuar[campo], [])

    def test_reporte_conserva_todas_las_victimas_para_avisos(self):
        eventos = [alerta("10.0.0.%d" % i, "192.0.2.53", sig="LOCAL phishing",
                          sid=9000051, rrname="ejemplo-phish.test", hace_s=30)
                   for i in range(1, 206)]
        self.eventos("p001", "eve.json", eventos)
        self.ok("60", "--nodo", "p001")
        reporte = self.salida("p001", "cuarentena.json")
        self.assertEqual(len(reporte["victimas_phishing"]), 200)
        self.assertEqual(len(reporte["victimas_phishing_todas"]), 205)

    def test_firmas_y_consultas_no_entran_en_cuarentena(self):
        self.global_("feeds/phishing.lst", "ejemplo-phish.test\tfeed\n")
        self.eventos("p001", "eve.json", [
            alerta("10.0.0.5", "192.0.2.53", sig="LOCAL DNS a dominio de phishing",
                   sid=9000051, dport=53, rrname="ejemplo-phish.test", hace_s=30),
            alerta("10.0.0.6", "192.0.2.53", sig="ET PHISHING Botnet CnC",
                   sid=2012345, dport=53, rrname="ejemplo-phish.test", hace_s=30),
        ] + feeds("10.0.0.7", "ejemplo-phish.test", 3))
        self.eventos("p001", "dns.json", [consulta_dns("10.0.0.8", "ejemplo-phish.test", hace_s=30)])
        self.ok("60", "--nodo", "p001")
        cuar = self.salida("p001", "cuarentena.json")
        self.assertEqual({v["ip"] for v in cuar["victimas_phishing"]},
                         {"10.0.0.5", "10.0.0.6", "10.0.0.7", "10.0.0.8"})
        reportes = glob.glob(os.path.join(self.panel, "nodos", "p001", "report-*.json"))
        self.assertEqual(len(reportes), 1)
        with open(reportes[0], encoding="utf-8") as f:
            self.assertEqual(json.load(f)["victimas_phishing"], cuar["victimas_phishing"])
        for campo in ("candidatos", "dns_candidatos", "top_riesgo"):
            self.assertEqual(cuar[campo], [])


if __name__ == "__main__":
    unittest.main()
