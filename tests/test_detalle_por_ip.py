"""«Ver todo en Detalle»: el filtro por IP no puede quedarse en el top 500.

El generador guarda aparte los flujos de las IPs de los rankings y la API filtra exacto sobre ellos.
Reusa el entorno de test_hrep_nodos (generador como subproceso, sin red). Datos RFC 5737 / 10.x.
"""
import json
import os
import sys
import unittest
from glob import glob

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_hrep_nodos import LIB, Entorno, alerta  # noqa: E402
sys.path.insert(0, LIB)
import api_lectura  # noqa: E402


class Peticion:
    def __init__(self, ruta_html, **query):
        self.query = query
        self.d = type("D", (), {"newest_report": staticmethod(lambda: ruta_html)})()

    def q(self, nombre, defecto=None):
        return self.query.get(nombre, defecto)


class DetallePorIp(Entorno):
    def test_atacantes_fuera_del_top_500_salen_al_filtrar_por_destino(self):
        ruido = [alerta("10.0.0.%d" % (i % 200 + 40), "192.0.2.50", dport=1000 + i, flow_id=1000 + i + j * 1000)
                 for i in range(520) for j in range(2)]
        sueltos = [alerta("10.0.0.%d" % n, "192.0.2.10", dport=23, flow_id=n) for n in range(1, 31)]
        self.eventos("p001", "eve.json", ruido + sueltos
                     + [alerta("10.0.0.1", "192.0.2.10", dport=23, flow_id=900 + i) for i in range(40)])
        self.ok("60", "--nodo", "p001")
        html = glob(os.path.join(self.panel, "nodos", "p001", "report-*.html"))[0]
        with open(html[:-5] + ".json", encoding="utf-8") as f:
            datos = json.load(f)
        en_top = {x["origen"] for x in datos["detalle"] if x["destino"] == "192.0.2.10"}
        self.assertLess(len(en_top), 30)
        _, r = api_lectura.detalle(Peticion(html, destino="192.0.2.10"))
        self.assertEqual({x["origen"] for x in r["filas"]}, {"10.0.0.%d" % n for n in range(1, 31)})
        self.assertEqual({x["destino"] for x in r["filas"]}, {"192.0.2.10"})
        self.assertEqual(r["total"], len(r["filas"]))
        # exacto, no por subcadena: 10.0.0.1 no arrastra 10.0.0.10
        _, r = api_lectura.detalle(Peticion(html, origen="10.0.0.1"))
        self.assertEqual({x["origen"] for x in r["filas"]}, {"10.0.0.1"})


if __name__ == "__main__":
    unittest.main()
