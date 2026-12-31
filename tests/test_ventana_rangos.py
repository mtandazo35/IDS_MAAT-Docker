"""Selector de periodo: ventanas de 5 y 15 min, y rangos de 2, 7 y 30 días de solo consulta.

Tipo: función nueva más candado de comportamiento. Con una ventana de menos de 30 min nadie sale de
cuarentena por estar callado; los rangos largos salen del historial y no tocan la ventana del panel.
"""
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_f1_cuarentena import Panel  # noqa: E402

LISTA = "clientes-escaneo"
IP = "10.0.0.42"


class VentanaRangos(unittest.TestCase):
    def setUp(self):
        self.p = Panel()
        self.addCleanup(self.p.cerrar)
        self.d = self.p.d
        import api_lectura
        self.api = api_lectura

    def test_hay_ventanas_de_5_y_15_y_la_evidencia_no_caduca_antes_que_con_30(self):
        self.assertEqual([v for v, _ in self.d.VENTANAS][:3], [5, 15, 30])
        self.assertEqual(self.d.evidencia_max_s({"ventana_min": 5}), 1800)
        self.assertEqual(self.d.evidencia_max_s({"ventana_min": 60}), 3600)

    def test_con_ventana_corta_nadie_sale_de_cuarentena(self):
        router = self.p.routers["p001"]
        router.cargar("/ip/firewall/address-list", [{"list": LISTA, "address": IP}])
        self.d._registrar_enviados(self.d.MK_SENT, {
            "p001|" + IP: {"cuando": 1, "router": "p001", "lista": LISTA}}, [])
        for minutos, sigue in ((5, True), (15, True), (30, False)):
            self.p.a.salida("p001", "cuarentena.json",
                            {"ventana_min": minutos, "candidatos": [], "dns_candidatos": []})
            self.d.reconciliar_cuarentena("p001")
            self.assertEqual("p001|" + IP in self.d.cargar_enviados(self.d.MK_SENT), sigue, minutos)

    def test_el_rango_en_dias_sale_del_historial(self):
        ahora = time.time()
        dia = time.strftime("%Y-%m-%d", time.localtime(ahora))
        c = self.d._hist_con("p001")
        c.execute("INSERT INTO resumen(hora,cpe,alertas) VALUES(?,?,?)", (int(ahora - ahora % 3600), IP, 9))
        c.execute("INSERT INTO detalle VALUES(?,?,'firma','ET SCAN prueba',7)", (dia, IP))
        c.execute("INSERT INTO detalle VALUES(?,?,'firma','ET INFO ruido',50)", (dia, IP))
        c.execute("INSERT INTO detalle VALUES(?,?,'malo','malo.example.net',3)", (dia, IP))
        c.commit()
        c.close()
        antes = self.d.ventana_actual()
        r = self.api.datos_rango(self.d, ["p001"], 7)
        self.assertEqual(self.d.ventana_actual(), antes)
        self.assertEqual((r["total"], r["equipos"], r["datos_desde"]), (7, 1, dia))
        self.assertEqual(len(r["serie"]), 7)
        self.assertEqual(r["serie"][-1], {"dia": dia, "alertas": 7})
        self.assertIsNone(r["serie"][0]["alertas"])          # sin medir no es cero
        self.assertEqual(r["origenes"][0]["ip"], IP)
        self.assertEqual(r["dominios"], [{"dominio": "malo.example.net", "veces": 3}])

    def test_la_ruta_pide_historico_y_solo_2_7_o_30(self):
        ruta = next(r for r in self.api.RUTAS if r.patron == "/api/v1/resumen/rango")
        self.assertEqual((ruta.metodo, ruta.permiso), ("GET", "resumen.historico"))
        self.assertEqual(self.api.RANGOS_DIAS, (2, 7, 30))


if __name__ == "__main__":
    unittest.main()
