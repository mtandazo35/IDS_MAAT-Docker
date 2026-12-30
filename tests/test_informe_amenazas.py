"""Que amenaza es cada firma en el informe para el cliente, y desde cuando.

Tipo: capacidad nueva (el user, 2026-12-30). Sin panel ni base: informe_amenazas es puro.
"""
import os
import sys
import unittest

AQUI = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(AQUI, "fixtures", "panel2"))
import _dash  # noqa: E402

sys.path.insert(0, _dash.LIB)
import informe_amenazas as amz  # noqa: E402


class Clasificar(unittest.TestCase):
    def test_con_nombre_propio(self):
        for firma, clave in (
                ("ET MALWARE Katana Botnet CnC Domain in DNS Lookup", "katana"),
                ("ET MALWARE IPIDEA Residential Proxy Domain in DNS Lookup", "proxy"),
                ("LOCAL CPE escanea ADB/router saliente", "escaneo_cpe"),
                ("ET JA3 Hash - Trojan.AndroidOS.Jocker.snt 1", "jocker"),
                ("ET ADWARE_PUP Observed DNS Query to Bandwidth Sharing Tool Domain", "venta"),
                ("LOCAL DNS a dominio fichado en feeds de reputacion", "reput")):
            self.assertEqual(amz.clasificar(firma), clave, firma)

    def test_lo_que_no_es_virus_no_se_llama_virus(self):
        for firma, clave in (
                ("ET DNS Query for .su TLD (Soviet Union) Often Malware Related", "tld"),
                ("ET DNS Query to a *.top domain - Likely Hostile", "tld"),
                ("ET REMOTE_ACCESS Anydesk Domain in DNS Lookup", "remoto"),
                ("ET FILE_SHARING DNS Query to File Sharing Domain", "archivos"),
                ("ET P2P BitTorrent DHT ping request", "archivos")):
            self.assertEqual(amz.clasificar(firma, "DNS sospechoso"), clave, firma)
            self.assertNotIn(amz.CATALOGO[clave]["certeza"], (amz.DETECTADO, amz.POSIBLE))

    def test_genericas_por_categoria(self):
        for firma, traduccion, clave in (
                ("ET SCAN Potential SSH Scan OUTBOUND", "Escaneo SSH", "escaneo"),
                ("ET SCAN Brute Force attempt", "Fuerza bruta", "fuerza"),
                ("LOCAL SMTP directo saliente desde cliente", "Spam", "spam"),
                ("ET MALWARE Win32/Ejemplo CnC Checkin", "Botnet CnC", "malware"),
                ("ET JA3 Hash - Cualquier cosa", "Botnet CnC", "huella"),
                ("ET DYN_DNS Query to a *.dsmtp .com Domain", "Spam", None),
                ("ET POLICY algo sin importancia", "Otra", None)):
            self.assertEqual(amz.clasificar(firma, traduccion), clave, firma)
        self.assertEqual(amz.CATALOGO["huella"]["certeza"], amz.POSIBLE)


class Historial(unittest.TestCase):
    def test_desde_y_dias_de_todo_el_historial_y_veces_solo_del_periodo(self):
        k = "ET MALWARE Katana Botnet CnC"
        filas = [("192.0.2.1", k, "2026-12-01", 10), ("192.0.2.1", k, "2026-12-24", 3),
                 ("192.0.2.1", k + " otra", "2026-12-24", 4),
                 ("192.0.2.2", "ET P2P BitTorrent", "2026-12-02", 1),       # fuera del periodo
                 ("192.0.2.3", "ET INFO ruido", "2026-11-30", 1)]
        inicio, por = amz.historial(filas, "2026-12-23", lambda f: "", lambda f: f.startswith("ET INFO"))
        self.assertEqual(inicio, "2026-11-30")
        self.assertEqual(por, {"192.0.2.1": [{"clave": "katana", "desde": "2026-12-01", "dias": 2,
                                              "veces": 7}]})

    def test_un_urgente_nunca_queda_sin_decir_que_tiene(self):
        a = {"desde": 0, "dias": 2, "alertas": 9, "amenazas": [{"clave": "tld", "desde": "2026-12-01",
                                                              "dias": 1, "veces": 1}]}
        self.assertEqual([e["clave"] for e in amz.del_abonado(a, "fuerza")], ["fuerza", "tld"])
        self.assertEqual([e["clave"] for e in amz.del_abonado(a, "dns")], ["tld"])


if __name__ == "__main__":
    unittest.main()
