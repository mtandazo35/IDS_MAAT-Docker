"""Top orígenes: columna «Servicio» (por puerto destino) y «Cliente» en el Top destinos.

El dueño (2026-12-23), viendo las tablas del Top: «agregar una columna que diga de qué servicio
es» y, en la de «CPE origen (quien ataca)», «otra columna con el nombre del cliente». El servicio
sale del puerto destino (servicios.py); el cliente, del mapa de abonados que el panel arma con el
MikroTik de cada punto (estado/abonados.json, clave pid|ip). Datos RFC 5737 / 10.x; arnés de
tests/test_hrep_nodos.py (el generador como subproceso, sin red).
"""
import glob
import json
import os
import sys
import unittest

AQUI = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, AQUI)
sys.path.insert(0, os.path.join(os.path.dirname(AQUI), "images", "panel", "rootfs", "usr", "local",
                                "lib", "ids-panel"))
from servicios import servicio_de  # noqa: E402
from test_hrep_nodos import Entorno, alerta  # noqa: E402


class Servicios(unittest.TestCase):
    def test_puertos_conocidos(self):
        """Capacidad nueva: los puertos habituales dan su servicio, sin importar mayúsculas."""
        self.assertEqual(servicio_de("53", "UDP"), "DNS")
        self.assertEqual(servicio_de("53", "tcp"), "DNS")
        self.assertEqual(servicio_de("443", "TCP"), "HTTPS")
        self.assertEqual(servicio_de("443", "udp"), "QUIC (HTTPS)")
        self.assertEqual(servicio_de(23, "tcp"), "Telnet")
        self.assertEqual(servicio_de("8291", "tcp"), "Winbox (MikroTik)")
        self.assertEqual(servicio_de("6885", "udp"), "BitTorrent")

    def test_desconocido_o_sin_puerto(self):
        """Capacidad nueva: puerto raro, vacío o basura → "" (la tabla pinta «-»); ICMP por protocolo."""
        self.assertEqual(servicio_de("40123", "tcp"), "")
        self.assertEqual(servicio_de("", "tcp"), "")
        self.assertEqual(servicio_de(None, ""), "")
        self.assertEqual(servicio_de("x", "tcp"), "")
        self.assertEqual(servicio_de("", "ICMP"), "ICMP")


class TopConServicioYCliente(Entorno):
    def _json(self, nodo):
        rep = sorted(glob.glob(os.path.join(self.panel, "nodos", nodo, "report-*.json")))
        self.assertTrue(rep, "no se escribió el report-*.json")
        with open(rep[-1], encoding="utf-8") as f:
            return json.load(f)

    def test_columnas_servicio_y_cliente(self):
        """Capacidad nueva: el Top orígenes trae «Servicio» (443 → HTTPS) en el HTML y en el JSON, y el
        Top destinos trae «Cliente» con el nombre del abonado del mapa; sin nombre, «-» y "" en el JSON."""
        self.global_(os.path.join("estado", "abonados.json"), json.dumps({"ts": 1, "mapa": {
            "p001|10.0.0.5": {"nombre": "Cliente Ejemplo", "tipo": "PPPoE", "mac": "", "extra": ""}}}))
        self.eventos("p001", "eve.json",
                     [alerta("10.0.0.5", "198.51.100.7", dport=443, hace_s=60 + i, flow_id=2000 + i)
                      for i in range(3)]
                     + [alerta("10.0.0.6", "198.51.100.7", dport=443, hace_s=90 + i, flow_id=3000 + i)
                        for i in range(2)])
        self.ok("60", "--nodo", "p001")
        h = self.html("p001")
        self.assertIn("<th>Protocolo</th><th>Servicio</th><th class='num'>Peticiones</th>", h)
        self.assertIn("<td class='mono'>TCP</td><td>HTTPS</td>", h)
        self.assertIn("<th>CPE origen (quien ataca)</th><th>Cliente</th><th>Puerto origen</th>", h)
        self.assertIn("<td class='cli'>Cliente Ejemplo</td>", h)
        self.assertIn("<td class='muted'>-</td>", h)

        d = self._json("p001")
        self.assertTrue(all(f["servicio"] == "HTTPS" for o in d["top"] for f in o["filas"]))
        clientes = {f["origen"]: f["cliente"] for t in d["top_destinos"] for f in t["filas"]}
        self.assertEqual(clientes.get("10.0.0.5"), "Cliente Ejemplo")
        self.assertEqual(clientes.get("10.0.0.6"), "")


if __name__ == "__main__":
    unittest.main()
