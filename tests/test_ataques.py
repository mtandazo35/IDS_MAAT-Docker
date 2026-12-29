"""Análisis de los ataques de internet: tipo, huella, riesgo, novedades y ubicación por ciudad.

Las direcciones son de documentación (RFC 5737) salvo donde hace falta una IP global: ahí se usan
resolutores públicos conocidos de relleno."""
import json
import os
import sqlite3
import struct
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest import mock

AQUI = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(AQUI, "fixtures", "panel2"))
sys.path.insert(0, AQUI)
import _dash  # noqa: E402

LIB = os.path.join(os.path.dirname(AQUI), "images", "panel", "rootfs", "usr", "local", "lib", "ids-panel")
if LIB not in sys.path:
    sys.path.insert(0, LIB)
import ataques as A  # noqa: E402

MALO, OTRO = "8.8.8.8", "9.9.9.9"
DIA = 86400


def alerta(i, dst="10.0.0.5", dport=22, firma="ET SCAN Potential SSH Scan", sid=1, src=MALO, **extra):
    return (i * 1000000, "p001", dict({"event_type": "alert", "src_ip": src, "dest_ip": dst, "dest_port": dport,
                                       "proto": "TCP", "alert": {"signature": firma, "signature_id": sid,
                                                                 "severity": 2}}, **extra))


def propia(ip, _pid):
    return ip.startswith("10.")


class Perfil(unittest.TestCase):
    def test_tipos(self):
        for firma, clave in (("ET SCAN SSH Brute Force", "fuerza_bruta"), ("ET EXPLOIT TR-069 RCE", "exploit"),
                             ("ET SCAN Potential SSH Scan", "escaneo"), ("ET TOR Known Exit", "otro"),
                             ("algo raro", "otro")):
            self.assertEqual(A.tipo(firma), clave, firma)
        self.assertEqual(A.tipo("ET TOR Known Exit", "Red Tor"), "tor")

    def test_barrido_a_compas_con_su_programa(self):
        evs = [alerta(i * 5, dst="10.0.0.%d" % (i + 1)) for i in range(20)]
        evs.append((1, "p001", {"event_type": "ssh", "src_ip": MALO, "dest_ip": "10.0.0.1", "ssh": {
            "client": {"software_version": "libssh2_1.10.0", "proto_version": "2.0", "hassh": {"hash": "ab12"}}}}))
        p = A.perfil(MALO, evs, propia)
        self.assertEqual((p["alertas"], p["total_objetivos"], p["conducta"]["clave"]), (20, 20, "barrido"))
        self.assertIn("programa automático", p["conducta"]["ritmo"])
        self.assertEqual(p["huella"]["herramientas"], ["libssh"])
        self.assertEqual(p["huella"]["hassh"], ["ab12"])

    def test_misma_conducta_misma_huella_aunque_cambie_la_ip(self):
        a = A.perfil(MALO, [alerta(i) for i in range(30)], propia)["huella"]["id"]
        b = A.perfil(OTRO, [alerta(i, src=OTRO) for i in range(30)], propia)["huella"]["id"]
        c = A.perfil(MALO, [alerta(i, dport=23) for i in range(30)], propia)["huella"]["id"]
        self.assertEqual(a, b)
        self.assertNotEqual(a, c)

    def test_un_equipo_propio_que_contacta_se_cuenta_aparte(self):
        p = A.perfil(MALO, [alerta(1), alerta(2, src="10.0.0.7", dst=MALO, firma="ET MALWARE CnC"),
                            alerta(3, src="10.0.0.8", dst=MALO, firma="ET INFO algo")], propia)
        self.assertEqual([s["ip"] for s in p["salientes"]], ["10.0.0.7"])
        self.assertEqual(p["alertas"], 1)
        self.assertIn("10.0.0.7", A.recomendar(p)[0])

    def test_eventos_deformes_no_rompen(self):
        raros = [(1, "p001", x) for x in ({}, {"src_ip": MALO, "alert": "x", "ssh": [], "http": 3, "tls": {"ja3": "x"}},
                                          {"src_ip": MALO, "alert": {"signature": ["x"], "metadata": {"cve": [1]}}})]
        self.assertEqual(A.perfil(MALO, raros, propia)["alertas"], 0)
        self.assertEqual(A.perfil(MALO, [], propia)["conducta"]["clave"], "nada")

    def test_cve_del_metadato_o_del_nombre(self):
        ev = alerta(1, firma="ET EXPLOIT X (CVE-2026-0002)")
        ev[2]["alert"]["metadata"] = {"cve": ["CVE_2026_0001"]}
        self.assertEqual(A.perfil(MALO, [ev], propia)["firmas"][0]["cve"], ["CVE-2026-0001", "CVE-2026-0002"])

    def test_riesgo(self):
        self.assertEqual(A.puntuar(1, 1, "tor", 0)["nivel"], "bajo")
        self.assertEqual(A.puntuar(500, 30, "exploit", 2)["nivel"], "alto")
        self.assertLessEqual(A.puntuar(10**9, 999, "exploit", 9, 1, 5, 30)["puntos"], 100)

    def test_parecidos(self):
        o = {MALO: {"firma": "x", "puertos": ["22"]}, OTRO: {"firma": "x", "puertos": [22], "alertas": 3},
             "8.8.8.9": {"firma": "y", "puertos": ["1"]}, "1.1.1.1": {"firma": "x", "puertos": ["80"]}}
        self.assertEqual({f["ip"]: f["por"] for f in A.parecidos(MALO, o)["filas"]},
                         {OTRO: "conducta", "8.8.8.9": "red"})


class Historia(unittest.TestCase):
    AHORA = 1800000000

    def setUp(self):
        self.c = sqlite3.connect(":memory:")
        self.addCleanup(self.c.close)
        self.c.executescript("CREATE TABLE estado(clave TEXT PRIMARY KEY, valor TEXT);"
                             "CREATE TABLE firma_ts(dia,cpe,firma,primera,ultima);" + A.ESQUEMA)

    @staticmethod
    def dia(ts):
        return time.strftime("%Y-%m-%d", time.gmtime(ts))

    def pon(self, hace_dias, firma, n=1, dport=22):
        acum = {}
        ts = self.AHORA - hace_dias * DIA
        for _ in range(n):
            A.anotar(acum, {"src_ip": MALO, "dest_port": dport, "proto": "TCP", "alert": {"signature": firma}},
                     self.dia(ts), ts)
        A.guardar(self.c, acum, self.AHORA)

    def novedades(self):
        return A.novedades(self.c, self.AHORA, self.dia)

    def test_sin_historia_no_se_inventa_nada(self):
        self.assertEqual(self.novedades()["aprendiendo"], A.DIAS_APRENDER)
        self.pon(1, "ET A")
        n = self.novedades()
        self.assertEqual((n["aprendiendo"], n["entrantes"], n["suben"]), (2, [], []))

    def test_lo_nuevo_y_lo_de_siempre(self):
        self.pon(20, "ET VIEJA")
        self.pon(1, "ET VIEJA")
        self.pon(1, "ET NUEVA", dport=5555)
        self.assertEqual({x["clave"] for x in self.novedades()["entrantes"]}, {"ET NUEVA", "5555/tcp"})

    def test_lo_que_sube(self):
        for d in range(1, 11):
            self.pon(d, "ET NORMAL", 20)
            self.pon(d, "ET SUBE", 20)
        self.pon(0, "ET NORMAL", 30)
        self.pon(0, "ET SUBE", 100)
        s = self.novedades()["suben"]
        self.assertEqual([(x["clave"], x["hoy"], x["normal"], x["veces"]) for x in s], [("ET SUBE", 100, 20, 5.0)])

    def test_dias_de_una_ip_ruido_y_poda(self):
        self.pon(2, "ET A")
        self.pon(1, "ET A")
        self.pon(1, "ET INFO ruido")
        self.assertEqual(A.dias_vista(self.c, MALO)["dias"], 2)
        self.assertEqual(self.c.execute("SELECT COUNT(*) FROM entrante WHERE clave LIKE '%ruido'").fetchone()[0], 0)
        A.podar(self.c, self.dia(self.AHORA - DIA))
        self.assertEqual(A.dias_vista(self.c, MALO)["dias"], 1)


def _campo(v):
    """Un valor en el formato de datos de MMDB (lo justo para la base de prueba)."""
    if isinstance(v, dict):
        return bytes([0xE0 | len(v)]) + b"".join(_campo(k) + _campo(x) for k, x in v.items())
    if isinstance(v, list):
        return bytes([len(v), 4]) + b"".join(_campo(x) for x in v)
    if isinstance(v, float):
        return bytes([0x68]) + struct.pack(">d", v)
    if isinstance(v, int):
        b = v.to_bytes(4, "big")
        return bytes([0xC4]) + b
    b = v.encode()
    if len(b) < 29:
        return bytes([0x40 | len(b)]) + b
    return bytes([0x40 | 29, len(b) - 29]) + b


def base_mmdb(datos):
    """Una base IPv4 mínima: 0.0.0.0/1 lleva a `datos`; 128.0.0.0/1 no está."""
    registro = (1 + 16).to_bytes(3, "big") + (1).to_bytes(3, "big")
    return (registro + b"\0" * 16 + _campo(datos) + b"\xab\xcd\xefMaxMind.com"
            + _campo({"node_count": 1, "record_size": 24, "ip_version": 4, "build_epoch": 1700000000}))


CIUDAD = {"city": {"names": {"en": "Example City"}}, "country": {"iso_code": "DE"},
          "location": {"latitude": 50.123, "longitude": 9.987}, "subdivisions": [{"names": {"en": "Example Region"}}]}


class ConPanel(unittest.TestCase):
    """La API entera sobre un árbol de prueba, con la red simulada."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.a = _dash.Arbol(self.tmp.name)
        self.addCleanup(_dash.restaurar)     # sin esto, la zona horaria de prueba queda para los demás módulos
        self.d = _dash.cargar(self.a)
        self.n = self.d.nodos
        self.n.asegurar_dirs()
        p = mock.patch.object(self.d.duenos, "resolver", return_value={})
        p.start()
        self.addCleanup(p.stop)
        self.addCleanup(self.tmp.cleanup)
        self.g = self.d.geo_ciudad
        self.g._ABIERTAS.clear()
        self.addCleanup(self.soltar)

    def soltar(self):
        for _s, lector in self.g._ABIERTAS.values():
            if lector:
                lector.cerrar()
        self.g._ABIERTAS.clear()

    def pon_base(self, base="city", datos=CIUDAD):
        os.makedirs(self.n.GEO, exist_ok=True)
        with open(self.g.ruta(base), "wb") as f:
            f.write(base_mmdb(datos))

    def test_ubicar(self):
        self.assertEqual(self.g.ubicar(MALO), {})
        self.pon_base()
        self.pon_base("asn", {"autonomous_system_number": 64500, "autonomous_system_organization": "Operador Ejemplo"})
        self.assertEqual(self.g.ubicar(MALO), {
            "asn": 64500, "red": "Operador Ejemplo", "pais": "DE", "region": "Example Region",
            "ciudad": "Example City", "lat": 50.12, "lon": 9.99, "fecha": 1700000000})
        self.assertNotIn("ciudad", self.g.ubicar("193.0.0.1"))
        self.assertEqual(self.g.ubicar("10.0.0.1"), {})

    def test_una_base_rota_no_se_usa(self):
        os.makedirs(self.n.GEO, exist_ok=True)
        for crudo in (b"", b"basura", base_mmdb(CIUDAD)[-90:]):
            with open(self.g.ruta("city"), "wb") as f:
                f.write(crudo)
            self.g._ABIERTAS.clear()
            self.assertEqual(self.g.ubicar(MALO), {})

    def test_renovar_no_cambia_una_buena_por_una_cortada(self):
        self.pon_base()
        self.pon_base("asn", {"autonomous_system_number": 64500})
        viejo = time.time() - self.g.REFRESCO_S - 10
        for b in self.g.BASES:
            os.utime(self.g.ruta(b), (viejo, viejo))
        with mock.patch.object(self.g, "_hay_sitio", return_value=True), \
                mock.patch.object(self.g, "_bajar", side_effect=self.g.BaseInvalida("descarga cortada")):
            self.assertEqual(len(self.g.renovar()), 2)
        self.assertEqual(self.g.ubicar(MALO)["ciudad"], "Example City")
        with mock.patch.object(self.g, "_hay_sitio", return_value=False), \
                mock.patch.object(self.g, "_bajar") as baja:
            self.assertIn("disco", self.g.renovar()[0])
            baja.assert_not_called()

    def pet(self, consulta=None, **params):
        q = consulta or {}
        return SimpleNamespace(d=self.d, nodo="p001", params=params, q=lambda k, x=None: q.get(k, x))

    def test_lista_y_ficha(self):
        import api_ataques
        from api_v1 import ErrorApi
        ahora = time.time()
        self.a.salida("p001", "entrantes.json", {"origenes": {
            MALO: {"alertas": 60, "destinos": 12, "pais": "", "ultima": int(ahora), "puertos": ["22"],
                   "firma": "ET SCAN SSH Brute Force"},
            "192.0.2.1": {"alertas": 5}}})
        self.pon_base()
        with self.n.contexto("p001"):
            red = str(self.d.mis_redes()[0].network_address + 9)
            _e, r = api_ataques.ataques(self.pet())
            self.assertEqual([f["ip"] for f in r["filas"]], [MALO])
            f = r["filas"][0]
            self.assertEqual((f["tipo"], f["ciudad"], f["pais"], f["en_router"]), ("fuerza_bruta", "Example City", "DE", None))
            self.assertEqual(r["novedades"]["aprendiendo"][0]["pid"], "p001")

            evs = [(int((ahora - i) * 1e6), "p001", alerta(0, dst=red, firma="ET SCAN SSH Brute Force")[2]) for i in range(5)]
            with mock.patch.object(api_ataques, "_eventos", return_value=(evs, "")):
                _e, r = api_ataques.ficha(self.pet(ip=MALO))
            json.dumps(r)
            self.assertNotIn("marcas", r)
            self.assertEqual((r["alertas"], sum(r["por_hora"]), r["objetivos"][0]["ip"]), (5, 5, red))
            self.assertEqual(r["ubicacion"]["ciudad"], "Example City")
            for mala in ("x", "10.0.0.1", "192.0.2.1", red):
                with self.assertRaises(ErrorApi) as e:
                    api_ataques.ficha(self.pet(ip=mala))
                self.assertEqual(e.exception.estado, 422)

    def test_la_ingesta_separa_lo_que_llega_de_lo_que_sale(self):
        ahora = time.time()
        with self.n.contexto("p001"):
            red = str(self.d.mis_redes()[0].network_address + 9)
        marca = time.strftime("%Y-%m-%dT%H:%M:%S.000000+0000", time.gmtime(ahora - 60))
        with open(self.n.eve_vivo("p001"), "w", encoding="utf-8") as f:
            for src, dst, firma in ((MALO, red, "ET SCAN Potential SSH Scan"), (red, MALO, "ET MALWARE Ejemplo CnC"),
                                    (MALO, OTRO, "ET SCAN ajeno")):
                f.write(json.dumps({"timestamp": marca, "event_type": "alert", "src_ip": src, "dest_ip": dst,
                                    "dest_port": 22, "proto": "TCP", "alert": {"signature": firma}}) + "\n")
        with self.n.contexto("p001"):
            self.d.hist_ingerir("p001")
            self.d.hist_ingerir("p001")          # la segunda pasada no cuenta dos veces
        c = self.d._hist_con("p001")
        try:
            self.assertEqual(c.execute("SELECT tipo, clave, n FROM entrante ORDER BY tipo").fetchall(),
                             [("firma", "ET SCAN Potential SSH Scan", 1), ("ip", MALO, 1), ("puerto", "22/tcp", 1)])
            self.assertEqual([x[0] for x in c.execute("SELECT DISTINCT firma FROM firma_ts")], ["ET MALWARE Ejemplo CnC"])
        finally:
            c.close()


if __name__ == "__main__":
    unittest.main()
