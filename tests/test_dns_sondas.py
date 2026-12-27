"""Sondas activas al Unbound de cada punto (issue #15).

Tipo: capacidad nueva. El orquestador pregunta cada 30 s al DNS de cada punto (A por UDP y TCP, AAAA,
un nombre inexistente, DNSSEC válido y roto, un dominio de la RPZ), con histéresis de 3 fallos / 3
aciertos y p50/p95 de 5 min; el panel lo enseña en la sección DNS y avisa por Telegram al caer y al
recuperarse. Aquí, contra un servidor DNS falso en 127.0.0.1 (UDP y TCP).
Datos de ejemplo: example.com, example.net, 100.64.x.
"""
import json
import os
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

AQUI = os.path.dirname(os.path.abspath(__file__))
LIB = os.path.join(os.path.dirname(AQUI), "images", "panel", "rootfs", "usr", "local", "lib", "ids-panel")
for _r in (AQUI, LIB):
    if _r not in sys.path:
        sys.path.insert(0, _r)

import _ayuda_orq as A  # noqa: E402
import dns_sondas  # noqa: E402

RPZ = "malo.example.net"
A_, AAAA, CNAME = 1, 28, 5


def respuestas_normales(nombre, tipo, do):
    """(rcode, ra, ad, tipos) como contestaría un Unbound sano que valida y bloquea con la RPZ."""
    if nombre == "example.com":
        return 0, True, do, [A_] if tipo == A_ else [AAAA]
    if nombre.endswith(".example.com") or nombre.endswith(".iana.org"):
        return 3, True, False, []
    if nombre == "dnssec-failed.org":
        return 2, True, False, []
    if nombre == RPZ:
        return 3, False, False, []             # rpz-signal-nxdomain-ra: el bloqueo va sin RA
    return 5, True, False, []


class ServidorFalso:
    """DNS de pega en 127.0.0.1: UDP siempre y TCP si `tcp`. `id_malo`: antes de la buena manda una
    respuesta con otro ID de transacción (el cliente la tiene que descartar)."""

    def __init__(self, contestar=respuestas_normales, tcp=True, id_malo=False, mudo=False):
        self.contestar, self.id_malo, self.mudo = contestar, id_malo, mudo
        self.tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.tcp.bind(("127.0.0.1", 0))
        self.puerto = self.tcp.getsockname()[1]
        if tcp:
            self.tcp.listen(8)
        else:
            self.tcp.close()
            self.tcp = None
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind(("127.0.0.1", self.puerto))
        self.parar = threading.Event()
        self.hilos = [threading.Thread(target=self._udp, daemon=True)]
        if self.tcp:
            self.hilos.append(threading.Thread(target=self._tcp, daemon=True))
        for h in self.hilos:
            h.start()

    def cerrar(self):
        self.parar.set()
        for s in (self.udp, self.tcp):
            if s:
                s.close()

    def _responder(self, q):
        txid, _flags, _qd, _an, _ns, ar = struct.unpack("!HHHHHH", q[:12])
        pos, partes = 12, []
        while q[pos]:
            partes.append(q[pos + 1:pos + 1 + q[pos]].decode())
            pos += 1 + q[pos]
        fin = pos + 5
        tipo = struct.unpack("!H", q[pos + 1:pos + 3])[0]
        do = bool(ar) and bool(struct.unpack("!I", q[fin + 5:fin + 9])[0] & 0x8000)
        rcode, ra, ad, tipos = self.contestar(".".join(partes), tipo, do)
        flags = 0x8000 | 0x0100 | (0x80 if ra else 0) | (0x20 if ad else 0) | rcode
        r = struct.pack("!HHHHHH", txid, flags, 1, len(tipos), 0, 0) + q[12:fin]
        for t in tipos:
            datos = {A_: bytes([192, 0, 2, 10]), AAAA: bytes(16), CNAME: b"\xc0\x0c"}[t]
            r += b"\xc0\x0c" + struct.pack("!HHIH", t, 1, 60, len(datos)) + datos
        return txid, r

    def _udp(self):
        while not self.parar.is_set():
            try:
                q, origen = self.udp.recvfrom(4096)
            except OSError:
                return
            if self.mudo:
                continue
            txid, r = self._responder(q)
            if self.id_malo:
                self.udp.sendto(struct.pack("!H", (txid + 1) % 65536) + r[2:], origen)
            self.udp.sendto(r, origen)

    def _tcp(self):
        while not self.parar.is_set():
            try:
                c, _ = self.tcp.accept()
            except OSError:
                return
            with c:
                largo = struct.unpack("!H", c.recv(2))[0]
                q = b""
                while len(q) < largo:
                    q += c.recv(largo - len(q))
                _txid, r = self._responder(q)
                c.sendall(struct.pack("!H", len(r)) + r)


def ok(ms=1.0):
    return {"r": "ok", "detalle": "", "ms": ms}


def fallo(detalle="sin respuesta"):
    return {"r": "fallo", "detalle": detalle, "ms": None}


def ronda(udp, tcp=None):
    tcp = udp if tcp is None else tcp
    p = {k: ok() for k in ("aaaa", "nxdomain", "dnssec", "dnssec_roto", "rpz")}
    p.update(udp=udp, tcp=tcp)
    return p


class Sondas(unittest.TestCase):
    def setUp(self):
        self.entorno = A.Entorno()
        self.addCleanup(self.entorno.cerrar)
        self.mod = A.cargar_orq()
        self.conf = dict(self.mod.DNS_SONDA_CONF)

    def servidor(self, **k):
        s = ServidorFalso(**k)
        self.addCleanup(s.cerrar)
        return ("127.0.0.1", s.puerto)

    def sondear(self, destino, rpz=RPZ):
        return self.mod.dns_sondear(destino, self.conf, rpz, timeout=0.5)

    def test_unbound_sano_todo_bien(self):
        p = self.sondear(self.servidor())
        self.assertEqual({k: v["r"] for k, v in p.items()},
                         {k: "ok" for k in ("udp", "tcp", "aaaa", "nxdomain", "dnssec", "dnssec_roto", "rpz")})
        self.assertEqual(p["dnssec"]["detalle"], "validada (AD)")
        self.assertIsInstance(p["udp"]["ms"], float)

    def test_nombre_inexistente_va_a_iana_y_da_nxdomain(self):
        self.assertEqual(self.mod.DNS_SONDA_CONF["inexistente"], "iana.org")
        vistos = []

        def contestar(nombre, tipo, do):
            vistos.append(nombre)
            return respuestas_normales(nombre, tipo, do)
        p = self.sondear(self.servidor(contestar=contestar))
        self.assertEqual(p["nxdomain"]["r"], "ok")
        self.assertTrue(any(n.startswith("ids-sonda-") and n.endswith(".iana.org") for n in vistos), vistos)

    def test_dominio_que_responde_a_todo_no_culpa_al_dns(self):
        """example.com/example.net contestan NOERROR sin datos (NODATA) a cualquier nombre: inconcluso."""
        self.conf["inexistente"] = "example.net"

        def nodata(nombre, tipo, do):
            if nombre.endswith(".example.net") and nombre.startswith("ids-sonda-"):
                return 0, True, False, []
            return respuestas_normales(nombre, tipo, do)
        p = self.sondear(self.servidor(contestar=nodata))
        self.assertEqual(p["nxdomain"]["r"], "inconcluso")
        self.assertIn("responde a cualquier nombre (NODATA)", p["nxdomain"]["detalle"])
        self.assertIn("cambia el dominio de la sonda", p["nxdomain"]["detalle"])

    def test_cuenta_las_consultas_de_la_ronda(self):
        cuenta = {}
        p = self.mod.dns_sondear(self.servidor(), self.conf, RPZ, timeout=0.5, cuenta=cuenta)
        self.assertEqual(p["rpz"]["r"], "ok")
        # udp, tcp, aaaa, inexistente, dnssec, dnssec roto, rpz
        self.assertEqual(cuenta["consultas"], 7)
        self.assertEqual(cuenta["tipos"], {"A": 6, "AAAA": 1})
        self.assertEqual(cuenta["nxdomain"], 2)          # el inexistente y el bloqueo de la RPZ
        self.assertEqual(cuenta["bloqueadas"], 1)

    def test_estadisticas_descuentan_las_sondas(self):
        """Un punto sin clientes: lo que cuenta Unbound es solo de las sondas -> la muestra queda en 0."""
        r = {}
        self.mod.dns_sonda_sumar(r, {"consultas": 7, "nxdomain": 2, "bloqueadas": 1, "tipos": {"A": 6, "AAAA": 1}})
        reg = {}
        base = {"time.up": 100, "total.num.queries": 1000, "total.num.cachehits": 900, "num.rpz.action.nxdomain": 50,
                "num.answer.rcode.NXDOMAIN": 80, "num.query.type.A": 800, "num.query.type.AAAA": 200}
        self.mod.dns_actualizar(reg, dict(base), 100, r["consultas_sonda"])
        for _ in range(2):                                      # dos rondas más entre lecturas
            self.mod.dns_sonda_sumar(r, {"consultas": 7, "nxdomain": 2, "bloqueadas": 1, "tipos": {"A": 6, "AAAA": 1}})
        ahora = dict(base, **{"time.up": 160, "total.num.queries": 1014, "total.num.cachehits": 913,
                              "num.rpz.action.nxdomain": 52, "num.answer.rcode.NXDOMAIN": 84,
                              "num.query.type.A": 812, "num.query.type.AAAA": 202})
        self.mod.dns_actualizar(reg, ahora, 160, r["consultas_sonda"])
        m = dict(zip(self.mod.DNS_CAMPOS, reg["muestras"][-1]))
        self.assertEqual((m["consultas"], m["bloqueadas"], m["nxdomain"], m["hits"]), (0, 0, 0, 0))
        self.assertEqual(reg["tipos"][max(reg["tipos"])], {"A": 0, "AAAA": 0})
        # con clientes: se resta solo lo de las sondas y nunca baja de 0
        self.mod.dns_sonda_sumar(r, {"consultas": 7, "nxdomain": 2, "bloqueadas": 1, "tipos": {"A": 6, "AAAA": 1}})
        despues = dict(ahora, **{"time.up": 220, "total.num.queries": 1121, "total.num.cachehits": 1013,
                                 "num.rpz.action.nxdomain": 63, "num.answer.rcode.NXDOMAIN": 90})
        self.mod.dns_actualizar(reg, despues, 220, r["consultas_sonda"])
        m = dict(zip(self.mod.DNS_CAMPOS, reg["muestras"][-1]))
        self.assertEqual((m["consultas"], m["bloqueadas"], m["nxdomain"], m["hits"]), (100, 10, 4, 100))

    def test_orquestador_reiniciado_no_resta_de_mas(self):
        """El acumulado de las sondas vuelve a 0 al reiniciar el orquestador: se resta lo contado desde entonces."""
        d = self.mod.dns_sonda_delta({"consultas": 700, "nxdomain": 200, "bloqueadas": 100, "tipos": {"A": 600}},
                                     {"consultas": 14, "nxdomain": 4, "bloqueadas": 2, "tipos": {"A": 12}})
        self.assertEqual((d["consultas"], d["nxdomain"], d["bloqueadas"], d["tipos"]), (14, 4, 2, {"A": 12}))
        self.assertEqual(self.mod.dns_sonda_delta(None, {"consultas": 14}), {})

    def test_tcp_cortado_lo_dice_y_no_cae(self):
        p = self.sondear(self.servidor(tcp=False))
        self.assertEqual((p["udp"]["r"], p["tcp"]["r"]), ("ok", "fallo"))
        self.assertIn("sin conexión", p["tcp"]["detalle"])
        r = {}
        self.mod.dns_sonda_actualizar(r, p, 1000)
        self.assertEqual((r["estado"], r["fallidas"]), ("ok", ["tcp"]))

    def test_dnssec_roto_aceptado_es_fallo_y_sin_ad_no(self):
        def no_valida(nombre, tipo, do):
            if nombre == "dnssec-failed.org":
                return 0, True, False, [A_]
            if nombre == "example.com":
                return 0, True, False, [A_] if tipo == A_ else [AAAA]
            return respuestas_normales(nombre, tipo, do)
        p = self.sondear(self.servidor(contestar=no_valida))
        self.assertEqual(p["dnssec_roto"]["r"], "fallo")
        self.assertIn("no valida", p["dnssec_roto"]["detalle"])
        self.assertEqual((p["dnssec"]["r"], p["dnssec"]["detalle"]), ("ok", "sin AD"))

    def test_rpz_sin_marca_o_que_resuelve(self):
        def sin_rpz(nombre, tipo, do):
            return (0, True, False, [A_]) if nombre == RPZ else respuestas_normales(nombre, tipo, do)

        def nx_normal(nombre, tipo, do):
            return (3, True, False, []) if nombre == RPZ else respuestas_normales(nombre, tipo, do)
        self.assertEqual(self.sondear(self.servidor(contestar=sin_rpz))["rpz"]["r"], "fallo")
        self.assertEqual(self.sondear(self.servidor(contestar=nx_normal))["rpz"]["r"], "inconcluso")
        self.assertEqual(self.sondear(self.servidor(), rpz=None)["rpz"]["r"], "inconcluso")

    def test_sin_referencia_es_inconcluso(self):
        def sin_internet(nombre, tipo, do):
            return (3, False, False, []) if nombre == RPZ else (2, True, False, [])
        p = self.sondear(self.servidor(contestar=sin_internet))
        self.assertEqual((p["udp"]["r"], p["tcp"]["r"]), ("fallo", "fallo"))
        for k in ("aaaa", "nxdomain", "dnssec"):
            self.assertEqual(p[k]["r"], "inconcluso", k)
        self.assertEqual(p["rpz"]["r"], "ok")             # la RPZ no depende de internet

    def test_id_de_transaccion(self):
        p = self.sondear(self.servidor(id_malo=True))
        self.assertEqual(p["udp"]["r"], "ok")            # la de otro ID se descarta y vale la buena
        p = self.sondear(self.servidor(mudo=True))
        self.assertEqual(p["udp"]["r"], "fallo")
        self.assertIn("sin respuesta", p["udp"]["detalle"])
        with self.assertRaises(self.mod.ErrorDns):
            self.mod.dns_respuesta(b"\x00\x01\x81\x80" + b"\x00" * 8, 2, b"\x00\x00\x01\x00\x01")

    def test_nombres_con_datos_raros_no_salen(self):
        for malo in ("", "a..b", "a b.example.com", "x" * 64 + ".com", "ñandú.example.com", "a;rm.example.com"):
            with self.assertRaises(self.mod.ErrorDns, msg=malo):
                self.mod.dns_pregunta(malo, 1, 1)

    def test_caido_tras_3_fallos_y_recuperado_tras_3_aciertos(self):
        r, t, cambios = {}, 1000, []
        for paso in [ok()] + [fallo()] * 3 + [ok()] * 3:
            cambios.append(self.mod.dns_sonda_actualizar(r, ronda(paso), t))
            t += 30
            if len(cambios) == 3:
                self.assertEqual(r["estado"], "ok")              # 2 fallos: todavía no parpadea
        self.assertEqual(cambios, [None, None, None, "caido", None, None, "recuperado"])
        self.assertEqual(r["estado"], "ok")
        self.assertEqual(r["ultimo_acierto"], 1000 + 6 * 30)

    def test_p95_sostenido_5_min(self):
        r, t = {}, 10000
        for _ in range(10):
            self.mod.dns_sonda_actualizar(r, ronda(ok(150.0)), t)
            t += 30
        self.assertEqual((r["p95_ms"], r["lenta"]), (150.0, "aviso"))
        for _ in range(10):
            self.mod.dns_sonda_actualizar(r, ronda(ok(400.0)), t)
            t += 30
        self.assertEqual(r["lenta"], "critico")
        r2 = {}
        for i in range(3):                                      # menos de 5 min de muestras: sin aviso
            self.mod.dns_sonda_actualizar(r2, ronda(ok(900.0)), 20000 + 30 * i)
        self.assertEqual(r2["lenta"], "")
        self.conf["p95_aviso_ms"] = 200
        r3 = {}
        for i in range(10):
            self.mod.dns_sonda_actualizar(r3, ronda(ok(150.0)), 30000 + 30 * i, self.conf)
        self.assertEqual(r3["lenta"], "")

    def test_muestra_de_la_rpz_y_conf(self):
        with tempfile.TemporaryDirectory() as d:
            zona = Path(d) / "ids.zone"
            zona.write_text("$ORIGIN rpz-ids.local.\n$TTL 60\n@ SOA localhost. root.localhost. ( 1 3600 1200 604800 60 )\n"
                            "@ NS localhost.\nmalo.example.net CNAME .\n*.malo.example.net CNAME .\n", encoding="utf-8")
            self.assertEqual(self.mod.dns_rpz_muestra(str(zona)), "malo.example.net")
            zona.write_text("$ORIGIN rpz-ids.local.\n@ NS localhost.\n", encoding="utf-8")
            self.assertIsNone(self.mod.dns_rpz_muestra(str(zona)))
            self.assertIsNone(self.mod.dns_rpz_muestra(str(Path(d) / "no-existe")))
        extra = self.mod.ruta("/srv/ids/estado/dns-sondas.json")
        extra.parent.mkdir(parents=True, exist_ok=True)
        extra.write_text(json.dumps({"p95_aviso_ms": 80, "referencia": "a b", "dnssec_roto": "roto.example.net",
                                     "otra": 1, "p95_critico_ms": True}), encoding="utf-8")
        conf = self.mod.dns_sonda_conf()
        self.assertEqual((conf["p95_aviso_ms"], conf["referencia"], conf["dnssec_roto"], conf["p95_critico_ms"]),
                         (80, "example.com", "roto.example.net", 300))
        self.assertNotIn("otra", conf)

    def test_contenedor_parado_cuenta_como_fallo_y_publica(self):
        """_sondear_dns: sin contenedor del DNS las pruebas fallan; publica dns-sondas.json."""
        orq = object.__new__(self.mod.Orquestador)
        orq._dns_sondas = {}
        orq.puntos = lambda: [{"pid": "p001", "deseado": "activo", "modo": "tunel"}]
        res = self.mod.Resultado(1, "", "No such container")
        with patch.object(self.mod, "estado_dns", return_value=True), \
                patch.object(self.mod, "es_directo", return_value=False), \
                patch.object(self.mod, "ejecutar", return_value=res), \
                patch.object(self.mod, "escribir_atomico") as escribir, \
                patch.object(self.mod, "asegurar_dir", return_value=Path("/x")):
            for t in (1000, 1030, 1060):
                orq._sondear_dns(t)
        datos = json.loads(escribir.call_args.args[1])
        self.assertEqual(datos["puntos"]["p001"]["estado"], "caido")
        self.assertEqual(datos["puntos"]["p001"]["pruebas"]["udp"]["detalle"], "el contenedor del DNS no está en marcha")


class Panel(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.estado = os.path.join(self.dir.name, "avisos.json")
        self.enviados = []

    def datos(self, estado, ts=1000, **extra):
        r = {"estado": estado, "ts": ts, "desde": ts, "ultimo_acierto": ts if estado == "ok" else None,
             "p50_ms": 1.0, "p95_ms": 2.0, "lenta": "", "fallidas": ["tcp"],
             "pruebas": {"udp": ok() if estado == "ok" else fallo("sin respuesta en 2.0 s"),
                         "tcp": fallo("sin conexión")}}
        r.update(extra)
        return {"p95_aviso_ms": 100, "p95_critico_ms": 300, "puntos": {"p001": r}}

    def avisar(self, datos, ahora=1000, global_ok=True, punto_ok=None):
        def g(texto):
            self.enviados.append(texto)
            return global_ok
        return dns_sondas.avisar(self.estado, g, lambda pid, texto: punto_ok, lambda pid: "Punto Norte",
                                 "ids-ejemplo", datos=datos, ahora=ahora)

    def test_avisa_al_caer_y_al_recuperarse_una_vez(self):
        self.assertEqual(self.avisar(self.datos("ok")), [])                  # el primer «ok» no avisa
        caido = self.avisar(self.datos("caido", ts=1030), ahora=1030)
        self.assertEqual(len(caido), 1)
        self.assertIn("⛔ DNS [ids-ejemplo / Punto Norte]", caido[0])
        self.assertIn("A por UDP: sin respuesta en 2.0 s", caido[0])
        self.assertEqual(self.avisar(self.datos("caido", ts=1060), ahora=1060), [])   # no repite
        vuelta = self.avisar(self.datos("ok", ts=1090), ahora=1090)
        self.assertEqual(len(vuelta), 1)
        self.assertIn("✅", vuelta[0])
        self.assertEqual(self.avisar(self.datos("ok", ts=1120), ahora=1120), [])

    def test_telegram_caido_reintenta_y_ronda_vieja_no_avisa(self):
        self.avisar(self.datos("ok"))
        self.assertEqual(self.avisar(self.datos("caido", ts=1030), ahora=1030, global_ok=False, punto_ok=False), [])
        self.assertEqual(self.avisar(self.datos("caido", ts=1060), ahora=1060), [])          # espera REINTENTO_S
        self.assertEqual(len(self.avisar(self.datos("caido", ts=1400), ahora=1400)), 1)
        self.assertEqual(self.avisar(self.datos("ok", ts=1000), ahora=5000), [])             # vieja: no cuenta

    def test_fila(self):
        f = dns_sondas.fila("p001", self.datos("ok"), ahora=1010)
        self.assertEqual((f["estado"], f["p95_ms"], f["fallidas"]), ("ok", 2.0, ["A por TCP"]))
        self.assertEqual([x["nombre"] for x in f["pruebas"]], ["A por UDP", "A por TCP"])
        self.assertEqual(dns_sondas.fila("p001", self.datos("ok"), ahora=2000)["estado"], "sin-datos")
        self.assertIsNone(dns_sondas.fila("p009", self.datos("ok"), ahora=1010))

    def test_api_trae_las_sondas(self):
        from fixtures.panel2._dash_p import PanelP
        import api_dns
        panel = PanelP()
        self.addCleanup(panel.cerrar)
        archivo = Path(self.dir.name) / "dns-sondas.json"
        archivo.write_text(json.dumps(self.datos("ok", ts=int(time.time()))), encoding="utf-8")
        puntos = [{"pid": "p001", "nombre": "Ejemplo 1", "sensor": "100.64.1.1", "dns": True},
                  {"pid": "p002", "nombre": "Ejemplo 2", "sensor": "100.64.2.1", "dns": False}]
        cookie = panel.entrar("ana")
        with patch.object(api_dns, "ARCHIVO", Path(self.dir.name) / "no-hay.json"), \
                patch.object(api_dns.dns_sondas, "ARCHIVO", archivo), \
                patch.object(panel.d, "_dns_ids_puntos", return_value=puntos):
            filas = json.loads(panel.pedir("GET", "/api/v1/dns/estado?nodo=_todos", cookie=cookie).texto)["puntos"]
        por_pid = {f["pid"]: f for f in filas}
        self.assertEqual(por_pid["p001"]["sondas"]["estado"], "ok")
        self.assertIsNone(por_pid["p002"]["sondas"])                      # DNS apagado: sin sondas


if __name__ == "__main__":
    unittest.main()
