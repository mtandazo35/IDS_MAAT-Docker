"""Fallos encontrados al revisar el código línea por línea (2026-12-29): cada prueba falla con el código de antes."""
import contextlib
import json
import os
import socket
import sys
import time
import unittest
from unittest import mock

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RAIZ, "tests"))
sys.path.insert(0, os.path.join(RAIZ, "tests", "fixtures", "panel2"))
import _dash  # noqa: E402
import _mikrotik_simulado as simulado  # noqa: E402
from _dash_p import CLAVE, PanelP  # noqa: E402


class ConPanel(unittest.TestCase):
    def setUp(self):
        self.p = PanelP()
        self.addCleanup(self.p.cerrar)
        self.d = self.p.d

    def poner(self, **k):
        for nombre, valor in k.items():
            m = mock.patch.object(self.d, nombre, valor)
            m.start()
            self.addCleanup(m.stop)


class ReglasDelRouter(ConPanel):
    ROUTER = {"id": "p001", "USER": "x", "PASS": "y", "ENABLED": "1"}

    def setUp(self):
        super().setUp()
        self.rt = simulado.RouterSimulado()
        for t in self.d._PROPS_TABLA:
            self.rt.tablas.setdefault(t, [])
        self.poner(mk_conectar=lambda *a, **k: self.rt.conexion())

    def _cortar_tras(self, cat, antes):
        self.d.aplicar_reglas(self.ROUTER, cat, antes)
        ok, msg, _ = self.d.aplicar_reglas(self.ROUTER, cat, "cortar")
        self.assertTrue(ok, msg)
        self.assertIn("Verificado", msg)
        return [f for t in self.rt.tablas.values() for f in t if f.get("comment", "").startswith("Suricata:%s:" % cat)]

    def test_cortar_todo_no_hereda_los_limites_de_la_accion_anterior(self):
        for cat, antes in (("spam", "sin-correo"), ("botnet", "solo-web"), ("escaneo", "frenar-escaneo")):
            with self.subTest(cat):
                reglas = self._cortar_tras(cat, antes)
                self.assertTrue(reglas)
                for f in reglas:
                    self.assertFalse(set(f) & {"dst-port", "protocol", "dst-limit"}, f)

    def test_la_regla_cambiada_se_queda_en_su_sitio(self):
        self.d.aplicar_reglas(self.ROUTER, "spam", "sin-correo")
        tabla = next(t for t, fs in self.rt.tablas.items() if any("Suricata:spam" in f.get("comment", "") for f in fs))
        self.rt.cargar(tabla, self.rt.tablas[tabla] + [{"chain": "prerouting", "action": "accept", "comment": "del ISP"}])
        antes = [f["comment"].split(" ")[0] for f in self.rt.tablas[tabla]]
        self.d.aplicar_reglas(self.ROUTER, "spam", "cortar")
        self.assertEqual(self.rt.tablas[tabla][-1]["comment"], "del ISP")
        self.assertEqual(antes[0], self.rt.tablas[tabla][0]["comment"].split(" ")[0])

    def test_sin_poder_leer_no_hay_respaldo(self):
        self.rt.fallar_print = "/ip/firewall/mangle/print"
        with self.assertRaises(self.d.ErrorLecturaMK):
            self.d.respaldar_firewall(self.ROUTER, s_=self.rt.conexion())


class Politicas(ConPanel):
    def setUp(self):
        super().setUp()
        self.puestas, self.quitadas = [], []
        self.poner(router_por_id=lambda pid: {"id": pid}, mk_listo=lambda m: True,
                   cargar_mk_de=lambda r: {"POL_AUTO": "1", "POL_BOTNET": "alto", "LIST": "x"},
                   _mk_tanda=lambda r, f, **k: f(None, {}), notificar_cuarentena=lambda *a, **k: None,
                   _mk_add_en=lambda s, ip, *a: (self.puestas.append(ip) or True, ""),
                   _mk_quitar_en=lambda s, ip, l: (self.quitadas.append(ip) or True, ""))

    def _reporte(self, **k):
        self.poner(_cargar_cuarentena=lambda pid=None: dict({"generado": int(time.time()), "ventana_min": 1440,
                                                            "top_riesgo": []}, **k))

    def test_no_corta_una_ip_publica_declarada(self):
        self.d.guardar_publicas_de("p001", "45.70.1.5")
        fila = {"router": "p001", "riesgo": 90, "banda": "ALTO", "cats_top": {"Botnet CnC": 9}, "ultima": time.time()}
        self._reporte(top_riesgo=[dict(fila, ip="45.70.1.5"), dict(fila, ip="10.0.0.9")])
        self.d.aplicar_politicas("p001")
        self.assertEqual(self.puestas, ["10.0.0.9"])

    def test_no_libera_a_quien_solo_salio_del_top(self):
        for ip in ("10.0.0.5", "10.0.0.6"):
            self.d._registrar_enviados(self.d.MK_SENT, {"p001|" + ip: {
                "cuando": int(time.time()) - 3600, "pol": True, "por": "politica", "categoria": "botnet",
                "lista": "clientes-botnet", "router": "p001"}}, [])
        self._reporte(vigiladas=[{"ip": "10.0.0.5", "router": "p001", "banda": "ALTO"},
                                 {"ip": "10.0.0.6", "router": "p001", "banda": "BAJO"}])
        self.d.aplicar_politicas("p001")
        self.assertEqual(self.quitadas, ["10.0.0.6"])

    def test_el_envio_masivo_pasa_de_los_primeros_50(self):
        with open(self.d.nodos.salida("cuarentena.json", "p001"), "w", encoding="utf-8") as f:
            json.dump({"candidatos": [{"ip": "10.0.0.%d" % i, "router": "p001", "confianza": "alta", "riesgo": 80}
                                      for i in range(1, 121)]}, f)
        self.poner(evidencia_reciente=lambda k, cq=None: {"ok": int(k.rsplit(".", 1)[1]) > 60, "detalle": "vieja"},
                   mk_sesion=lambda r: contextlib.nullcontext((None, None)))
        n, texto = self.d._enviar_confirmados("p001", "cuar")
        self.assertEqual(n, 50)
        self.assertIn("quedan 10 sin enviar", texto)
        self.assertEqual(self.d._enviar_confirmados("p001", "cuar")[0], 10)

    def test_la_baja_quita_el_punto_de_los_destinos_bloqueados(self):
        self.d.guardar_enviados({"8.8.4.4": {"puntos": ["p002"], "nodos": 1},
                                 "9.9.9.9": {"puntos": ["p001", "p002"], "nodos": 2}}, self.d.MK_SENT_DST)
        self.d.purgar_punto("p002", quien="panel")
        self.assertEqual(self.d.cargar_enviados(self.d.MK_SENT_DST), {"9.9.9.9": {"puntos": ["p001"], "nodos": 1}})


class Avisos(ConPanel):
    def test_un_aviso_no_se_repite_porque_cambien_los_minutos(self):
        avisos = []
        self.poner(enviar_telegram=lambda t: avisos.append(t) or True, enviar_telegram_punto=lambda pid, t: None)
        ruta = os.path.join(self.p.tmp.name, "run", "estado.json")
        eve = self.d.nodos.eve_vivo("p001")
        os.makedirs(os.path.dirname(eve), exist_ok=True)
        open(eve, "a").close()
        base = time.time()
        titulos = set()
        for i in range(4):
            ahora = base + i * 60
            with open(ruta, encoding="utf-8") as f:
                est = dict(json.load(f), ts=int(ahora))
            with open(ruta, "w", encoding="utf-8") as f:
                json.dump(est, f)
            os.utime(ruta, (ahora, ahora))
            os.utime(eve, (base - 400, base - 400))
            self.poner(suricata_stats=lambda pid=None, i=i: {"capture": {"kernel_packets": 1000 + i * 100000, "kernel_drops": 0}})
            with mock.patch.object(self.d.time, "time", lambda: ahora):
                titulos.add(self.d.medir_sensor("p001")["titulo"])
        self.assertGreater(len(titulos), 1)
        self.assertEqual(len(avisos), 1, avisos)


class ListasNegras(ConPanel):
    def _resuelve(self, f):
        m = mock.patch.object(self.d.socket, "gethostbyname_ex", f)
        m.start()
        self.addCleanup(m.stop)

    def test_el_resolutor_caido_no_es_estar_limpia(self):
        def cae(_h):
            raise socket.gaierror(getattr(socket, "EAI_AGAIN", -3), "temporal")
        self._resuelve(cae)
        self.assertEqual(self.d.dnsbl_una("8.8.8.8", "bl.spamcop.net")[0], "error")
        antes = {"8.8.8.8": {"listas": ["Spamhaus ZEN - XBL", "SpamCop"], "solo_pbl": False}}
        r = self.d.dnsbl_revisar("8.8.8.8")
        self.d._dnsbl_conservar(antes, r)
        self.assertEqual((r["ips"], r["n_listadas"]), (antes, 1))

    def test_una_lista_que_rechaza_no_es_haber_salido(self):
        def f(h):
            if "spamhaus" in h:
                return "x", [], ["127.255.255.254"]
            raise socket.gaierror(socket.EAI_NONAME, "no existe")
        self._resuelve(f)
        h = {"ips": {"8.8.8.8": {"listas": ["Spamhaus ZEN - XBL"], "solo_pbl": False}}, "eventos": []}
        r = self.d.dnsbl_revisar("8.8.8.8")
        self.d._dnsbl_conservar(h["ips"], r)
        self.assertEqual(self.d.dnsbl_cambios(h, r), [])

    def test_ipv6_se_pregunta_al_reves_y_solo_donde_existe(self):
        preguntas = []

        def f(h):
            preguntas.append(h)
            raise socket.gaierror(socket.EAI_NONAME, "no existe")
        self._resuelve(f)
        self.d.dnsbl_revisar("2800:150::1")
        self.assertEqual(len(preguntas), 1)
        self.assertTrue(preguntas[0].startswith("1.0.0.0."), preguntas)
        self.d.guardar_publicas_de("p001", "2800:0150:0000::0001")
        self.assertTrue(self.d.es_publica_declarada("2800:150::1"))


class Acceso(ConPanel):
    def _pedir(self, ruta, cuerpo):
        import http.client
        c = http.client.HTTPConnection("127.0.0.1", self.p.puerto, timeout=30)
        self.addCleanup(c.close)
        c.request("POST", ruta, json.dumps(cuerpo), {"Content-Type": "application/json"})
        r = c.getresponse()
        return r.status, r.read()

    def test_el_login_de_la_api_respeta_las_ips_de_confianza(self):
        with mock.patch.object(self.d, "cargar_confianza", return_value=["203.0.113.0/24"]):
            self.assertEqual(self._pedir("/api/v1/sesion", {"usuario": "ana", "clave": CLAVE})[0], 403)
        self.assertEqual(self._pedir("/api/v1/sesion", {"usuario": "ana", "clave": CLAVE})[0], 200)

    def test_los_intentos_ipv6_cuentan_por_64(self):
        for i in range(self.d.LOGIN_MAX):
            self.d.login_fallo("2001:db8:1:2::%x" % (i + 1), "ana")
        self.assertGreater(self.d.login_bloqueado("2001:db8:1:2::ffff"), 0)
        self.assertEqual(self.d.login_bloqueado("2001:db8:1:3::1"), 0)

    def test_quitar_de_una_lista_pide_el_permiso_de_esa_lista(self):
        self.assertEqual(self.d._PERMISO_LISTA, {"dns": "cuarentena.dns", "graduada": "cuarentena.graduada"})


class Informe(unittest.TestCase):
    def setUp(self):
        import tempfile
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        self.a = _dash.Arbol(tmp.name, puntos={"p001": _dash.punto("norte", 1)})

    def _informe(self, lineas, dias=3):
        self.a.eve("p001", sorted(lineas))
        d = _dash.cargar(self.a)
        d.nodos.asegurar_dirs()
        with d.nodos.contexto("p001"):
            d.hist_ingerir()
            return d, {f["ip"]: f for f in d.hist_conducta(dias)["filas"]}

    def test_el_ruido_no_tapa_a_un_infectado(self):
        eve = [_dash.alerta(src="10.0.0.31", firma="ET MALWARE Mirai Botnet CnC Checkin", hace=100 + i) for i in range(3)]
        eve += [_dash.alerta(src="10.0.0.31", firma="ET INFO ruido %d" % s, hace=200 + i) for s in range(9) for i in range(5)]
        eve += [_dash.alerta(src="10.0.0.32", dport=1000 + p, firma="ET SCAN Potential SSH Scan", hace=300) for p in range(500)]
        d, filas = self._informe(eve)
        self.assertEqual(filas["10.0.0.31"]["alertas"], 3)
        self.assertEqual(d.conducta_categoria(filas["10.0.0.31"]), "botnet")
        self.assertAlmostEqual(filas["10.0.0.32"]["puertos_n"], 500, delta=40)

    def test_el_periodo_empieza_a_medianoche(self):
        d = _dash.cargar(self.a)
        t = time.localtime(d.hist_desde(1))
        self.assertEqual((t.tm_hour, t.tm_min, t.tm_sec), (0, 0, 0))
        self.assertGreaterEqual(time.time() - d.hist_desde(1), 86400 - 3600)


class Textos(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, os.path.join(RAIZ, "images", "panel", "rootfs", "usr", "local", "lib", "ids-panel"))

    def test_ninguna_ipv6_sale_hacia_la_ia(self):
        import ia_privacidad
        for t in ("src:2001:db8::45", "from 2001:db8::45: failed", "a 2001:db8:0:0:0:0:0:45.", "[2001:db8::45]:443",
                  "ip=::ffff:192.0.2.7"):
            self.assertNotIn("db8", ia_privacidad.limpiar(t), t)
            self.assertNotIn("192.0.2.7", ia_privacidad.limpiar(t), t)
        for t in ("a las 12:30:45: fallo", "std::string"):
            self.assertEqual(ia_privacidad.limpiar(t), t)

    def test_buscar_una_ipv6_en_eventos(self):
        import eventos_web
        f = eventos_web.filtros({"ip": ["2001:db8::45"], "tipo": ["alert"]})
        ev = {"event_type": "alert", "src_ip": "2001:0db8:0000:0000:0000:0000:0000:0045", "dest_ip": "192.0.2.1"}
        self.assertTrue(eventos_web.casa(ev, f))
        self.assertNotIn(b"2001:db8::45", eventos_web._agujas(f))


if __name__ == "__main__":
    unittest.main()
