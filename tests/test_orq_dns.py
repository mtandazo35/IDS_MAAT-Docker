"""Contrato del DNS del orquestador con sistema simulado."""

import json
import unittest
from unittest.mock import patch

import _ayuda_orq as A
from test_orq_render import COMPOSE_CONTRATO, punto3


class DNS(unittest.TestCase):
    def setUp(self):
        self.entorno = A.Entorno()
        self.addCleanup(self.entorno.cerrar)
        self.mod = A.cargar_orq()
        self.imgs = {"vpn": "ghcr.io/mtandazo35/ids-maat-vpn@sha256:<digest>",
                     "suricata": "ghcr.io/mtandazo35/ids-maat-suricata@sha256:<digest>",
                     "dns": "dns:prueba"}
        self.admite_real = self.mod.imagen_admite_dns
        admite = patch.object(self.mod, "imagen_admite_dns", return_value=True)
        admite.start()
        self.addCleanup(admite.stop)

    def ultima(self, r):
        return dict(zip(self.mod.DNS_CAMPOS, r["muestras"][-1]))

    def contexto(self, orq):
        orq._progreso = lambda ctx: None
        return self.mod.Contexto(orq, "prueba", "sistema.dns")

    def test_estadisticas_y_reinicio(self):
        parsear = self.mod.dns_parsear_stats
        self.assertEqual(parsear("total.num.queries=120\nnum.query.type.A=30\nmal=x\n"),
                         {"total.num.queries": 120, "num.query.type.A": 30})
        r = {}
        self.mod.dns_actualizar(r, {"total.num.queries": 100, "time.up": 100}, 100)
        self.mod.dns_actualizar(r, {"total.num.queries": 220, "total.num.cachehits": 60,
                                    "num.query.type.A": 120, "time.up": 160}, 160)
        m = self.ultima(r)
        self.assertEqual((m["qps"], m["consultas"], m["hits"], m["segundos"]), (2, 120, 60, 60))
        # tipos agregados por hora, aparte (no en cada muestra)
        self.assertEqual(r["tipos"], {"0": {"A": 120}})
        self.assertEqual(len(r["muestras"][-1]), len(self.mod.DNS_CAMPOS))
        self.mod.dns_actualizar(r, {"total.num.queries": 10, "time.up": 10}, 220)
        self.assertEqual(len(r["muestras"]), 1)

    def test_recolector_publica_y_tolera_fallo(self):
        orq = object.__new__(self.mod.Orquestador)
        orq._dns_stats = None
        orq.puntos = lambda: [dict(punto3(self.mod), deseado="activo")]
        self.entorno.ruta("/srv/ids/estado").mkdir(parents=True)
        resultado = self.mod.Resultado(0, "total.num.queries=120\ntime.up=60\n", "")
        with patch.object(self.mod, "estado_dns", return_value=True), \
             patch.object(self.mod, "ejecutar", return_value=resultado) as ejecutar:
            orq._recoger_dns(100)
            ejecutar.assert_called_once_with(["docker", "exec", "ids-p003-dns", "unbound-control", "stats_noreset"], timeout=5)
        archivo = self.entorno.ruta("/srv/ids/estado/dns-stats.json")
        copia = self.entorno.ruta("/srv/ids/run/dns-stats.json")
        self.assertFalse(archivo.exists())                 # solo en run/ (v22)
        self.assertEqual(copia.stat().st_mode & 0o777, 0o640)
        self.assertEqual(json.loads(copia.read_text())["puntos"]["p003"]["estado"], "encendido")
        with patch.object(self.mod, "estado_dns", return_value=True), \
             patch.object(self.mod, "ejecutar", return_value=self.mod.Resultado(124, "", "tiempo agotado")):
            orq._recoger_dns(160)
        self.assertEqual(json.loads(copia.read_text())["puntos"]["p003"]["estado"], "error")

    def test_migra_copia_vieja_de_estado(self):
        """Conservación: al arrancar lee la copia vieja de estado/ (muestras en dict, con tipos
        dentro), la pasa al formato compacto, escribe en run/ y borra la de estado/."""
        orq = object.__new__(self.mod.Orquestador)
        orq._dns_stats = None
        orq.puntos = lambda: [dict(punto3(self.mod), deseado="activo")]
        vieja = self.entorno.ruta("/srv/ids/estado/dns-stats.json")
        vieja.parent.mkdir(parents=True)
        m = {"ts": 3600, "qps": 2, "bloqueadas": 6, "nxdomain": 3, "consultas": 120, "hits": 60, "segundos": 60,
             "cache": 50, "descartadas": 0, "tipos": {"A": 100}}
        vieja.write_text(json.dumps({"generado": 3600, "puntos": {"p003": {
            "estado": "encendido", "muestras": [m],
            "ultima": {"ts": 3600, "contadores": {"total.num.queries": 120, "time.up": 60, "thread0.num.queries": 1}}}}}))
        resultado = self.mod.Resultado(0, "total.num.queries=240\ntime.up=120\nthread0.num.queries=9\n", "")
        with patch.object(self.mod, "estado_dns", return_value=True), \
             patch.object(self.mod, "ejecutar", return_value=resultado):
            orq._recoger_dns(3660)
        self.assertFalse(vieja.exists())
        r = json.loads(self.entorno.ruta("/srv/ids/run/dns-stats.json").read_text())["puntos"]["p003"]
        self.assertEqual(r["muestras"][0], [3600, 2, 6, 3, 120, 60, 60, 0, 0])
        self.assertEqual(len(r["muestras"]), 2)
        self.assertEqual(r["tipos"], {"3600": {"A": 100}})
        self.assertNotIn("thread0.num.queries", r["ultima"]["contadores"])

    def test_recolector_no_muere(self):
        """Corrección: una excepción en un punto (o al escribir) no mata el hilo: se anota y sigue."""
        orq = object.__new__(self.mod.Orquestador)
        orq._dns_stats = None
        orq.puntos = lambda: [dict(punto3(self.mod), deseado="activo"),
                              dict(punto3(self.mod), pid="p004", deseado="activo")]
        resultado = self.mod.Resultado(0, "total.num.queries=120\ntime.up=60\n", "")

        def ejecutar(args, entrada=None, timeout=600):
            if "ids-p003-dns" in args:
                raise RuntimeError("roto")
            return resultado
        with patch.object(self.mod, "estado_dns", return_value=True), \
             patch.object(self.mod, "ejecutar", ejecutar), patch.object(self.mod, "log") as log:
            orq._recoger_dns(100)
        r = json.loads(self.entorno.ruta("/srv/ids/run/dns-stats.json").read_text())["puntos"]
        self.assertEqual((r["p003"]["estado"], r["p004"]["estado"]), ("error", "encendido"))
        self.assertTrue(log.called)
        with patch.object(self.mod, "estado_dns", return_value=True), \
             patch.object(self.mod, "ejecutar", return_value=resultado), \
             patch.object(self.mod, "escribir_atomico", side_effect=OSError("disco lleno")), \
             patch.object(self.mod, "log") as log:
            orq._recoger_dns(160)                                 # no lanza
        self.assertIn("dns-stats.json", log.call_args.args[0])

    def test_ataque_sostenido_60_min_no_se_apaga(self):
        """Corrección: la mediana base excluye las muestras que superaron el umbral; con un ataque
        de 60 min sigue activo de principio a fin (antes, al llenarse la hora de muestras altas,
        la mediana subía y el aviso se apagaba solo)."""
        r = {}
        actualizar = self.mod.dns_actualizar
        q, t = 0, 1
        actualizar(r, {"total.num.queries": q}, t)
        for _ in range(120):                                   # 2 h normales: 10 qps
            q, t = q + 600, t + 60
            actualizar(r, {"total.num.queries": q}, t)
        self.assertFalse(r["ataque"]["activo"])
        activos = []
        for _ in range(60):                                    # 60 min de ataque: 2000 qps
            q, t = q + 120000, t + 60
            actualizar(r, {"total.num.queries": q}, t)
            activos.append(r["ataque"]["activo"])
        self.assertEqual(activos[:2], [False, False])
        self.assertTrue(all(activos[2:]), activos.index(False, 2) if False in activos[2:] else None)
        q, t = q + 600, t + 60                                  # vuelve a lo normal
        actualizar(r, {"total.num.queries": q}, t)
        self.assertFalse(r["ataque"]["activo"])

    def test_ataque_y_limite_serie(self):
        r = {}
        actualizar = self.mod.dns_actualizar
        actualizar(r, {"total.num.queries": 0}, 1)
        for i in range(1, 1442):
            actualizar(r, {"total.num.queries": i * 60}, 1 + i * 60)
        self.assertEqual(len(r["muestras"]), 1440)
        self.assertFalse(r["ataque"]["activo"])
        base = 1441 * 60
        for i in range(1, 4):
            actualizar(r, {"total.num.queries": base + i * 60000}, 1 + (1441 + i) * 60)
            self.assertEqual(r["ataque"]["activo"], i == 3)
        actualizar(r, {"total.num.queries": base + 180060}, 1 + 1445 * 60)
        self.assertFalse(r["ataque"]["activo"])
        actualizar(r, {"total.num.queries": base + 180120, "total.requestlist.exceeded": 1}, 1 + 1446 * 60)
        self.assertTrue(r["ataque"]["activo"])

    def test_render_y_directo(self):
        p = punto3(self.mod)
        apagado = self.mod.render_compose(p, self.imgs, "0.1.0", 4, dns_activo=False)
        self.assertEqual(apagado, COMPOSE_CONTRATO)
        activo = self.mod.render_compose(p, self.imgs, "0.1.0", 4, dns_activo=True)
        inicio, fin = activo.index("  dns:\n"), activo.index("\nnetworks:")
        self.assertIn("network_mode: \"service:vpn\"", activo[inicio:fin])
        self.assertEqual(activo[:inicio] + activo[fin + 1:], apagado)
        directo = dict(p, modo="directo", mk_ip="192.0.2.1")
        self.assertEqual(self.mod.render_compose(directo, self.imgs, "0.1.0", 4, dns_activo=True),
                         self.mod.render_compose(directo, self.imgs, "0.1.0", 4, dns_activo=False))

    def test_validacion(self):
        self.assertEqual(self.mod.validar_params("sistema.dns", {"activo": True}, None), {"activo": True})
        self.assertEqual(self.mod.validar_params("dns.recargar", {}, None), {})
        for valor in (1, "true", None):
            with self.assertRaises(self.mod.ErrorOrden):
                self.mod.validar_params("sistema.dns", {"activo": valor}, None)
        with self.assertRaises(self.mod.ErrorOrden):
            self.mod.validar_params("dns.recargar", {"activo": True}, None)

    def test_cli_y_memoria(self):
        parser = self.mod.construir_parser()
        for accion, esperado in (("activar", ("sistema.dns", {"activo": True})),
                                 ("desactivar", ("sistema.dns", {"activo": False})),
                                 ("recargar", ("dns.recargar", {})),
                                 ("estado", ("sistema.estado", {}))):
            self.assertEqual(self.mod.orden_desde_args(parser.parse_args(["dns", accion])), esperado)
        sin_dns = self.mod.memoria_comprometida([("reducido", 1, False)])
        self.assertEqual(self.mod.memoria_comprometida([("reducido", 1, True)]), sin_dns + self.mod.MEM_DNS_MB)
        self.assertEqual(self.mod.MEM_DNS_MB, 350)
        # cabe/caben cuentan también los 350 MB del DNS (antes 48: con HaGeZi se quedaban cortos)
        base = self.mod.PERFILES["reducido"]["reserva_mb"] + self.mod.MARGEN_DISPONIBLE_MB
        holgado = 100000
        self.assertTrue(self.mod.cabe([], ("reducido", 1, True), {"total": holgado, "disponible": base + 350}))
        self.assertFalse(self.mod.cabe([], ("reducido", 1, True), {"total": holgado, "disponible": base + 349}))
        self.assertTrue(self.mod.cabe([], ("reducido", 1, False), {"total": holgado, "disponible": base}))
        mem = {"total": 16000, "disponible": 16000}
        con, sin = self.mod.caben([], mem, dns_activo=True), self.mod.caben([], mem)
        self.assertTrue(all(con[pf] <= sin[pf] for pf in sin))
        self.assertLess(con["reducido"], sin["reducido"])

    def test_estado_zona_y_referencia_ausente(self):
        orq = object.__new__(self.mod.Orquestador)
        orq.puntos = lambda: []
        ctx = self.contexto(orq)
        with patch.object(self.mod, "imagenes", return_value={"dns": None}):
            with self.assertRaises(self.mod.ErrorOrden):
                orq.o_dns(ctx, {"activo": True})
        self.assertFalse(self.entorno.ruta("/srv/ids/dns").exists())
        with patch.object(self.mod, "imagenes", return_value=self.imgs):
            orq.o_dns(ctx, {"activo": True})
        self.assertTrue(self.mod.estado_dns())
        self.assertEqual(json.loads(self.entorno.ruta("/srv/ids/estado/dns.json").read_text()),
                         {"v": 1, "activo": True})
        zona = self.entorno.ruta("/srv/ids/dns/ids.zone")
        self.assertIn("@ NS localhost.", zona.read_text(encoding="utf-8"))
        self.assertEqual(zona.stat().st_mode & 0o777, 0o644)

    def test_imagen_dns_por_digest(self):
        archivo = self.entorno.ruta("/etc/ids-maat/imagenes.json")
        datos = json.loads(archivo.read_text(encoding="utf-8"))
        datos["imagenes"]["dns"] = "ghcr.io/mtandazo35/ids-maat-dns@sha256:" + "c" * 64
        archivo.write_text(json.dumps(datos), encoding="utf-8")
        self.assertEqual(self.mod.imagenes()["dns"], datos["imagenes"]["dns"])

    def test_activar_y_desactivar_preserva_servicios_y_puntos_detenidos(self):
        orq = object.__new__(self.mod.Orquestador)
        puntos = [dict(punto3(self.mod), deseado="activo"),
                  dict(punto3(self.mod), pid="p004", deseado="parado")]
        orq.puntos = lambda: puntos
        ctx = self.contexto(orq)
        originales = {}
        for p in puntos:
            path = self.entorno.ruta("/srv/ids/puntos/%s/compose.yml" % p["pid"])
            path.parent.mkdir(parents=True)
            originales[p["pid"]] = self.mod.render_compose(p, self.imgs, "0.1.0", 4, dns_activo=False)
            path.write_text(originales[p["pid"]], encoding="utf-8")
        llamadas = []
        with patch.object(self.mod, "imagenes", return_value=self.imgs), \
             patch.object(self.mod, "ncpu", return_value=4), \
             patch.object(self.mod, "ejecutar_ok", side_effect=lambda args, timeout: llamadas.append(args)):
            orq.o_dns(ctx, {"activo": True})
            for p in puntos:
                texto = self.entorno.ruta("/srv/ids/puntos/%s/compose.yml" % p["pid"]).read_text(encoding="utf-8")
                esperado = self.mod.render_compose(p, self.imgs, "0.1.0", 4,
                                                   raiz_host=self.mod.raiz(), dns_activo=True)
                self.assertEqual(texto, esperado)
            orq.o_dns(ctx, {"activo": False})
        self.assertEqual(len(llamadas), 2)
        self.assertTrue(all("ids-p003" in cmd and "--remove-orphans" in cmd for cmd in llamadas))
        for p in puntos:
            esperado = self.mod.render_compose(p, self.imgs, "0.1.0", 4,
                                               raiz_host=self.mod.raiz(), dns_activo=False)
            self.assertEqual(self.entorno.ruta("/srv/ids/puntos/%s/compose.yml" % p["pid"]).read_text(encoding="utf-8"), esperado)

    def test_imagen_vpn_sin_reglas_dns_no_enciende(self):
        orq = object.__new__(self.mod.Orquestador)
        puntos = [dict(punto3(self.mod), deseado="activo"),
                  dict(punto3(self.mod), pid="p004", deseado="activo", imagen_vpn="vpn:vieja")]
        orq.puntos = lambda: puntos
        rutas = [self.entorno.ruta("/srv/ids/puntos/%s/compose.yml" % p["pid"]) for p in puntos]
        for path in rutas:
            path.parent.mkdir(parents=True)
            path.write_text("anterior\n", encoding="utf-8")
        llamadas = []
        with patch.object(self.mod, "imagen_admite_dns", side_effect=lambda img: img != "vpn:vieja"), \
             patch.object(self.mod, "imagenes", return_value=self.imgs), \
             patch.object(self.mod, "ejecutar_ok", side_effect=lambda args, timeout: llamadas.append(args)):
            with self.assertRaises(self.mod.ErrorOrden) as e:
                orq.o_dns(self.contexto(orq), {"activo": True})
            self.assertIn("p004", str(e.exception))
            self.assertNotIn("p003", str(e.exception))
            # el rechazo llega antes de tocar nada
            self.assertEqual(llamadas, [])
            self.assertEqual([path.read_text(encoding="utf-8") for path in rutas], ["anterior\n"] * 2)
            self.assertFalse(self.entorno.ruta("/srv/ids/dns").exists())
            self.assertFalse(self.mod.estado_dns())
            orq.o_dns(self.contexto(orq), {"activo": False})   # apagar no lo exige
        self.assertEqual(len(llamadas), 2)
        self.assertFalse(self.mod.estado_dns())

    def _tres_puntos(self):
        orq = object.__new__(self.mod.Orquestador)
        puntos = [dict(punto3(self.mod), pid=pid, deseado="activo") for pid in ("p003", "p004")]
        puntos.append(dict(punto3(self.mod), pid="p005", deseado="activo", modo="directo", mk_ip="192.0.2.1"))
        orq.puntos = lambda: puntos
        for p in puntos:
            path = self.entorno.ruta("/srv/ids/puntos/%s/compose.yml" % p["pid"])
            path.parent.mkdir(parents=True)
            path.write_text("anterior\n", encoding="utf-8")
        return orq

    def _compose(self, pid):
        return self.entorno.ruta("/srv/ids/puntos/%s/compose.yml" % pid).read_text(encoding="utf-8")

    def _dns_json(self):
        return json.loads(self.entorno.ruta("/srv/ids/estado/dns.json").read_text(encoding="utf-8"))

    def test_un_solo_punto_no_toca_a_los_demas(self):
        orq = self._tres_puntos()
        llamadas = []
        with patch.object(self.mod, "imagenes", return_value=self.imgs), \
             patch.object(self.mod, "ejecutar_ok", side_effect=lambda args, timeout: llamadas.append(args)):
            self.assertEqual(orq.o_dns(self.contexto(orq), {"activo": True, "pid": "p004"}),
                             {"activo": True, "pid": "p004"})
            self.assertEqual(self._dns_json(), {"v": 1, "activo": True, "puntos": ["p004"]})
            self.assertEqual(self._compose("p003"), "anterior\n")
            self.assertIn("  dns:\n", self._compose("p004"))
            self.assertEqual(len(llamadas), 1)
            self.assertIn("ids-p004", llamadas[0])
            self.assertEqual([self.mod.estado_dns(x) for x in ("p003", "p004", "", None)],
                             [False, True, False, True])       # "" = un punto nuevo: nace apagado
            orq.o_dns(self.contexto(orq), {"activo": False, "pid": "p004"})
            self.assertEqual(self._dns_json(), {"v": 1, "activo": False, "puntos": []})
            self.assertFalse(self.mod.estado_dns())

    def test_apagar_uno_cuando_estaba_para_todos(self):
        """El dns.json de antes (sin «puntos») vale para todos; apagar uno deja encendidos a los demás."""
        orq = self._tres_puntos()
        estado = self.entorno.ruta("/srv/ids/estado/dns.json")
        estado.parent.mkdir(parents=True, exist_ok=True)
        estado.write_text('{"activo":true,"v":1}\n', encoding="utf-8")
        self.assertEqual([self.mod.estado_dns(x) for x in ("p003", "p004", "", None)], [True] * 4)
        with patch.object(self.mod, "imagenes", return_value=self.imgs), \
             patch.object(self.mod, "ejecutar_ok"):
            orq.o_dns(self.contexto(orq), {"activo": False, "pid": "p003"})
        self.assertEqual(self._dns_json(), {"v": 1, "activo": True, "puntos": ["p004"]})
        self.assertNotIn("  dns:\n", self._compose("p003"))

    def test_punto_que_no_puede(self):
        orq = self._tres_puntos()
        with patch.object(self.mod, "imagenes", return_value=self.imgs), \
             patch.object(self.mod, "ejecutar_ok") as ejecutar:
            for pid in ("p005", "p099"):               # directo e inexistente
                with self.assertRaises(self.mod.ErrorOrden) as e:
                    orq.o_dns(self.contexto(orq), {"activo": True, "pid": pid})
                self.assertIn(pid, str(e.exception))
        ejecutar.assert_not_called()
        self.assertFalse(self.mod.estado_dns())

    def test_validacion_y_cli_por_punto(self):
        con_pid = {"activo": True, "pid": "p003"}
        self.assertEqual(self.mod.validar_params("sistema.dns", dict(con_pid), None), con_pid)
        for malo in ("../x", "", None, 3):
            with self.assertRaises(self.mod.ErrorOrden):
                self.mod.validar_params("sistema.dns", {"activo": True, "pid": malo}, None)
        args = self.mod.construir_parser().parse_args(["dns", "activar", "p003"])
        self.assertEqual(self.mod.orden_desde_args(args), ("sistema.dns", con_pid))

    def test_estado_con_puntos_no_valido(self):
        estado = self.entorno.ruta("/srv/ids/estado/dns.json")
        estado.parent.mkdir(parents=True, exist_ok=True)
        for malo in ('"p003"', "[3]"):
            estado.write_text('{"v":1,"activo":true,"puntos":%s}' % malo, encoding="utf-8")
            with self.assertRaises(self.mod.ErrorOrden):
                self.mod.estado_dns("p003")

    def test_etiqueta_dns_de_la_imagen(self):
        with patch.object(self.mod, "ejecutar", return_value=self.mod.Resultado(0, "1\n")):
            self.assertTrue(self.admite_real("vpn:nueva"))
        with patch.object(self.mod, "ejecutar", return_value=self.mod.Resultado(0, "<no value>\n")):
            self.assertFalse(self.admite_real("vpn:vieja"))
        with patch.object(self.mod, "ejecutar", return_value=self.mod.Resultado(1, "", "No such image")):
            self.assertFalse(self.admite_real("vpn:falta"))
        self.assertIn('ids-maat.dns="1"', (A.REPO / "images/vpn/Dockerfile").read_text(encoding="utf-8"))

    def test_conserva_imagenes_propias(self):
        orq = object.__new__(self.mod.Orquestador)
        p = dict(punto3(self.mod), deseado="parado", imagen_vpn="vpn:propia",
                 imagen_suricata="suricata:propia")
        orq.puntos = lambda: [p]
        path = self.entorno.ruta("/srv/ids/puntos/%s/compose.yml" % p["pid"])
        path.parent.mkdir(parents=True)
        path.write_text("anterior\n", encoding="utf-8")
        propias = dict(self.imgs, vpn=p["imagen_vpn"], suricata=p["imagen_suricata"])
        with patch.object(self.mod, "imagenes", return_value=self.imgs), patch.object(self.mod, "ncpu", return_value=4):
            orq.o_dns(self.contexto(orq), {"activo": True})
        esperado = self.mod.render_compose(p, propias, "0.1.0", 4, raiz_host=self.mod.raiz(), dns_activo=True)
        self.assertEqual(path.read_text(encoding="utf-8"), esperado)

    def test_fallo_segundo_punto_restaura_composes_y_estado(self):
        orq = object.__new__(self.mod.Orquestador)
        puntos = [dict(punto3(self.mod), pid=pid, deseado="activo") for pid in ("p003", "p004")]
        orq.puntos = lambda: puntos
        rutas = [self.entorno.ruta("/srv/ids/puntos/%s/compose.yml" % p["pid"]) for p in puntos]
        for i, path in enumerate(rutas):
            path.parent.mkdir(parents=True)
            path.write_text("anterior %d\n" % i, encoding="utf-8")
        estado = self.entorno.ruta("/srv/ids/estado/dns.json")
        estado.parent.mkdir(parents=True, exist_ok=True)
        estado.write_text('{"v":1,"activo":false}\n', encoding="utf-8")
        llamadas = []

        def ejecutar(args, timeout):
            llamadas.append(args)
            if len(llamadas) == 2:
                raise self.mod.ErrorOrden("FALLO", "fallo simulado")

        with patch.object(self.mod, "imagenes", return_value=self.imgs), \
             patch.object(self.mod, "ejecutar_ok", side_effect=ejecutar):
            with self.assertRaises(self.mod.ErrorOrden):
                orq.o_dns(self.contexto(orq), {"activo": True})
        self.assertEqual([p.read_text(encoding="utf-8") for p in rutas], ["anterior 0\n", "anterior 1\n"])
        self.assertEqual(estado.read_text(encoding="utf-8"), '{"v":1,"activo":false}\n')
        self.assertEqual(len(llamadas), 4)
        self.assertTrue(all("ids-" + p["pid"] in cmd for p, cmd in zip(puntos, llamadas[2:])))

    def test_bloqueadas_son_las_acciones_rpz_de_unbound(self):
        """Capacidad nueva: «bloqueadas» suma num.rpz.action.* de Unbound (salvo passthru y disabled)."""
        r = {}
        base = {"total.num.queries": 100, "time.up": 100, "num.rpz.action.nxdomain": 10,
                "num.rpz.action.passthru": 5}
        self.mod.dns_actualizar(r, dict(base), 100)
        self.mod.dns_actualizar(r, dict(base, **{"total.num.queries": 160, "num.rpz.action.nxdomain": 22,
                                                 "num.rpz.action.nodata": 3, "num.rpz.action.passthru": 9}), 160)
        self.assertEqual(self.ultima(r)["bloqueadas"], 15)

    def test_recarga_continua_tras_error(self):
        orq = object.__new__(self.mod.Orquestador)
        orq.puntos = lambda: [{"pid": "p001"}, {"pid": "p002"}, {"pid": "p003"}]
        info = {"ids-p001-dns": {"estado": "running"}, "ids-p002-dns": {"estado": "running"}}
        llamadas = []

        def docker(args, entrada=None, timeout=600):
            llamadas.append((args, timeout))
            return self.mod.Resultado(1, err="fallo") if "ids-p001-dns" in args else self.mod.Resultado(0)

        with patch.object(self.mod, "docker_inspect", return_value=info), patch.object(self.mod, "ejecutar", docker):
            resultado = orq.recargar_dns()
        self.assertEqual(resultado, {"ok": False, "puntos": {"p001": "fallo", "p002": "ok"}})
        self.assertEqual([x[1] for x in llamadas], [30, 30])       # la zona de HaGeZi tarda en recargar
        self.assertEqual(sorted(x[0][2] for x in llamadas), ["ids-p001-dns", "ids-p002-dns"])
        self.assertEqual(llamadas[1][0][3:], ["unbound-control", "auth_zone_reload", "rpz-ids.local"])
