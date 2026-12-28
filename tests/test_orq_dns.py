"""Contrato del DNS del orquestador con sistema simulado."""

import json
import os
import time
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
        # una sola descartada ya no es un ataque (antes saltaba): hace falta saturación sostenida
        actualizar(r, {"total.num.queries": base + 180120, "total.requestlist.exceeded": 1}, 1 + 1446 * 60)
        self.assertFalse(r["ataque"]["activo"])

    def test_descartadas_cuentan_con_umbral_y_tres_muestras(self):
        """Corrección: el aviso DNS-ATAQUE por solicitudes descartadas salta solo con
        DNS_DESCARTADAS_MIN (50) o más en 3 muestras seguidas, como el criterio de las qps."""
        self.assertEqual(self.mod.DNS_DESCARTADAS_MIN, 50)
        actualizar = self.mod.dns_actualizar
        r, q, d, t = {}, 0, 0, 1
        actualizar(r, {"total.num.queries": q, "total.requestlist.exceeded": d}, t)

        def muestra(descartadas):
            nonlocal q, d, t
            q, d, t = q + 600, d + descartadas, t + 60
            actualizar(r, {"total.num.queries": q, "total.requestlist.exceeded": d}, t)
            return r["ataque"]["activo"]

        self.assertEqual([muestra(49) for _ in range(5)], [False] * 5)      # por debajo del umbral
        self.assertEqual([muestra(50), muestra(80), muestra(0)], [False, False, False])   # se corta
        self.assertEqual([muestra(50), muestra(60), muestra(70), muestra(55)], [False, False, True, True])
        self.assertEqual(r["ataque"]["motivo"], "Solicitudes descartadas por saturación")
        self.assertFalse(muestra(10))

    def test_render_y_directo(self):
        p = punto3(self.mod)
        apagado = self.mod.render_compose(p, self.imgs, "0.1.0", 4, dns_activo=False)
        redes_vpn = ",".join(self.mod.redes_por_defecto(self.mod.config()))
        esperado = COMPOSE_CONTRATO.replace('      TUN_MK: "100.64.3.2"\n',
                                            '      TUN_MK: "100.64.3.2"\n      REDES_CLIENTES: "%s"\n' % redes_vpn)
        self.assertEqual(apagado, esperado)
        activo = self.mod.render_compose(p, self.imgs, "0.1.0", 4, dns_activo=True)
        redes = " ".join(self.mod.redes_por_defecto(self.mod.config()))
        self.assertIn('REDES_CLIENTES: "%s"' % redes, activo)
        inicio, fin = activo.index("  dns:\n"), activo.index("\nnetworks:")
        self.assertIn("network_mode: \"service:vpn\"", activo[inicio:fin])
        self.assertEqual(activo[:inicio] + activo[fin + 1:], apagado)
        directo = dict(p, modo="directo", mk_ip="192.0.2.1")
        self.assertEqual(self.mod.render_compose(directo, self.imgs, "0.1.0", 4, dns_activo=True),
                         self.mod.render_compose(directo, self.imgs, "0.1.0", 4, dns_activo=False))

    def test_dns_clientes_migracion_idempotente(self):
        orq = object.__new__(self.mod.Orquestador)
        p = dict(punto3(self.mod), usuario="vpnaabbcc", ros_version=7, compat_v6="no",
                 deseado="activo", estado="activo", imagen_vpn="vpn:anterior")
        orq._p_o_noexiste = lambda pid: p
        orq.x = lambda sql, args: p.update(imagen_vpn=args[0])
        orq._esperar_tolerante = lambda ctx, nombres, limite: llamadas_salud.append(nombres)
        ctx = self.contexto(orq)
        base = self.entorno.ruta("/srv/ids/puntos/p003")
        ccd = base / "vpn" / "ccd" / p["usuario"]
        ccd.parent.mkdir(parents=True)
        servidor = base / "vpn" / "server.conf"
        compose = base / "compose.yml"
        ccd.write_text(self.mod.render_ccd(p["mk"]), encoding="utf-8")
        servidor.write_text(self.mod.render_server_conf("p003", p["tun_red"], 7, "no"), encoding="utf-8")
        compose.write_text("anterior\n", encoding="utf-8")
        llamadas = []
        llamadas_salud = []
        with patch.object(self.mod, "imagenes", return_value=self.imgs), \
             patch.object(self.mod, "estado_dns", return_value=True), \
             patch.object(self.mod, "ejecutar_ok", side_effect=lambda args, timeout: llamadas.append(args)):
            orq.o_dns_clientes(ctx, {"pid": "p003"})
            orq.o_dns_clientes(ctx, {"pid": "p003"})
        self.assertIn("iroute ", ccd.read_text(encoding="utf-8"))
        self.assertIn("route ", servidor.read_text(encoding="utf-8"))
        self.assertIn("REDES_CLIENTES", compose.read_text(encoding="utf-8"))
        for path in (ccd, servidor, compose):
            self.assertTrue(path.with_name(path.name + ".antes-dns-clientes").exists())
        self.assertEqual(len(llamadas), 1)
        self.assertIn("--force-recreate", llamadas[0])
        self.assertEqual(llamadas_salud, [["ids-p003-vpn", "ids-p003-suricata", "ids-p003-dns"]])
        self.assertEqual(p["imagen_vpn"], self.imgs["vpn"])
        self.assertIn("ya al día", ctx.mensaje)

    def test_dns_clientes_parado_no_arranca(self):
        orq = object.__new__(self.mod.Orquestador)
        p = dict(punto3(self.mod), usuario="vpn0a1b2c", ros_version=7, compat_v6="no",
                 deseado="parado", estado="parado", imagen_vpn="vpn:anterior")
        orq._p_o_noexiste = lambda pid: p
        orq.x = lambda sql, args: p.update(imagen_vpn=args[0])
        ctx = self.contexto(orq)
        base = self.entorno.ruta("/srv/ids/puntos/p003")
        ccd = base / "vpn" / "ccd" / p["usuario"]
        ccd.parent.mkdir(parents=True)
        for path in (ccd, base / "vpn" / "server.conf", base / "compose.yml"):
            path.write_text("anterior\n", encoding="utf-8")
        with patch.object(self.mod, "imagenes", return_value=self.imgs), \
             patch.object(self.mod, "estado_dns", return_value=True), \
             patch.object(self.mod, "ejecutar_ok") as ejecutar:
            orq.o_dns_clientes(ctx, {"pid": "p003"})
        ejecutar.assert_not_called()
        self.assertEqual(p["imagen_vpn"], self.imgs["vpn"])

    def test_dns_clientes_restaura_si_falla_recreacion(self):
        orq = object.__new__(self.mod.Orquestador)
        p = dict(punto3(self.mod), usuario="vpn0a1b2c", ros_version=7, compat_v6="no",
                 deseado="activo", estado="activo", imagen_vpn="vpn:anterior")
        orq._p_o_noexiste = lambda pid: p
        orq.x = lambda sql, args: p.update(imagen_vpn=args[0])
        orq._esperar_tolerante = lambda ctx, nombres, limite: None
        ctx = self.contexto(orq)
        base = self.entorno.ruta("/srv/ids/puntos/p003")
        ccd = base / "vpn" / "ccd" / p["usuario"]
        ccd.parent.mkdir(parents=True)
        archivos = (ccd, base / "vpn" / "server.conf", base / "compose.yml")
        for path in archivos:
            path.write_text("anterior\n", encoding="utf-8")
        fallo = self.mod.ErrorOrden("FALLO", "error simulado")
        with patch.object(self.mod, "imagenes", return_value=self.imgs), \
             patch.object(self.mod, "estado_dns", return_value=True), \
             patch.object(self.mod, "ejecutar_ok", side_effect=[fallo, None]) as ejecutar:
            with self.assertRaises(self.mod.ErrorOrden):
                orq.o_dns_clientes(ctx, {"pid": "p003"})
        self.assertEqual(ejecutar.call_count, 2)
        self.assertEqual(p["imagen_vpn"], "vpn:anterior")
        for path in archivos:
            self.assertEqual(path.read_text(encoding="utf-8"), "anterior\n")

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
        self.assertEqual(self.mod.MEM_DNS_MB, 520)
        # cabe/caben cuentan también los 520 MB del DNS.
        base = self.mod.PERFILES["reducido"]["reserva_mb"] + self.mod.MARGEN_DISPONIBLE_MB
        holgado = 100000
        self.assertTrue(self.mod.cabe([], ("reducido", 1, True), {"total": holgado, "disponible": base + 520}))
        self.assertFalse(self.mod.cabe([], ("reducido", 1, True), {"total": holgado, "disponible": base + 519}))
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

    # ---- contenedores dns viejos tras «Actualizar» (128m, imagen sin la zona grande) -------------
    MIB = 1024 * 1024

    def _puntos_reconciliar(self):
        """p003 con su dns de antes (128m), p004 ya al día (640m), p005 con el DNS apagado y p006
        parado: solo p003 debe recrearse."""
        orq = object.__new__(self.mod.Orquestador)
        orq._en_curso = None
        puntos = [dict(punto3(self.mod), pid=pid, deseado="activo", estado="activo")
                  for pid in ("p003", "p004", "p005")]
        puntos.append(dict(punto3(self.mod), pid="p006", deseado="parado", estado="parado"))
        orq.puntos = lambda: puntos
        for p in puntos:
            path = self.entorno.ruta("/srv/ids/puntos/%s/compose.yml" % p["pid"])
            path.parent.mkdir(parents=True)
            path.write_text("anterior\n", encoding="utf-8")
        estado = self.entorno.ruta("/srv/ids/estado/dns.json")
        estado.parent.mkdir(parents=True, exist_ok=True)
        estado.write_text('{"v":1,"activo":true,"puntos":["p003","p004","p006"]}\n', encoding="utf-8")
        info = {"ids-p003-dns": {"estado": "restarting", "ref": "dns:vieja", "memoria": 128 * self.MIB},
                "ids-p004-dns": {"estado": "running", "ref": "dns:prueba", "memoria": 640 * self.MIB},
                "ids-p005-dns": {"estado": "running", "ref": "dns:vieja", "memoria": 128 * self.MIB}}
        return orq, info

    def test_desfase_del_contenedor_dns(self):
        desfase = self.mod.dns_desfase
        self.assertEqual(desfase({"ref": "dns:prueba", "memoria": 640 * self.MIB}, "dns:prueba"), "")
        self.assertIn("512 MiB", desfase({"ref": "dns:prueba", "memoria": 512 * self.MIB}, "dns:prueba"))
        self.assertIn("128 MiB", desfase({"ref": "dns:prueba", "memoria": 128 * self.MIB}, "dns:prueba"))
        self.assertIn("dns:vieja", desfase({"ref": "dns:vieja", "memoria": 512 * self.MIB}, "dns:prueba"))
        self.assertTrue(desfase({"ref": "dns:prueba", "memoria": 0}, "dns:prueba"))        # sin límite
        self.assertEqual(desfase(None, "dns:prueba"), "no existe")
        self.assertEqual(desfase({"estado": "running"}, "dns:prueba"), "")   # el inspect no lo dice
        # el compose dice 640m (el mismo valor que se compara)
        activo = self.mod.render_compose(punto3(self.mod), self.imgs, "0.1.0", 4, dns_activo=True)
        self.assertIn("mem_limit: %dm" % self.mod.MEM_DNS_LIMITE_MB, activo)
        self.assertEqual(self.mod.MEM_DNS_LIMITE_MB, 640)

    def test_docker_inspect_trae_referencia_y_memoria(self):
        salida = json.dumps([{"Name": "/ids-p003-dns", "Id": "x", "Image": "sha256:" + "c" * 64,
                              "Config": {"Image": "dns:vieja"}, "HostConfig": {"Memory": 134217728},
                              "State": {"Status": "running", "Pid": 9, "StartedAt": "", "Health": {"Status": "healthy"}}}])
        with patch.object(self.mod, "ejecutar", return_value=self.mod.Resultado(0, salida, "")):
            i = self.mod.docker_inspect(["ids-p003-dns"])["ids-p003-dns"]
        self.assertEqual((i["ref"], i["memoria"]), ("dns:vieja", 134217728))

    def test_reconciliar_recrea_solo_el_dns_viejo(self):
        orq, info = self._puntos_reconciliar()
        llamadas = []
        with patch.object(self.mod, "imagenes", return_value=self.imgs), \
             patch.object(self.mod, "ncpu", return_value=4), \
             patch.object(self.mod, "docker_inspect", return_value=info) as inspect, \
             patch.object(self.mod, "ejecutar_ok", side_effect=lambda args, timeout: llamadas.append(args)):
            r = orq.reconciliar_dns()
        self.assertEqual(r, {"recreados": ["p003"], "al_dia": ["p004"], "fallos": {}})
        # ni el apagado (p005) ni el parado (p006) se miran
        self.assertEqual(sorted(inspect.call_args.args[0]), ["ids-p003-dns", "ids-p004-dns"])
        self.assertEqual(len(llamadas), 1)
        cmd = llamadas[0]
        self.assertIn("ids-p003", cmd)
        self.assertEqual(cmd[cmd.index("up"):], ["up", "-d", "--pull", "never", "--no-deps", "--force-recreate", "dns"])
        esperado = self.mod.render_compose(dict(punto3(self.mod), pid="p003"), self.imgs, "0.1.0", 4,
                                           raiz_host=self.mod.raiz(), dns_activo=True)
        self.assertEqual(self._compose("p003"), esperado)
        self.assertIn("mem_limit: 640m", self._compose("p003"))
        for pid in ("p004", "p005", "p006"):
            self.assertEqual(self._compose(pid), "anterior\n")

    def test_reconciliar_sin_dns_encendido_no_toca_nada(self):
        orq, info = self._puntos_reconciliar()
        self.entorno.ruta("/srv/ids/estado/dns.json").write_text('{"v":1,"activo":false}\n', encoding="utf-8")
        with patch.object(self.mod, "docker_inspect", return_value=info) as inspect, \
             patch.object(self.mod, "ejecutar_ok") as ejecutar:
            self.assertEqual(orq.reconciliar_dns(), {"recreados": [], "al_dia": [], "fallos": {}})
        inspect.assert_not_called()
        ejecutar.assert_not_called()

    def test_reconciliar_un_fallo_no_para_a_los_demas_y_la_orden_lo_dice(self):
        orq, info = self._puntos_reconciliar()
        info["ids-p004-dns"]["memoria"] = 128 * self.MIB

        def ejecutar(args, timeout):
            if "ids-p003" in args:
                raise self.mod.ErrorOrden("FALLO", "imagen dns ausente")
        with patch.object(self.mod, "imagenes", return_value=self.imgs), \
             patch.object(self.mod, "docker_inspect", return_value=info), \
             patch.object(self.mod, "ejecutar_ok", side_effect=ejecutar):
            r = orq.reconciliar_dns()
            self.assertEqual((r["recreados"], list(r["fallos"])), (["p004"], ["p003"]))
            orq._diario_linea = lambda linea: None
            resp = orq.inmediata("op", "dns.reconciliar", {}, "prueba",
                                 lambda c, m, d=None: {"codigo": c, "mensaje": m, "datos": d})
        self.assertEqual(resp["codigo"], "FALLO")
        self.assertIn("p003 (imagen dns ausente)", resp["mensaje"])

    def test_orden_reconciliar_y_arranque(self):
        """dns.reconciliar: orden inmediata (la llama ids-actualizar.sh), por la CLI y encolada por
        el propio orquestador al arrancar, detrás de sistema.reconciliar."""
        self.assertIn("dns.reconciliar", self.mod.ORDENES_INMEDIATAS)
        self.assertEqual(self.mod.validar_params("dns.reconciliar", {}, None), {})
        with self.assertRaises(self.mod.ErrorOrden):
            self.mod.validar_params("dns.reconciliar", {"pid": "p003"}, None)
        args = self.mod.construir_parser().parse_args(["dns", "reconciliar"])
        self.assertEqual(self.mod.orden_desde_args(args), ("dns.reconciliar", {}))
        mod, entorno, _s, orq = A.preparar()
        self.addCleanup(A.cerrar, orq, entorno)
        orq.arrancar()
        self.assertEqual([f[0] for f in orq.q("SELECT orden FROM op WHERE estado='pendiente' ORDER BY seq")],
                         ["sistema.reconciliar", "dns.reconciliar"])
        while orq.procesar_una():
            pass
        f = orq.q1("SELECT codigo, mensaje FROM op WHERE orden='dns.reconciliar'")
        self.assertEqual(f[0], "OK", f[1])

    def test_recargar_recrea_el_contenedor_viejo_en_vez_de_recargarlo(self):
        """Corrección: con 128m, auth_zone_reload de la zona grande mata a Unbound por OOM y Docker
        lo relanza en bucle. recargar_dns recrea el viejo (carga la zona al arrancar) y recarga el
        que ya está al día."""
        orq, info = self._puntos_reconciliar()
        compose, execs = [], []

        def docker(args, entrada=None, timeout=600):
            execs.append(args)
            return self.mod.Resultado(0)
        with patch.object(self.mod, "imagenes", return_value=self.imgs), \
             patch.object(self.mod, "docker_inspect", return_value=info), \
             patch.object(self.mod, "ejecutar", docker), \
             patch.object(self.mod, "ejecutar_ok", side_effect=lambda args, timeout: compose.append(args)):
            r = orq.recargar_dns()
        self.assertEqual(r["puntos"]["p003"], "recreado")
        self.assertEqual(r["puntos"]["p004"], "ok")
        self.assertTrue(r["ok"])
        self.assertEqual([c[-1] for c in compose], ["dns"])
        self.assertIn("ids-p003", compose[0])
        recargados = sorted(x[2] for x in execs)
        self.assertNotIn("ids-p003-dns", recargados)               # el viejo no recibe auth_zone_reload
        self.assertIn("ids-p004-dns", recargados)
        self.assertIn("mem_limit: 640m", self._compose("p003"))

    def test_recargar_con_imagen_distinta_tambien_recrea(self):
        orq, info = self._puntos_reconciliar()
        info["ids-p003-dns"] = {"estado": "running", "ref": "dns:vieja", "memoria": 512 * self.MIB}
        compose = []
        with patch.object(self.mod, "imagenes", return_value=self.imgs), \
             patch.object(self.mod, "docker_inspect", return_value=info), \
             patch.object(self.mod, "ejecutar", return_value=self.mod.Resultado(0)), \
             patch.object(self.mod, "ejecutar_ok", side_effect=lambda args, timeout: compose.append(args)):
            self.assertEqual(orq.recargar_dns()["puntos"]["p003"], "recreado")
        self.assertEqual(len(compose), 1)

    def test_encender_sin_memoria_rechaza(self):
        """o_dns comprueba la capacidad (MEM_DNS_MB por punto) antes de tocar nada."""
        orq = self._tres_puntos()
        self.entorno.escribir_meminfo(16000, 700)          # libres 700 MB: no caben 350 + margen 512
        with patch.object(self.mod, "imagenes", return_value=self.imgs), \
             patch.object(self.mod, "ejecutar_ok") as ejecutar:
            with self.assertRaises(self.mod.ErrorOrden) as e:
                orq.o_dns(self.contexto(orq), {"activo": True, "pid": "p003"})
            self.assertEqual(e.exception.codigo, "CONFLICTO")
            self.assertIn("no hay memoria para encender el DNS en p003", e.exception.mensaje)
            self.entorno.escribir_meminfo(4000, 4000)      # comprometida > total con 2 DNS
            with self.assertRaises(self.mod.ErrorOrden) as e:
                orq.o_dns(self.contexto(orq), {"activo": True})
            self.assertIn("p003, p004", e.exception.mensaje)
            ejecutar.assert_not_called()
            self.assertEqual(self._compose("p003"), "anterior\n")
            self.assertFalse(self.mod.estado_dns())
            orq.o_dns(self.contexto(orq), {"activo": False})        # apagar no lo exige
            self.entorno.escribir_meminfo(16000, 16000)
            orq.o_dns(self.contexto(orq), {"activo": True, "pid": "p003"})
        self.assertTrue(self.mod.estado_dns("p003"))

    def test_medir_disco_no_tumba_el_tick(self):
        orq = object.__new__(self.mod.Orquestador)
        orq._ultima_medicion = None
        orq._medicion_puntos = {"p003": {"bytes": 1, "medido": 1}}

        def roto():
            raise RuntimeError("base de datos bloqueada")
        orq.puntos = roto
        with patch.object(self.mod, "log") as log:
            orq.medir_disco(1000)                                   # no lanza
        self.assertIn("base de datos bloqueada", log.call_args.args[0])
        self.assertEqual(orq._medicion_puntos, {"p003": {"bytes": 1, "medido": 1}})
        orq._ultima_medicion = None
        with patch.object(self.mod.shutil, "disk_usage", side_effect=ValueError("raro")), \
             patch.object(self.mod, "log"):
            orq.medir_disco(2000)
        self.assertIsNone(orq._medicion_disco)
        # y en el tick: una medición que revienta no impide el resto de la supervisión
        mod, entorno, _s, viva = A.preparar()
        self.addCleanup(A.cerrar, viva, entorno)
        with patch.object(viva, "medir_disco", side_effect=RuntimeError("roto")), patch.object(mod, "log"):
            est = viva.tick(5000)
        self.assertIn("puntos", est)

    def test_cli_da_mas_plazo_a_dns_reconciliar(self):
        """Corrección de defecto (revisión cruzada v22): la CLI de «Actualizar» no corta a los 60 s la
        reconciliación del DNS de varios puntos."""
        self.assertGreaterEqual(self.mod.PLAZOS_CLI["dns.reconciliar"], 360)
        vistos = []
        real = self.mod.llamar
        try:
            self.mod.llamar = lambda pet, ruta_sock=None, timeout=60: vistos.append((pet["orden"], timeout)) or {}
            c = self.mod.Cliente(transporte=self.mod.llamar)
            c.token = "t"
            c.pedir("dns.reconciliar", {})
            c.pedir("op.estado", {"op_id": "x"})
        finally:
            self.mod.llamar = real
        self.assertEqual(vistos, [("dns.reconciliar", self.mod.PLAZOS_CLI["dns.reconciliar"]), ("op.estado", 60)])

    def test_bloqueadas_son_las_acciones_rpz_de_unbound(self):
        """Capacidad nueva: «bloqueadas» suma num.rpz.action.* de Unbound (salvo passthru y disabled)."""
        r = {}
        base = {"total.num.queries": 100, "time.up": 100, "num.rpz.action.nxdomain": 10,
                "num.rpz.action.passthru": 5}
        self.mod.dns_actualizar(r, dict(base), 100)
        self.mod.dns_actualizar(r, dict(base, **{"total.num.queries": 160, "num.rpz.action.nxdomain": 22,
                                                 "num.rpz.action.nodata": 3, "num.rpz.action.passthru": 9}), 160)
        self.assertEqual(self.ultima(r)["bloqueadas"], 15)

    def _zona(self, *dominios):
        d = self.entorno.ruta("/srv/ids/dns")
        d.mkdir(parents=True, exist_ok=True)
        (d / "ids.zone").write_text(self.mod.dns_zona_texto("rpz-ids.local", dominios), encoding="utf-8")
        return d

    def test_delta_respeta_lo_que_sigue_bloqueado(self):
        base = {"a.test", "hijo.a.test", "b.test", "c.test", "x.c.test"}
        deseado = {"hijo.a.test", "c.test", "nuevo.test"}
        bloquear, permitir = self.mod.dns_delta(base, deseado)
        self.assertEqual(permitir, {"a.test", "b.test"})           # x.c.test: c.test sigue bloqueado
        self.assertEqual(bloquear, {"nuevo.test", "hijo.a.test"})  # el hijo, para que *.a.test no lo tape
        texto = self.mod.dns_zona_texto("rpz-delta.local", bloquear, permitir)
        self.assertIn("*.a.test CNAME rpz-passthru.\n", texto)
        self.assertIn("nuevo.test CNAME .\n", texto)

    def test_zonas_base_y_cambios(self):
        d = self._zona("a.test", "b.test")
        self.assertTrue(self.mod.dns_zonas_escribir()[0])          # sin base: nace completa
        self.assertEqual(self.mod.dns_zona_nombres(d / "base.zone"), {"a.test", "b.test"})
        base = (d / "base.zone").read_text(encoding="utf-8")
        self._zona("a.test", "c.test")
        rotada, huella = self.mod.dns_zonas_escribir()
        self.assertFalse(rotada)
        self.assertEqual((d / "base.zone").read_text(encoding="utf-8"), base)
        delta = (d / "delta.zone").read_text(encoding="utf-8")
        self.assertIn("c.test CNAME .\n", delta)
        self.assertIn("b.test CNAME rpz-passthru.\n", delta)
        self.assertEqual(self.mod.dns_zonas_escribir(), (False, huella))
        with patch.object(self.mod, "DNS_DELTA_TOPE", 1):          # demasiadas diferencias
            self.assertTrue(self.mod.dns_zonas_escribir()[0])
        self.assertEqual(self.mod.dns_zona_nombres(d / "base.zone"), {"a.test", "c.test"})
        self.assertNotIn("passthru", (d / "delta.zone").read_text(encoding="utf-8"))

    def test_recargar_solo_la_pequena_y_solo_si_cambia(self):
        orq = object.__new__(self.mod.Orquestador)
        orq.puntos = lambda: [{"pid": "p001"}]
        d = self._zona("a.test")
        llamadas = []

        def docker(args, entrada=None, timeout=600):
            llamadas.append(args[-1])
            return self.mod.Resultado(0)
        with patch.object(self.mod, "docker_inspect", return_value={"ids-p001-dns": {"estado": "running"}}), \
             patch.object(self.mod, "ejecutar", docker):
            orq.recargar_dns()                                     # sin base: las dos
            self.assertEqual(llamadas, ["rpz-ids.local", "rpz-delta.local"])
            self.assertFalse((d / "rotando").exists())
            del llamadas[:]
            self.assertTrue(orq.recargar_dns()["ok"])
            self.assertEqual(llamadas, [])                         # sin cambios no se recarga
            self._zona("a.test", "b.test")
            orq.recargar_dns()
            self.assertEqual(llamadas, ["rpz-delta.local"])
            del llamadas[:]
            orq._rotar_dns_en_hilo()
            self.assertEqual(llamadas, ["rpz-ids.local", "rpz-delta.local"])

    def test_rotacion_nocturna(self):
        d = self._zona("a.test")
        self.mod.dns_zonas_escribir()
        def a_las(hora):
            return time.mktime((2026, 3, 10, hora, 30, 0, 0, 0, -1))
        os.utime(d / "base.zone", (a_las(4) - 86400, a_las(4) - 86400))
        os.utime(d / "ids.zone", (a_las(4) - 3600, a_las(4) - 3600))
        self.assertTrue(self.mod.dns_rotacion_toca(a_las(4)))
        self.assertFalse(self.mod.dns_rotacion_toca(a_las(15)))    # de día nunca
        os.utime(d / "base.zone", (a_las(4), a_las(4)))
        self.assertFalse(self.mod.dns_rotacion_toca(a_las(5)))     # ya se hizo esta noche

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
        self.assertEqual(llamadas[1][0][3:], ["unbound-control", "auth_zone_reload", "rpz-delta.local"])
