"""Actualización automática de las reglas elegida desde el panel (Ajustes > Reglas).

Tipo: nueva función (el user, 2026-12-26: «integra en base a conocimiento un apartado de
actualizaciones automaticas»). El timer del instalador corre a las 08:15 UTC; el panel puede
apagarlo o cambiar la hora (una vez al día, lo que recomienda ET Open). La hora va en un drop-in
que ni install.sh ni ids-actualizar.sh pisan, y el apagado se respeta al reinstalar.
"""
import http.client
import json
import pathlib
import shutil
import unittest
from unittest.mock import patch

import _ayuda_orq as A
from fixtures.panel2._dash_p import PanelP

REPO = pathlib.Path(__file__).resolve().parents[1]


class SystemctlFalso:
    """Registra las órdenes y contesta como systemctl; `habilitado` es lo que da is-enabled."""

    def __init__(self, mod, habilitado="enabled", fallar=""):
        self.mod, self.habilitado, self.fallar, self.llamadas = mod, habilitado, fallar, []

    def __call__(self, args, entrada=None, timeout=600):
        args = [str(a) for a in args]
        self.llamadas.append(args)
        if self.fallar and self.fallar in " ".join(args):
            return self.mod.Resultado(1, "", "fallo simulado")
        if args[:2] == ["systemctl", "is-enabled"]:
            return self.mod.Resultado(0 if self.habilitado == "enabled" else 1, self.habilitado + "\n", "")
        return self.mod.Resultado(0, "", "")


class Orquestador(unittest.TestCase):
    def setUp(self):
        self.mod, self.e, _s, self.orq = A.preparar()
        self.addCleanup(A.cerrar, self.orq, self.e)
        self.resp = lambda c, m, d=None: {"codigo": c, "mensaje": m, "datos": d}
        self.orq._diario_linea = lambda linea: None

    def test_validacion(self):
        v = self.mod.validar_params
        self.assertEqual(v("reglas.programar", {"activo": True, "hora": "03:15"}, None),
                         {"activo": True, "hora": "03:15"})
        for malo in ({"activo": True, "hora": "3:15"}, {"activo": True, "hora": "24:00"},
                     {"activo": True, "hora": "03:60"}, {"activo": "si", "hora": "03:15"},
                     {"activo": True}, {"activo": True, "hora": "03:15", "cada": 1},
                     {"activo": True, "hora": "03:15\n"}):
            with self.subTest(malo=malo), self.assertRaises(self.mod.ErrorOrden):
                v("reglas.programar", malo, None)
        self.assertIn("reglas.programar", self.mod.ORDENES_INMEDIATAS)
        self.assertIn("reglas.estado", self.mod.ORDENES_LECTURA)

    def test_cli(self):
        p = self.mod.construir_parser()
        self.assertEqual(self.mod.orden_desde_args(p.parse_args(["reglas", "programar", "--hora", "04:30"])),
                         ("reglas.programar", {"activo": True, "hora": "04:30"}))
        self.assertEqual(self.mod.orden_desde_args(p.parse_args(["reglas", "programar", "--desactivar"])),
                         ("reglas.programar", {"activo": False, "hora": "03:15"}))
        self.assertEqual(self.mod.orden_desde_args(p.parse_args(["reglas", "estado"])), ("reglas.estado", {}))
        self.assertEqual(self.mod.orden_desde_args(p.parse_args(["reglas", "actualizar"])), ("reglas.actualizar", {}))

    def test_sin_programa_guardado_es_lo_del_instalador(self):
        """Sin nada guardado: activa y a las 08:15 UTC, que en Ecuador son las 03:15."""
        self.assertEqual(self.mod.hora_reglas_defecto("America/Guayaquil"), "03:15")
        self.assertEqual(self.mod.hora_reglas_defecto("UTC"), "08:15")
        prog = self.mod.leer_programa_reglas("America/Guayaquil")
        self.assertEqual((prog["activo"], prog["hora"], prog["guardado"]), (True, "03:15", False))

    def test_programar_escribe_dropin_y_reinicia_el_timer(self):
        falso = SystemctlFalso(self.mod)
        self.mod.ejecutar = falso
        r = self.orq.inmediata("op", "reglas.programar", {"activo": True, "hora": "04:30"}, "prueba", self.resp)
        self.assertEqual(r["codigo"], "OK", r["mensaje"])
        dropin = self.e.ruta(self.mod.REGLAS_DROPIN).read_text(encoding="utf-8")
        self.assertIn("[Timer]\nOnCalendar=\nOnCalendar=*-*-* 04:30:00 America/Guayaquil\n", dropin)
        ordenes = [a for a in falso.llamadas if a[1] != "is-enabled"]
        # enable --now no reinicia un timer que ya corre: daemon-reload, enable y restart
        self.assertEqual(ordenes, [["systemctl", "daemon-reload"], ["systemctl", "enable", "ids-reglas.timer"],
                                   ["systemctl", "restart", "ids-reglas.timer"]])
        guardado = json.loads(self.e.ruta(self.mod.REGLAS_PROGRAMA).read_text(encoding="utf-8"))
        self.assertEqual((guardado["activo"], guardado["hora"]), (True, "04:30"))
        prog = r["datos"]["programa"]
        self.assertEqual((prog["activo"], prog["hora"], prog["margen_min"]), (True, "04:30", 10))
        self.assertIsInstance(prog["proxima"], int)

    def test_desactivar_y_reinstalar_lo_respeta(self):
        falso = SystemctlFalso(self.mod, habilitado="disabled")
        self.mod.ejecutar = falso
        r = self.orq.inmediata("op", "reglas.programar", {"activo": False, "hora": "03:15"}, "prueba", self.resp)
        self.assertEqual(r["codigo"], "OK", r["mensaje"])
        self.assertIn(["systemctl", "disable", "--now", "ids-reglas.timer"], falso.llamadas)
        self.assertNotIn(["systemctl", "restart", "ids-reglas.timer"], falso.llamadas)
        self.assertEqual((r["datos"]["programa"]["activo"], r["datos"]["programa"]["proxima"]), (False, None))
        # install.sh mira esta misma cadena para no volver a encender el timer
        texto = self.e.ruta(self.mod.REGLAS_PROGRAMA).read_text(encoding="utf-8")
        self.assertIn('"activo": false', texto)
        inst = (REPO / "install.sh").read_text(encoding="utf-8")
        self.assertIn("grep -q '\"activo\": false' \"${R}/srv/ids/estado/reglas-programa.json\"", inst)
        self.assertNotIn("enable --now ids-reglas.timer ids-logrotate.timer", inst)

    def test_fallo_de_systemctl_es_fallo(self):
        self.mod.ejecutar = SystemctlFalso(self.mod, fallar="daemon-reload")
        r = self.orq.inmediata("op", "reglas.programar", {"activo": True, "hora": "04:30"}, "prueba", self.resp)
        self.assertEqual(r["codigo"], "FALLO")
        self.assertIn("daemon-reload", r["mensaje"])

    def test_estado_con_ultima_actualizacion_y_firmas(self):
        self.mod.ejecutar = SystemctlFalso(self.mod)
        rel = self.e.ruta("/srv/ids/reglas/releases")
        for ts in ("20261224T081500Z", "20261225T081500Z", "20261226T081500Z"):
            (rel / ts).mkdir(parents=True, exist_ok=True)
            (rel / ts / "LISTO").write_text("")
        (rel / "20261226T081500Z" / "MANIFEST.json").write_text(json.dumps({"reglas": {"completo": 41000}}))
        cur = self.e.ruta("/srv/ids/reglas/current")
        if cur.is_symlink() or cur.is_file():
            cur.unlink()           # el entorno de prueba ya trae un current
        elif cur.is_dir():
            shutil.rmtree(cur)
        A.enlazar_current(self.e.ruta("/srv/ids/reglas"), "20261226T081500Z")
        self.orq.db.execute("INSERT INTO op (op_id, orden, params_sha256, estado, codigo, mensaje, creado, fin) "
                            "VALUES ('op-1', 'reglas.actualizar', 'x', 'terminada', 'OK', 'reglas 20261226T081500Z', 1, 1766737000)")
        d = self.orq.leer("reglas.estado", {})
        self.assertEqual(d["current"], "20261226T081500Z")
        self.assertEqual(d["firmas"], {"completo": 41000})
        self.assertEqual(d["releases"][0], "20261226T081500Z")
        self.assertEqual(d["ultima"], {"codigo": "OK", "mensaje": "reglas 20261226T081500Z", "fin": 1766737000,
                                       "quien": ""})

    def test_proxima(self):
        # un día a las 02:00 en Ecuador (07:00 UTC): la de las 03:15 es hoy; a las 04:00, mañana
        hoy_2 = 1766732400
        self.assertEqual(self.mod.proxima_reglas("03:15", "America/Guayaquil", hoy_2) - hoy_2, 75 * 60)
        self.assertEqual(self.mod.proxima_reglas("03:15", "America/Guayaquil", hoy_2 + 2 * 3600) - (hoy_2 + 2 * 3600),
                         (24 * 60 - 45) * 60)


class Api(unittest.TestCase):
    def setUp(self):
        self.panel = PanelP()
        self.addCleanup(self.panel.cerrar)
        self.d = self.panel.d
        self.cookies = {}
        self.estado = {"programa": {"activo": True, "hora": "03:15", "zona": "America/Guayaquil",
                                    "margen_min": 10, "proxima": 1766736900},
                       "current": "20261226T081500Z", "firmas": {"completo": 41000},
                       "releases": ["20261226T081500Z", "20261225T081500Z"],
                       "ultima": {"codigo": "OK", "mensaje": "reglas 20261226T081500Z", "fin": 1766737000}}

    def _cookie(self, usuario):
        if usuario not in self.cookies:
            self.cookies[usuario] = self.panel.entrar(usuario)
        return self.cookies[usuario]

    def pedir(self, ruta, metodo="GET", cuerpo=None, usuario="ana"):
        conexion = http.client.HTTPConnection("127.0.0.1", self.panel.puerto, timeout=30)
        conexion.request(metodo, ruta, json.dumps(cuerpo or {}),
                         {"Content-Type": "application/json", "Cookie": self._cookie(usuario)})
        respuesta = conexion.getresponse()
        estado, datos = respuesta.status, json.loads(respuesta.read())
        conexion.close()
        return estado, datos

    def test_estado(self):
        with patch.object(self.d, "reglas_programa_estado", return_value=("OK", self.estado, "ok")):
            estado, datos = self.pedir("/api/v1/ajustes/reglas")
        self.assertEqual(estado, 200)
        self.assertEqual((datos["programa"]["activo"], datos["programa"]["hora"], datos["programa"]["margenMin"]),
                         (True, "03:15", 10))
        self.assertIn("T03:15", datos["programa"]["proxima"])
        self.assertEqual((datos["actual"], datos["firmas"], datos["ultima"]["codigo"]),
                         ("20261226T081500Z", {"completo": 41000}, "OK"))
        with patch.object(self.d, "reglas_programa_estado", return_value=("SIN_SERVICIO", {}, "")):
            self.assertEqual(self.pedir("/api/v1/ajustes/reglas")[0], 503)

    def test_programar(self):
        ruta = "/api/v1/ajustes/reglas/automatica"
        with patch.object(self.d, "reglas_programar", return_value=("OK", self.estado, "ok")) as prog:
            estado, datos = self.pedir(ruta, "PUT", {"activo": True, "hora": "03:15"})
            self.assertEqual((estado, datos["ok"]), (200, True))
            prog.assert_called_once_with(True, "03:15")
            for malo in ({"activo": True, "hora": "3:15"}, {"activo": True, "hora": "25:00"},
                         {"activo": "si", "hora": "03:15"}, {"activo": True}):
                with self.subTest(malo=malo):
                    self.assertEqual(self.pedir(ruta, "PUT", malo)[0], 422)
            self.assertEqual(prog.call_count, 1)
        with patch.object(self.d, "reglas_programar", return_value=("FALLO", {}, "daemon-reload: x")):
            self.assertEqual(self.pedir(ruta, "PUT", {"activo": False, "hora": "03:15"})[0], 503)

    def test_permiso(self):
        with patch.object(self.d, "reglas_programa_estado", return_value=("OK", self.estado, "ok")), \
             patch.object(self.d, "reglas_programar", return_value=("OK", self.estado, "ok")) as prog:
            self.assertEqual(self.pedir("/api/v1/ajustes/reglas", usuario="luis")[0], 403)
            self.assertEqual(self.pedir("/api/v1/ajustes/reglas/automatica", "PUT",
                                        {"activo": False, "hora": "03:15"}, usuario="luis")[0], 403)
            prog.assert_not_called()

    def test_pide_al_orquestador_y_apunta_en_la_bitacora(self):
        class Cliente:
            pedidos = []

            def pedir(self, orden, params, quien="panel", ip="", op_id=None):
                Cliente.pedidos.append((orden, params, quien))
                return {"codigo": "OK", "mensaje": "ok", "datos": {"programa": {"activo": False}}}
        with patch.object(self.d.puntos_web, "cliente", return_value=Cliente()), \
             patch.object(self.d, "bitacora") as bitacora:
            codigo, datos, _m = self.d.reglas_programar(False, "03:15")
        self.assertEqual(codigo, "OK")
        self.assertEqual(Cliente.pedidos[0][:2], ("reglas.programar", {"activo": False, "hora": "03:15"}))
        self.assertTrue(Cliente.pedidos[0][2].startswith("panel:"))
        self.assertEqual(bitacora.call_args[0][0], "REGLAS-PROGRAMA")
        self.assertIn("desactivada", bitacora.call_args[0][1])


if __name__ == "__main__":
    unittest.main()
