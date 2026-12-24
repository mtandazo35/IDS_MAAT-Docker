"""Pruebas de la API de Puntos."""

import importlib
import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from fixtures.panel2._dash_p import PanelP


class Logs(unittest.TestCase):
    def setUp(self):
        self.panel = PanelP()
        self.addCleanup(self.panel.cerrar)
        import api_puntos
        self.api = importlib.reload(api_puntos)
        self.pet = SimpleNamespace(h=object(), params={"pid": "p001"},
                                   q=lambda nombre: "suricata")

    def test_logs_reutiliza_datos_y_bitacora(self):
        respuesta = {"codigo": "OK", "datos": {"lineas": ["línea"]}}
        with patch.object(self.api.puntos_web, "_gestiona", return_value=True), \
             patch.object(self.api.puntos_web.nodos, "existe", return_value=True), \
             patch.object(self.api.puntos_web, "_dash", return_value=object()), \
             patch.object(self.api.puntos_web, "_usuario", return_value="usuario"), \
             patch.object(self.api.puntos_web, "_ip", return_value="192.0.2.1"), \
             patch.object(self.api.puntos_web, "cliente") as cliente, \
             patch.object(self.api.puntos_web, "_bit") as bit:
            cliente.return_value.pedir.return_value = respuesta
            estado, datos = self.api.logs(self.pet)
        self.assertEqual((estado, datos), (200, {"ok": True, "parte": "suricata", "lineas": ["línea"]}))
        cliente.return_value.pedir.assert_called_once_with(
            "punto.logs", {"pid": "p001", "parte": "suricata", "lineas": 200},
            quien="panel:usuario", ip="192.0.2.1")
        self.assertEqual(bit.call_args.kwargs["resultado"], "OK")

    def test_retencion_con_disco_y_sin_estado(self):
        pw = self.api.puntos_web
        punto = {"retencion": {"desde": 1700000000, "bytes": 250, "anticipado": True,
                               "ultimo_anticipado": 1700000100}}
        with patch.object(pw.nodos, "leer_estado", return_value={"disco": {"total": 1000, "libre": 400}}):
            ret = self.api._retencion("p001", punto)
        self.assertEqual((ret["desde"], ret["bytes"], ret["pct_disco"]), (1700000000, 250, 25.0))
        self.assertEqual(ret["ultimo_anticipado"], 1700000100)
        self.assertIsInstance(ret["ultimo_anticipado"], int)        # epoch int, no float
        with patch.object(pw.nodos, "leer_estado", return_value={}), patch.object(pw, "_ficheros_seguros", return_value=[]):
            ret = self.api._retencion("p002", {})
        self.assertEqual((ret["bytes"], ret["disco_total"], ret["disco_libre"], ret["pct_disco"]), (None,) * 4)

    def test_punto_ajeno_no_existe(self):
        with patch.object(self.api.puntos_web, "_gestiona", return_value=True), \
             patch.object(self.api.puntos_web.nodos, "existe", return_value=False):
            with self.assertRaises(self.api.ErrorApi):
                self.api.logs(self.pet)

    def test_prefijos_valida_y_encola(self):
        self.pet.d = object()
        self.pet.cuerpo = {"redes": "192.0.2.0/24"}
        with patch.object(self.api.puntos_web, "_gestiona", return_value=True), \
             patch.object(self.api.puntos_web.nodos, "existe", return_value=True), \
             patch.object(self.api.puntos_web, "_usuario", return_value="usuario"), \
             patch.object(self.api.puntos_web, "_ip", return_value="192.0.2.1"), \
             patch.object(self.api.puntos_web, "encolar_orden", return_value=("aceptada", "op1", "")) as encolar:
            estado, datos = self.api.prefijos(self.pet)
        self.assertEqual((estado, datos), (202, {"ok": True, "op_id": "op1"}))
        self.assertEqual(encolar.call_args.args[2:4],
                         ("punto.ajustar", {"pid": "p001", "redes_abonados": ["192.0.2.0/24"]}))

    def test_retencion_valida_y_encola(self):
        """Días de retención del punto (1-90): van al orquestador como punto.ajustar retencion_dias."""
        self.pet.d = object()
        with patch.object(self.api.puntos_web, "_gestiona", return_value=True), \
             patch.object(self.api.puntos_web.nodos, "existe", return_value=True), \
             patch.object(self.api.puntos_web, "_usuario", return_value="usuario"), \
             patch.object(self.api.puntos_web, "_ip", return_value="192.0.2.1"), \
             patch.object(self.api.puntos_web, "encolar_orden", return_value=("aceptada", "op1", "")) as encolar:
            for dias in (45, "7"):
                self.pet.cuerpo = {"dias": dias}
                self.assertEqual(self.api.retencion(self.pet), (202, {"ok": True, "op_id": "op1"}))
            self.assertEqual(encolar.call_args.args[2:4], ("punto.ajustar", {"pid": "p001", "retencion_dias": 7}))
            encolar.reset_mock()
            for malo in (0, 91, "x", 2.5, True, None):
                self.pet.cuerpo = {"dias": malo}
                with self.assertRaises(self.api.ErrorApi, msg=repr(malo)):
                    self.api.retencion(self.pet)
            encolar.assert_not_called()

    def test_retencion_trae_el_objetivo_del_punto(self):
        pw = self.api.puntos_web
        with patch.object(pw.nodos, "leer_estado", return_value={}):
            ret = self.api._retencion("p001", {"retencion": {"desde": 1700000000, "objetivo_dias": 45}})
            self.assertEqual(ret["objetivo_dias"], 45)
            ret = self.api._retencion("p001", {"retencion": {"desde": 1700000000, "objetivo_dias": 500}})
            self.assertEqual(ret["objetivo_dias"], 30)

    def test_prefijos_invalidos_no_encola(self):
        self.pet.cuerpo = {"redes": "no es una red"}
        with patch.object(self.api.puntos_web, "_gestiona", return_value=True), \
             patch.object(self.api.puntos_web.nodos, "existe", return_value=True), \
             patch.object(self.api.puntos_web, "encolar_orden") as encolar:
            with self.assertRaises(self.api.ErrorApi):
                self.api.prefijos(self.pet)
        encolar.assert_not_called()

    def test_lista_solo_devuelve_puntos_visibles(self):
        p = {"pid": "p001", "nombre": "norte", "estado": "activo", "secreto": "valor-privado"}
        self.pet.d = object()
        with patch.object(self.api.puntos_web, "_gestiona", return_value=True), \
             patch.object(self.api.puntos_web, "datos_lista", return_value=({}, [p])), \
             patch.object(self.api.puntos_web, "_puede", return_value=False), \
             patch.object(self.api.puntos_web, "espejo_pps", return_value=(1, None)), \
             patch.object(self.api.puntos_web, "salud", return_value={}), \
             patch.object(self.api.puntos_web, "situacion_vpn", return_value={}), \
             patch.object(self.api.puntos_web, "retencion", return_value={}), \
             patch.object(self.api.puntos_web, "alertas_24h_html", return_value=("", 2)):
            estado, datos = self.api.lista(self.pet)
        self.assertEqual(estado, 200)
        self.assertEqual([p["id"] for p in datos["puntos"]], ["p001"])
        self.assertNotIn("valor-privado", json.dumps(datos))

    def test_alta_valida_y_registra_orden_real(self):
        self.pet.d = object()
        self.pet.cuerpo = {"nombre": "norte"}
        with patch.object(self.api.puntos_web, "_gestiona", return_value=True), \
             patch.object(self.api.puntos_web, "_usuario", return_value="usuario"), \
             patch.object(self.api.puntos_web, "_ip", return_value="192.0.2.1"), \
             patch.object(self.api.puntos_web, "ops") as ops, \
             patch.object(self.api.puntos_web, "_reservar_op", return_value=None), \
             patch.object(self.api.puntos_web, "cliente") as cliente, \
             patch.object(self.api.puntos_web, "_bit") as bit:
            ops.return_value.obtener.return_value = None
            cliente.return_value.pedir.return_value = {"codigo": "ACEPTADA"}
            estado, datos = self.api.crear(self.pet)
        self.assertEqual(estado, 202)
        self.assertTrue(datos["op_id"])
        self.assertEqual(cliente.return_value.pedir.call_args.args[0], "punto.crear")
        self.assertEqual(cliente.return_value.pedir.call_args.args[1]["nombre"], "norte")
        self.assertEqual(bit.call_args.args[1], "PUNTO-CREAR")

    def test_alta_invalida_no_encola(self):
        self.pet.d = object()
        self.pet.cuerpo = {"nombre": "!"}
        with patch.object(self.api.puntos_web, "_gestiona", return_value=True), \
             patch.object(self.api.puntos_web, "_usuario", return_value="usuario"), \
             patch.object(self.api.puntos_web, "ops") as ops, \
             patch.object(self.api.puntos_web, "cliente") as cliente:
            ops.return_value.obtener.return_value = None
            with self.assertRaises(self.api.ErrorApi):
                self.api.crear(self.pet)
        cliente.assert_not_called()

    def test_ficha_no_publica_secretos(self):
        self.pet.d = object()
        p = {"pid": "p001", "nombre": "norte", "clave": "secreto-vpn"}
        base = {"punto": p, "salud": {}, "espejo": (None, None), "vpn": {}, "directo": False}
        router = {"USER": "ids-api", "PASS": "secreto-api", "CERT_FP": "huella-privada", "TLS": "1"}
        with patch.object(self.api.puntos_web, "_gestiona", return_value=True), \
             patch.object(self.api.puntos_web.nodos, "existe", return_value=True), \
             patch.object(self.api.puntos_web, "datos_ficha", return_value=base), \
             patch.object(self.api.puntos_web, "_router", return_value=router), \
             patch.object(self.api.puntos_web, "_puede", return_value=False), \
             patch.object(self.api.puntos_web, "alertas_24h_html", return_value=("", 0)), \
             patch.object(self.api.puntos_web, "retencion", return_value={}), \
             patch.object(self.api.puntos_web, "cobertura_prefijos", return_value=None):
            estado, datos = self.api.ficha(self.pet)
        self.assertEqual(estado, 200)
        texto = json.dumps(datos)
        for secreto in ("secreto-vpn", "secreto-api", "huella-privada"):
            self.assertNotIn(secreto, texto)
        self.assertEqual(datos["punto"]["api"]["usuario"], "ids-api")

    def test_huella_comparte_datos(self):
        with patch.object(self.api.puntos_web, "_gestiona", return_value=True), \
             patch.object(self.api.puntos_web.nodos, "existe", return_value=True), \
             patch.object(self.api.puntos_web, "datos_huella", return_value=("huella", {}, {}, "", "")):
            self.assertEqual(self.api.huella(self.pet), (200, {"ok": True, "texto": "huella"}))

    def test_baja_exige_nombre_y_devuelve_trabajo(self):
        self.pet.d = object()
        self.pet.cuerpo = {"confirmar": "norte", "limpiar_router": True}
        with patch.object(self.api.puntos_web, "_gestiona", return_value=True), \
             patch.object(self.api.puntos_web.nodos, "existe", return_value=True), \
             patch.object(self.api.puntos_web.nodos, "punto", return_value={"nombre": "norte"}), \
             patch.object(self.api.puntos_web, "datos_baja_en_trabajo", return_value=(
                 200, {"trabajo": "op1", "orden": "panel.baja", "nota": ""})) as baja:
            estado, datos = self.api.borrar(self.pet)
        self.assertEqual((estado, datos["op_id"]), (202, "op1"))
        self.assertEqual(baja.call_args.args[1:4], ("p001", "norte", True))

    def test_baja_rechaza_confirmacion_y_registra(self):
        self.pet.d = object()
        self.pet.cuerpo = {"confirmar": "otro", "limpiar_router": False}
        with patch.object(self.api.puntos_web, "_gestiona", return_value=True), \
             patch.object(self.api.puntos_web.nodos, "existe", return_value=True), \
             patch.object(self.api.puntos_web.nodos, "punto", return_value={"nombre": "norte"}), \
             patch.object(self.api.puntos_web, "_bit") as bit, \
             patch.object(self.api.puntos_web, "datos_baja_en_trabajo") as baja:
            with self.assertRaises(self.api.ErrorApi):
                self.api.borrar(self.pet)
        baja.assert_not_called()
        self.assertEqual(bit.call_args.kwargs["resultado"], "nombre-no-coincide")

    def test_servicio_y_regeneracion_encolan(self):
        self.pet.d = object()
        self.pet.cuerpo = {}
        with patch.object(self.api.puntos_web, "_gestiona", return_value=True), \
             patch.object(self.api.puntos_web.nodos, "existe", return_value=True), \
             patch.object(self.api.puntos_web, "_usuario", return_value="usuario"), \
             patch.object(self.api.puntos_web, "_ip", return_value="192.0.2.1"), \
             patch.object(self.api.puntos_web, "encolar_orden", return_value=("aceptada", "op1", "")) as cola:
            for accion in ("arrancar", "parar", "reiniciar"):
                self.pet.ruta = "/api/v1/puntos/p001/" + accion
                self.assertEqual(self.api.servicio(self.pet)[0], 202)
                self.assertEqual(cola.call_args.args[2], "punto." + accion)
            self.assertEqual(self.api.regenerar(self.pet)[0], 202)
            self.assertEqual(cola.call_args.args[2], "punto.vpn.regenerar")

    def test_confirmar_huella_usa_accion_antigua(self):
        self.pet.cuerpo = {"accion": "confirmar", "huella": "ab" * 32}
        d = SimpleNamespace(cargar_routers=lambda: [{"id": "p001"}])
        with patch.object(self.api.puntos_web, "_gestiona", return_value=True), \
             patch.object(self.api.puntos_web.nodos, "existe", return_value=True), \
             patch.object(self.api.puntos_web.nodos, "punto", return_value={}), \
             patch.object(self.api.puntos_web, "_dash", return_value=d), \
             patch.object(self.api.puntos_web, "_usuario", return_value="usuario"), \
             patch.object(self.api.puntos_web, "confirmar_huella", return_value=("Confirmada", 200, True, "")) as confirmar:
            self.assertEqual(self.api.api(self.pet), (200, {"ok": True, "mensaje": "Confirmada"}))
        confirmar.assert_called_once_with(d, "p001", "ab" * 32)

    def test_desbanear_usa_orden_y_bitacora(self):
        self.pet.cuerpo = {"ip": "192.0.2.1"}
        d = object()
        with patch.object(self.api.puntos_web, "_gestiona", return_value=True), \
             patch.object(self.api.puntos_web.nodos, "existe", return_value=True), \
             patch.object(self.api.puntos_web, "_dash", return_value=d), \
             patch.object(self.api.puntos_web, "_usuario", return_value="usuario"), \
             patch.object(self.api.puntos_web, "_ip", return_value="192.0.2.2"), \
             patch.object(self.api.puntos_web, "cliente") as cliente, \
             patch.object(self.api.puntos_web, "_bit") as bit:
            cliente.return_value.pedir.return_value = {"codigo": "OK", "datos": {"desbaneada": True}}
            self.assertEqual(self.api.desbanear(self.pet)[0], 200)
        self.assertEqual(cliente.return_value.pedir.call_args.args[0], "vpn.desbanear")
        self.assertEqual(bit.call_args.args[1], "PUNTO-VPN-DESBANEAR")

    def test_telegram_y_atacantes_reutilizan_acciones(self):
        with patch.object(self.api.puntos_web, "_gestiona", return_value=True), \
             patch.object(self.api.puntos_web.nodos, "existe", return_value=True), \
             patch.object(self.api.puntos_web, "accion_telegram", return_value=("Guardado", 200, True, "")) as tg, \
             patch.object(self.api.puntos_web, "accion_atacantes", return_value=("Apagado", 200, True, "")) as atac:
            self.pet.cuerpo = {"accion": "guardar", "chat": "@canal"}
            self.assertEqual(self.api.telegram(self.pet)[0], 200)
            self.pet.cuerpo = {"modo": ""}
            self.assertEqual(self.api.atacantes(self.pet)[0], 200)
        self.assertTrue(tg.call_args.kwargs["datos"])
        self.assertTrue(atac.call_args.kwargs["datos"])

    def test_guardar_telegram_registra_la_accion(self):
        self.pet.cuerpo = {"accion": "guardar", "chat": "@canal"}
        d = SimpleNamespace(chat_valido=lambda chat: True, guardar_telegram_punto=lambda pid, chat: None)
        with patch.object(self.api.puntos_web, "_gestiona", return_value=True), \
             patch.object(self.api.puntos_web.nodos, "existe", return_value=True), \
             patch.object(self.api.puntos_web, "_dash", return_value=d), \
             patch.object(self.api.puntos_web, "_usuario", return_value="usuario"), \
             patch.object(self.api.puntos_web, "_bit") as bit:
            self.assertEqual(self.api.telegram(self.pet)[0], 200)
        self.assertEqual(bit.call_args.args[1], "PUNTO-TELEGRAM")
        self.assertEqual(bit.call_args.kwargs["objetivo"], "@canal")

    def test_apagar_atacantes_registra_la_accion(self):
        self.pet.cuerpo = {"accion": "guardar", "modo": ""}
        d = SimpleNamespace(atacantes_enviar=lambda *args, **kw: None,
                            atacantes_modo=lambda pid: "",
                            guardar_atacantes_modo=lambda pid, modo, usuario: None)
        with patch.object(self.api.puntos_web, "_gestiona", return_value=True), \
             patch.object(self.api.puntos_web.nodos, "existe", return_value=True), \
             patch.object(self.api.puntos_web, "_dash", return_value=d), \
             patch.object(self.api.puntos_web, "_usuario", return_value="usuario"), \
             patch.object(self.api.puntos_web, "_bit") as bit:
            self.assertEqual(self.api.atacantes(self.pet)[0], 200)
        self.assertEqual(bit.call_args.args[1], "PUNTO-ATACANTES")
        self.assertEqual(bit.call_args.kwargs["resultado"], "apagado")

    def test_rutas_declaran_permisos(self):
        rutas = {(r.metodo, r.patron): r.permiso for r in self.api.RUTAS}
        for metodo, sufijo, permiso in (
            ("GET", "", "puntos.ver"), ("POST", "", "puntos.crear"),
            ("GET", "/{pid}", "puntos.ver"), ("DELETE", "/{pid}", "puntos.borrar"),
            ("GET", "/{pid}/logs", "puntos.logs"), ("GET", "/{pid}/huella", "puntos.api"),
            ("POST", "/{pid}/regenerar", "puntos.vpn_regenerar"),
            ("POST", "/{pid}/arrancar", "puntos.arrancar"),
            ("POST", "/{pid}/parar", "puntos.arrancar"),
            ("POST", "/{pid}/reiniciar", "puntos.arrancar"),
            ("PUT", "/{pid}/prefijos", "puntos.prefijos"),
            ("PUT", "/{pid}/retencion", "puntos.prefijos"),
            ("POST", "/{pid}/api", "puntos.api"),
            ("POST", "/{pid}/desbanear", "puntos.desbanear"),
            ("PUT", "/{pid}/telegram", "puntos.telegram"),
            ("PUT", "/{pid}/atacantes", "puntos.atacantes"),
        ):
            self.assertEqual(rutas[(metodo, "/api/v1/puntos" + sufijo)], permiso)

    def test_lista_trae_el_disco_del_ids(self):
        """GET /api/v1/puntos trae arriba el disco de /srv/ids del orquestador (o null)."""
        admin = self.panel.entrar("ana")
        r = json.loads(self.panel.pedir("GET", "/api/v1/puntos", cookie=admin).texto)
        self.assertIsNone(r["disco"])                               # estado sin «disco»
        ruta = self.panel.tmp.name + "/run/estado.json"
        with open(ruta, encoding="utf-8") as f:
            est = json.load(f)
        est["disco"] = {"srv_ids_libre_pct": 40.0, "total": 200, "usado": 120, "libre": 80}
        with open(ruta, "w", encoding="utf-8") as f:
            json.dump(est, f)
        import os
        os.utime(ruta, (est["ts"] + 5, est["ts"] + 5))
        r = json.loads(self.panel.pedir("GET", "/api/v1/puntos", cookie=admin).texto)
        self.assertEqual(r["disco"], {"total": 200, "usado": 120, "libre": 80, "srv_ids_libre_pct": 40.0})

    def test_http_sesion_permiso_y_punto_inexistente(self):
        sin_sesion = self.panel.pedir("GET", "/api/v1/puntos")
        self.assertEqual(sin_sesion.status, 401)
        lectura = self.panel.entrar("luis")
        prohibido = self.panel.pedir("GET", "/api/v1/puntos", cookie=lectura)
        self.assertEqual(prohibido.status, 403)
        admin = self.panel.entrar("ana")
        inexistente = self.panel.pedir("GET", "/api/v1/puntos/p999", cookie=admin)
        self.assertEqual(inexistente.status, 404)
        self.assertEqual(json.loads(inexistente.texto)["codigo"], "NO_EXISTE")

    def test_api_admite_acciones_del_contrato(self):
        with patch.object(self.api.puntos_web, "_gestiona", return_value=True), \
             patch.object(self.api.puntos_web.nodos, "existe", return_value=True), \
             patch.object(self.api.puntos_web, "accion_api", return_value=("Hecho", 200, True, "")) as accion:
            for enviada, esperada in (("guardar", "guardar"), ("probar", "probar"),
                                      ("confirmar", "confirmar_huella"), ("olvidar", "olvidar_huella")):
                self.pet.cuerpo = {"accion": enviada}
                self.assertEqual(self.api.api(self.pet)[0], 200)
                self.assertEqual(accion.call_args.args[2]["accion"], esperada)

    def test_comandos_con_recomendaciones_y_avisos(self):
        pw = self.api.puntos_web
        cabecera = ("# Punto p001: VPN al puerto 1195/tcp\n# que sigue en la línea de abajo\n#\n"
                    "# AVISO: el certificado del servidor cambió\n# Comprueba el reloj del router")
        self.assertEqual(pw.recomendaciones(cabecera),
                         ["Punto p001: VPN al puerto 1195/tcp que sigue en la línea de abajo",
                          "Comprueba el reloj del router"])
        self.assertEqual(pw.avisos_lineas(cabecera + "\n# AVISO:"), ["el certificado del servidor cambió"])
        self.assertIn("Recomendaciones antes de pegar", pw.recomendaciones_html(cabecera))
        self.assertEqual(pw.recomendaciones_html(""), "")
        partes = {"cabecera": cabecera, "v7": "/interface ovpn-client", "v6": "/interface ovpn-client"}
        with patch.object(pw, "_gestiona", return_value=True), \
             patch.object(pw.nodos, "existe", return_value=True), \
             patch.object(pw.nodos, "punto", return_value={"pid": "p001", "ros_version": "7"}), \
             patch.object(pw, "_puede", return_value=True), \
             patch.object(pw, "datos_comandos", return_value=({}, ["x"], "texto user=ids-p001", "clave")), \
             patch.object(pw._orq, "partir_comandos", return_value=partes):
            self.pet.d = object()
            estado, datos = self.api.comandos(self.pet)
        self.assertEqual(estado, 200)
        self.assertEqual(len(datos["recomendaciones"]), 2)
        self.assertEqual(datos["avisos"], ["el certificado del servidor cambió"])

    def test_ficha_origen_de_la_vpn_y_huella_automatica(self):
        pw = self.api.puntos_web
        p = {"pid": "p001", "nombre": "norte", "origen_ip": "",
             "vpn_cliente": {"conectado": True, "ip_real": "198.51.100.20"}}
        base = {"punto": p, "salud": {}, "espejo": (None, None), "vpn": {}, "directo": False}
        router = {"USER": "ids-api", "PASS": "x", "CERT_FP": "ab" * 32, "TLS": "1"}
        self.pet.d = SimpleNamespace(huella_estado=lambda r: "automatica", huella_fijada=lambda r: "ab" * 32)
        with patch.object(pw, "_gestiona", return_value=True), \
             patch.object(pw.nodos, "existe", return_value=True), \
             patch.object(pw, "datos_ficha", return_value=base), \
             patch.object(pw, "_router", return_value=router), \
             patch.object(pw, "_puede", side_effect=lambda h, permiso: permiso == "puntos.api"), \
             patch.object(pw, "_es_admin", return_value=True), \
             patch.object(pw, "alertas_24h_html", return_value=("", 0)), \
             patch.object(pw, "retencion", return_value={}), \
             patch.object(pw, "cobertura_prefijos", return_value=None):
            _, datos = self.api.ficha(self.pet)
        vpn, api = datos["punto"]["vpn"], datos["punto"]["api"]
        self.assertEqual(vpn["origen"], {"fijo": None,
                                         "orden": "ids-orq punto ajustar p001 --origen-ip 198.51.100.20"})
        self.assertEqual((api["huella"]["estado"], api["huella"]["fijada"]), ("automatica", "ab" * 32))
        self.assertIsNone(api["huella"]["quien"])
        # a quien no es administrador no se le da la orden de consola
        self.assertIsNone(pw.datos_origen("p001", p, admin=False)["orden"])
        self.assertEqual(pw.datos_origen("p001", {"origen_ip": "198.51.100.20"})["fijo"], "198.51.100.20")


class FinDeOperacion(unittest.TestCase):
    def setUp(self):
        self.panel = PanelP()
        self.addCleanup(self.panel.cerrar)
        import puntos_web
        self.pw = puntos_web

    def test_fallida_da_los_ultimos_logs(self):
        vm = {"ok": False, "orden": "punto.crear", "log_tail": ["vpn: error", "suricata: parado"]}
        self.assertEqual(self.pw.datos_fin(vm), {"logs": ["vpn: error", "suricata: parado"]})

    def test_la_clave_no_llego(self):
        vm = {"ok": True, "orden": "punto.vpn.regenerar", "pid": "p001", "entrega_clave": "no_llego",
              "resultado": {}}
        with patch.object(self.pw, "es_directo", return_value=False), \
             patch.object(self.pw.nodos, "pid_valido", return_value=True), \
             patch.object(self.pw.nodos, "punto", return_value={}):
            self.assertEqual(self.pw.datos_fin(vm), {"clave_no_llego": True})

    def test_regenerar_entrega_clave_orden_y_comandos(self):
        vm = {"ok": True, "orden": "punto.vpn.regenerar", "pid": "p001", "clave_guardada": True,
              "mensaje": "Clave regenerada", "resultado": {"usuario": "ids-p001", "clave": "Clave-De-Prueba1",
                                                           "comandos": "texto sin bloques"}}
        with patch.object(self.pw, "es_directo", return_value=False), \
             patch.object(self.pw.nodos, "pid_valido", return_value=True), \
             patch.object(self.pw.nodos, "punto", return_value={}):
            cred = self.pw.datos_fin(vm)["credenciales"]
        self.assertEqual((cred["usuario"], cred["clave"], cred["clave_guardada"]),
                         ("ids-p001", "Clave-De-Prueba1", True))
        self.assertEqual(cred["orden_set"], self.pw.orden_set_clave("Clave-De-Prueba1"))
        self.assertFalse(cred["certificado_renovado"])
        self.assertEqual(cred["comandos"], "texto sin bloques")
        # el alta no lleva la orden de cambiar la clave
        vm["orden"] = "punto.crear"
        with patch.object(self.pw, "es_directo", return_value=False), \
             patch.object(self.pw.nodos, "pid_valido", return_value=True), \
             patch.object(self.pw.nodos, "punto", return_value={}):
            self.assertNotIn("orden_set", self.pw.datos_fin(vm)["credenciales"])
        self.assertEqual(self.pw.datos_fin({"ok": True, "panel": True}), {})
