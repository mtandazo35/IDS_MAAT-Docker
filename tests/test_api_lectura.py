"""Pruebas de las rutas de lectura con dependencias controladas."""

import glob
import json
import os
import sys
import tempfile
import unittest
from datetime import timezone
from types import SimpleNamespace
from unittest.mock import Mock, patch

LIB = os.path.join(os.path.dirname(os.path.dirname(__file__)), "images", "panel", "rootfs",
                   "usr", "local", "lib", "ids-panel")
if LIB not in sys.path:
    sys.path.insert(0, LIB)

import api_lectura
from api_v1 import ErrorApi
from test_hrep_nodos import Entorno, alerta
from test_eventos_busqueda import Base as EntornoEventos, T0, alerta as alerta_evento
from fixtures.panel2._dash_p import PanelP


class Lectura(unittest.TestCase):
    @staticmethod
    def pet(d, query=None, cuerpo=None):
        valores = query or {}
        return SimpleNamespace(d=d, query=valores, cuerpo=cuerpo or {}, nodo="p001",
                               q=lambda nombre, defecto=None: valores.get(nombre, [defecto])[0])

    def test_ventana_valida_y_delega(self):
        d = SimpleNamespace(VENTANAS=[(30, "30 min"), (60, "1 hora")], accion_ventana=Mock())
        pet = SimpleNamespace(d=d, cuerpo={"min": 30})
        self.assertEqual(api_lectura.ventana(pet), (200, {"ok": True}))
        d.accion_ventana.assert_called_once_with(30, None)

    def test_ventana_genera_primero_el_punto_que_se_mira(self):
        """Tipo: mejora (el user, 2026-12-24). El cuerpo puede decir qué se está mirando; si es un
        punto suyo (o «Todos» y lo puede ver) se pasa como «primero»; si no, se ignora."""
        nodos = SimpleNamespace(TODOS="_todos", todos_visible=Mock(return_value=True))
        d = SimpleNamespace(VENTANAS=[(60, "1 hora")], accion_ventana=Mock(), nodos=nodos,
                            pids_activos=Mock(return_value=["p001", "p003"]))
        for pedido, esperado in (("p003", "p003"), ("_todos", "_todos"), ("p999", None),
                                 ("../p001", None), (7, None)):
            d.accion_ventana.reset_mock()
            api_lectura.ventana(SimpleNamespace(d=d, cuerpo={"min": 60, "nodo": pedido}))
            d.accion_ventana.assert_called_once_with(60, esperado)
        nodos.todos_visible.return_value = False
        d.accion_ventana.reset_mock()
        api_lectura.ventana(SimpleNamespace(d=d, cuerpo={"min": 60, "nodo": "_todos"}))
        d.accion_ventana.assert_called_once_with(60, None)

    def test_ventana_invalida_no_ejecuta(self):
        d = SimpleNamespace(VENTANAS=[(30, "30 min")], accion_ventana=Mock())
        with self.assertRaises(ErrorApi):
            api_lectura.ventana(SimpleNamespace(d=d, cuerpo={"min": 31}))
        d.accion_ventana.assert_not_called()

    def test_estado_reutiliza_logica(self):
        d = SimpleNamespace(estado_ventana=Mock(return_value={"v": "v1", "pendiente": False}))
        self.assertEqual(api_lectura.estado(SimpleNamespace(d=d)),
                         (200, {"ok": True, "v": "v1", "pendiente": False}))

    def test_regenerar_delega(self):
        d = SimpleNamespace(accion_conducta_regenerar=Mock())
        self.assertEqual(api_lectura.conducta_regenerar(SimpleNamespace(d=d)), (200, {"ok": True}))
        d.accion_conducta_regenerar.assert_called_once_with()

    def test_pdf_sin_dependencia(self):
        with self.assertRaises(ErrorApi):
            api_lectura.informe_pdf(SimpleNamespace(d=SimpleNamespace(informe_pdf=None)))

    def test_csv_y_pdf_reutilizan_los_generadores(self):
        nodos = SimpleNamespace(nodo_actual=lambda: "p001", es_todos=lambda: False)
        pdf = Mock(return_value=b"%PDF-prueba")
        d = SimpleNamespace(nodos=nodos, cargar_conducta=lambda: {"filas": []},
                            conducta_csv=Mock(return_value=b"ip\n"), informe_pdf=SimpleNamespace(tipo_valido=lambda t: t or "ejecutivo", segun=pdf,
                                                                        nombre_archivo=lambda *a: "informe.pdf"),
                            informe_datos=Mock(return_value={"dias": 7}), CTX=SimpleNamespace(user="operador"),
                            CONDUCTA_DIAS=3, INFORME_DIAS=(1, 3, 7, 30))
        csv = api_lectura.conducta_csv(self.pet(d))
        self.assertEqual((csv.estado, csv.datos, csv.tipo), (200, b"ip\n", "text/csv; charset=utf-8"))
        informe = api_lectura.informe_pdf(self.pet(d, {"dias": ["7"]}))
        self.assertEqual((informe.estado, informe.datos, informe.tipo), (200, b"%PDF-prueba", "application/pdf"))
        d.informe_datos.assert_called_once_with(7, "operador")
        pdf.assert_called_once_with("ejecutivo", {"dias": 7})

    def test_reporte_pendiente_y_datos(self):
        with tempfile.TemporaryDirectory() as directorio:
            ruta = os.path.join(directorio, "report-20260101-1200.html")
            d = SimpleNamespace(newest_report=lambda: ruta, version_resumen=lambda: ("v1", 1),
                                estado_ventana=lambda: {"pendiente": False}, ventana_actual=lambda: 60)
            pet = self.pet(d)
            for funcion in (api_lectura.resumen, api_lectura.top, api_lectura.detalle):
                self.assertEqual(funcion(pet), (200, {"ok": True, "pendiente": True}))
            datos = {"generado": "2026-01-01T12:00:00-05:00", "ventana_min": 60,
                     "punto": "p001", "nombre": "Punto A", "cobertura": "última hora",
                     "resumen": {"alertas": 3}, "top": [{"ip": "192.0.2.1"}],
                     "detalle": [{"destino": "192.0.2.2"}], "top_destinos": [], "dominios": [],
                     "entrantes": [], "resolutores": []}
            with open(ruta[:-5] + ".json", "w", encoding="utf-8") as archivo:
                json.dump(datos, archivo)
            self.assertEqual(api_lectura.resumen(pet)[1]["resumen"], datos["resumen"])
            self.assertEqual(api_lectura.resumen(pet)[1]["version"], "v1")
            self.assertEqual(api_lectura.top(pet)[1]["filas"], datos["top"])
            self.assertEqual(api_lectura.detalle(pet)[1]["filas"], datos["detalle"])

    def test_duenos_delega_la_restriccion_de_ips(self):
        consulta = Mock(return_value={"192.0.2.1": {"org": "Ejemplo"}})
        pet = self.pet(SimpleNamespace(datos_duenos=consulta), {"ip": ["192.0.2.1", "192.0.2.2"]})
        self.assertEqual(api_lectura.duenos(pet)[1]["duenos"], {"192.0.2.1": {"org": "Ejemplo"}})
        consulta.assert_called_once_with(["192.0.2.1", "192.0.2.2"])

    def test_conducta_paginacion_e_historico(self):
        datos = {"pendiente": False, "reporte": {"dias": 3, "filas": [1, 2]}, "q": "x",
                 "trozo": [2], "orden": ["otros"], "total_n": 2, "pag": 2,
                 "paginas": 2, "por": 1, "porcat": {"otros": [1, 2]},
                 "alertas": 3, "graves": 0, "firmas_ruidosas": [], "actividad": []}
        d = SimpleNamespace(datos_conducta=Mock(return_value=datos), victimas_phishing_visibles=Mock(return_value=[]),
                            datos_historico=Mock(return_value={"total": 4}),
                            atacantes_router_contexto=Mock(return_value=("p001", [], {}, {})),
                            atacante_en_router=Mock(return_value=None),
                            cargar_feeds_meta=Mock(return_value={}), atacantes_modo=Mock(return_value=""),
                            datos_feed_ip=Mock(), BL_LISTA="suricata-atacantes", BL_MIN_ALERTAS=20,
                            BL_MIN_DESTINOS=3)
        pet = self.pet(d, {"q": ["x"], "p": ["2"], "n": ["10"], "d": ["90"]})
        self.assertEqual(api_lectura.conducta(pet)[1]["filas"], [2])
        self.assertNotIn("filas", api_lectura.conducta(pet)[1]["reporte"])
        d.datos_conducta.assert_called_with("x", 2, "10")
        self.assertEqual(api_lectura.historico(pet)[1]["total"], 4)
        d.datos_historico.assert_called_once_with(90)

    def test_historico_en_el_router_y_explicacion_de_feeds(self):
        panel = PanelP()
        self.addCleanup(panel.cerrar)
        d = panel.d
        activos = ["p001"]
        enviados = {"p001|198.51.100.7": {"ts": 100, "hasta": 200}}
        va = {"p001": {"198.51.100.7", "198.51.100.8"}}
        # la misma decisión que la columna de la página vieja
        self.assertIsNone(d.atacante_en_router("198.51.100.7", [], {}, {}))
        self.assertEqual(d.atacante_en_router("198.51.100.9", activos, enviados, va), {"estado": "no_va"})
        self.assertEqual(d.atacante_en_router("198.51.100.8", activos, enviados, va), {"estado": "pendiente"})
        self.assertEqual(d.atacante_en_router("198.51.100.7", activos, enviados, va),
                         {"estado": "en_router", "en": 1, "va": 1, "ts": 100, "hasta": 200})
        feed = d.datos_feed_ip("cins", {"cins": {"count": 5, "fetched_valid": 50}})
        self.assertEqual((feed["nombre"], feed["ips"], feed["bajada"], feed["contexto"]),
                         ("CINS Army", 5, 50, False))
        atacantes = [{"ip": "198.51.100.7", "pais": "XX", "fuente": "cins", "fuentes": ["cins"],
                      "alertas": 30, "destinos": 4}]
        with patch.object(d, "datos_historico", return_value={"total": 1, "atacantes": atacantes}), \
             patch.object(d, "atacantes_router_contexto", return_value=("p001", activos, enviados, va)), \
             patch.object(d, "atacantes_modo", return_value="auto"), \
             patch.object(d, "cargar_feeds_meta", return_value={"sources": {"cins": {"count": 5}}}):
            _, respuesta = api_lectura.historico(self.pet(d, {"d": ["7"]}))
        self.assertEqual(respuesta["atacantes"][0]["en_router"]["estado"], "en_router")
        self.assertEqual(respuesta["atacantes"][0]["puntos"], [])     # sin entrantes.json: vacío, no un error
        self.assertEqual((respuesta["cortar"]["activos"], respuesta["cortar"]["auto"]), (1, 1))
        self.assertEqual([f["id"] for f in respuesta["cortar"]["feeds"]], ["cins"])
        self.assertEqual(respuesta["cortar"]["feeds"][0]["ips"], 5)

    def test_a_que_puntos_ataco_cada_ip(self):
        """Solo los puntos que se miran, el más atacado primero."""
        import contextlib
        datos = {"p001": {"198.51.100.7": {"alertas": 2}},
                 "p003": {"198.51.100.7": {"alertas": 9}, "198.51.100.8": {"alertas": 1}}}
        actual = []

        @contextlib.contextmanager
        def contexto(pid):
            actual.append(pid)
            yield
            actual.pop()
        d = SimpleNamespace(cargar_entrantes=lambda: datos[actual[-1]],
                            nodos=SimpleNamespace(pids=lambda: ["p001", "p003"], contexto=contexto,
                                                  es_todos=lambda n: n == "_todos"))
        todos = api_lectura.puntos_atacados(d, "_todos")
        self.assertEqual([p["pid"] for p in todos["198.51.100.7"]], ["p003", "p001"])
        self.assertEqual(todos["198.51.100.8"], [{"pid": "p003", "alertas": 1}])
        self.assertEqual(api_lectura.puntos_atacados(d, "p001"), {"198.51.100.7": [{"pid": "p001", "alertas": 2}]})

    def test_registro_cursor_y_filtros(self):
        filas = [{"tipo": "accesos", "origen": "accesos", "que": str(i)} for i in range(51)]
        filas.append({"tipo": "accesos", "origen": "auditoria", "que": "acción"})
        d = SimpleNamespace(registro_eventos=lambda con_origen: filas, TZ_EC=timezone.utc)
        primera = api_lectura.registro(self.pet(d, {"tipo": ["accesos"]}))[1]
        self.assertEqual(len(primera["filas"]), 50)
        segunda = api_lectura.registro(self.pet(d, {"tipo": ["accesos"],
                                                    "cursor": [primera["siguiente"]]}))[1]
        self.assertEqual([f["que"] for f in segunda["filas"]], ["50"])
        self.assertIsNone(segunda["siguiente"])
        self.assertEqual(len(api_lectura.registro(self.pet(d, {"tipo": ["auditoria"]}))[1]["filas"]), 1)
        with self.assertRaises(ErrorApi):
            api_lectura.registro(self.pet(d, {"cursor": ["inválido"]}))

    def test_permisos_de_las_rutas(self):
        permisos = {(r.metodo, r.patron): r.permiso for r in api_lectura.RUTAS}
        self.assertEqual(permisos[("GET", "/api/v1/resumen")], "resumen.ver")
        self.assertEqual(permisos[("GET", "/api/v1/eventos")], "resumen.eventos")
        self.assertEqual(permisos[("PUT", "/api/v1/resumen/ventana")], "ajustes.ventana")
        self.assertEqual(permisos[("POST", "/api/v1/conducta/regenerar")], "resumen.conducta_generar")
        self.assertEqual(permisos[("GET", "/api/v1/registro")], "ajustes.bitacora")


class ReporteJson(Entorno):
    PUNTOS = {"p001": {"nombre": "Punto A", "redes": ["192.0.2.0/24"]}}

    def test_json_refleja_los_datos_del_html(self):
        self.eventos("p001", "eve.json", [alerta("192.0.2.5", "198.51.100.9")])
        self.ok("60", "--nodo", "p001")
        html = self.html("p001")
        ruta = glob.glob(os.path.join(self.panel, "nodos", "p001", "report-*.json"))
        self.assertEqual(len(ruta), 1)
        with open(ruta[0], encoding="utf-8") as archivo:
            datos = json.load(archivo)
        self.assertEqual(datos["ventana_min"], 60)
        self.assertEqual(datos["resumen"]["alertas"], 1)
        self.assertIn("1 alertas graves", html)
        self.assertIn("192.0.2.5", html)
        self.assertEqual(datos["top"][0]["ip"], "192.0.2.5")
        self.assertEqual(datos["detalle"][0]["destino"], "198.51.100.9")
        self.assertIn("198.51.100.9", html)
        self.assertIn("paises", datos["resumen"]["mapa"])
        self.assertIn('<section class="card">\n    <h2>Detalle:', html)

    def test_poda_el_json_al_podar_el_html(self):
        carpeta = os.path.join(self.panel, "nodos", "p001")
        os.makedirs(carpeta, exist_ok=True)
        for extension in ("html", "json"):
            ruta = os.path.join(carpeta, "report-20000101-0000." + extension)
            with open(ruta, "w", encoding="utf-8") as archivo:
                archivo.write("antiguo")
            os.utime(ruta, (1, 1))
        self.ok("60", "--nodo", "p001")
        self.assertEqual(len(glob.glob(os.path.join(carpeta, "report-*.html"))), 1)
        self.assertEqual(len(glob.glob(os.path.join(carpeta, "report-*.json"))), 1)
        self.assertFalse(glob.glob(os.path.join(carpeta, "report-*.tmp")))


class LogicaPagina(unittest.TestCase):
    def setUp(self):
        self.panel = PanelP()
        self.addCleanup(self.panel.cerrar)
        self.d = self.panel.d

    def test_estado_http_exige_sesion_y_usa_el_estado_anterior(self):
        self.assertEqual(self.panel.pedir("GET", "/api/v1/resumen/estado").status, 401)
        cookie = self.panel.entrar("ana")
        datos = {"elegida": 60, "generada": 60, "pendiente": False, "listos": 1, "total": 1, "v": "v1"}
        with patch.object(self.d, "estado_ventana", return_value=datos):
            respuesta = self.panel.pedir("GET", "/api/v1/resumen/estado", cookie=cookie)
        self.assertEqual(respuesta.status, 200)
        self.assertEqual(json.loads(respuesta.texto), {"ok": True, **datos})

    def test_ventana_comparte_bitacora_con_la_pagina(self):
        d = self.d
        with patch.object(d, "ventana_actual", return_value=60), patch.object(d, "set_ventana") as guardar, \
             patch.object(d, "bitacora") as bitacora, patch.object(d, "_DESPERTAR") as despertar, \
             patch.object(d, "FORCE_REGEN", False):
            api_lectura.ventana(Lectura.pet(d, cuerpo={"min": 30}))
            guardar.assert_called_once_with(30)
            bitacora.assert_called_once_with("CONFIG-VENTANA", "60 -> 30 min (OJO: 30 min deja casi ciego al detector)")
            despertar.set.assert_called_once_with()
            self.assertTrue(d.FORCE_REGEN)

    def test_conducta_real_filtra_y_corta_por_categoria(self):
        d = self.d
        filas = [{"ip": "192.0.2.%d" % i, "alertas": i, "firmas": [["firma", 1]]}
                 for i in range(1, 13)]
        with patch.object(d, "cargar_conducta", return_value={"dias": 3, "filas": filas}), \
             patch.object(d, "conducta_categoria", return_value="otros"):
            resultado = api_lectura.conducta(Lectura.pet(d, {"q": ["192.0.2."], "p": ["2"], "n": ["10"]}))[1]
        self.assertEqual(resultado["total"], 12)
        self.assertEqual(len(resultado["filas"]), 2)
        self.assertEqual(resultado["alertas"], sum(range(1, 13)))

    def test_conducta_devuelve_victimas_del_alcance_visible(self):
        d = self.d
        datos = {"p001": [{"pid": "p001", "ip": "192.0.2.1", "ultima": 10}],
                 "p002": [{"pid": "p002", "ip": "192.0.2.2", "ultima": 20}]}
        with patch.object(d.nodos, "hay_nodo", return_value=True), \
             patch.object(d.nodos, "nodo_actual", return_value=d.nodos.TODOS), \
             patch.object(d.nodos, "pids", return_value=["p001"]), \
             patch.object(d, "_cargar_cuarentena", side_effect=lambda p: {"victimas_phishing": datos[p]}), \
             patch.object(d, "datos_conducta", return_value={"pendiente": True}):
            respuesta = api_lectura.conducta(Lectura.pet(d))[1]
        self.assertEqual([v["ip"] for v in respuesta["victimas_phishing"]], ["192.0.2.1"])

    def test_duenos_no_consulta_ips_fuera_de_las_tablas(self):
        d = self.d
        resolver = Mock(return_value={})
        with patch.object(d, "partes_top", return_value=("", "<span data-dueno='192.0.2.1'>")), \
             patch.object(d, "blocklist_borde", return_value=[{"ip": "192.0.2.2"}]), \
             patch.object(d.duenos, "resolver", resolver):
            d.datos_duenos(["192.0.2.1", "192.0.2.2", "192.0.2.3"])
        resolver.assert_called_once_with(["192.0.2.1", "192.0.2.2"], espera=d.DUENOS_ESPERA)

    def test_registro_distingue_fuente_y_tipo(self):
        d = self.d
        acceso = [("2026-01-01 12:00:00", "192.0.2.1", "operador", "FAIL")]
        auditoria = ["2026-01-01 12:01:00\toperador\t192.0.2.1\tSIN-PERMISO\tprueba"]
        with patch.object(d, "accesos_recientes", return_value=acceso), \
             patch.object(d, "_cola_lineas", return_value=auditoria):
            salida = api_lectura.registro(Lectura.pet(d, {"tipo": ["auditoria"]}))[1]
        self.assertEqual(len(salida["filas"]), 1)
        self.assertEqual(salida["filas"][0]["tipo"], "accesos")
        self.assertEqual(salida["filas"][0]["origen"], "auditoria")
        self.assertIn("T12:01:00", salida["filas"][0]["fecha"])


class EventosApi(EntornoEventos):
    def test_referencia_firmada_y_detalle(self):
        linea = alerta_evento(T0 - 10, src="192.0.2.5")
        self.escribir("p001", "eve.json", [linea], mtime=T0)
        consulta = {k: [v] for k, v in self.q().items()}
        d = SimpleNamespace(eventos_web=self.ev, TZ_EC=timezone.utc)
        pet = Lectura.pet(d, consulta)
        listado = api_lectura.eventos(pet)[1]
        self.assertEqual(len(listado["filas"]), 1)
        self.assertTrue(listado["filas"][0]["fecha"].endswith("+00:00"))
        # la retención efectiva que la página vieja enseña arriba («Eventos disponibles desde»)
        self.assertEqual([r["pid"] for r in listado["disponible_desde"]], ["p001"])
        self.assertTrue(listado["disponible_desde"][0]["desde"].endswith("+00:00"))
        referencia = listado["filas"][0]["ref"]
        detalle = api_lectura.evento_detalle(Lectura.pet(d, {"ref": [referencia]}))[1]
        self.assertEqual(detalle["evento"]["src_ip"], "192.0.2.5")
        with self.assertRaises(ErrorApi):
            api_lectura.evento_detalle(Lectura.pet(d, {"ref": [referencia + "x"]}))
