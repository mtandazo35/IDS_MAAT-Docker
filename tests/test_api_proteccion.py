"""Pruebas de las consultas de protección sin servicios externos."""

import os
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

PANEL = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                     "images", "panel", "rootfs", "usr", "local", "lib", "ids-panel")
sys.path.insert(0, PANEL)

import api_proteccion as api  # noqa: E402
from api_v1 import ErrorApi  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "fixtures", "panel2"))
import _dash  # noqa: E402


class Consultas(unittest.TestCase):
    def peticion(self, ips="", permitido=True):
        return SimpleNamespace(
            q=lambda nombre, defecto=None: ips if nombre == "ips" else defecto,
            query={}, params={"ip": "192.0.2.1"},
            h=SimpleNamespace(_puede=Mock(return_value=permitido)),
            d=SimpleNamespace(aidb_lote=Mock(return_value=([("192.0.2.1", {"score": 2}, "cache", "")], "")),
                              aidb_ip_valida=Mock(return_value=(True, "")),
                              aidb_al_alcance=Mock(return_value=True),
                              aidb_consultar=Mock(return_value=({"score": 2}, "cache", "")),
                              publicas_revisando=Mock(return_value=["192.0.2.1"])))

    def test_consulta_exige_permiso_y_no_consume_cuota(self):
        pet = self.peticion("192.0.2.1", permitido=False)
        with self.assertRaises(ErrorApi):
            api.reputacion(pet)
        pet.d.aidb_lote.assert_not_called()

    def test_consulta_reutiliza_lote(self):
        pet = self.peticion("192.0.2.1")
        estado, respuesta = api.reputacion(pet)
        self.assertEqual(estado, 200)
        self.assertEqual(respuesta["resultados"][0]["datos"]["score"], 2)
        pet.d.aidb_lote.assert_called_once_with("192.0.2.1", refrescar=False)

    def test_ficha_no_consulta_fuera_de_alcance(self):
        pet = self.peticion()
        pet.d.aidb_al_alcance.return_value = False
        with self.assertRaises(ErrorApi):
            api.reputacion_ficha(pet)
        pet.d.aidb_consultar.assert_not_called()

    def test_estado_publicas(self):
        estado, respuesta = api.publicas_estado(self.peticion())
        self.assertEqual(estado, 200)
        self.assertEqual(respuesta["revisando"], ["192.0.2.1"])

    def test_reputacion_sin_consulta_solo_devuelve_puntos_visibles(self):
        pet = self.peticion()
        pet.d.datos_reputacion = Mock(return_value={
            "routers": [{"id": "p001", "PASS": "secreto"}],
            "declaraciones": {"p001": ["192.0.2.1"], "p002": ["192.0.2.2"]},
            "historial": {"192.0.2.1": {}, "192.0.2.2": {}},
            "dnsbl": {}, "cache": {}, "limpio": 0})
        pet.d.aidb_configurada = Mock(return_value=True)
        pet.d.aidb_restantes = Mock(return_value=10)
        pet.d.aidb_restantes_bloque = Mock(return_value=2)
        pet.d.datos_publica = Mock(return_value={"con_categorias": False, "causantes": [],
                                                 "listado": None, "salida": None})
        _, respuesta = api.reputacion(pet)
        self.assertEqual(respuesta["publicas"], {"p001": ["192.0.2.1"]})
        self.assertNotIn("192.0.2.2", respuesta["historial"])
        self.assertEqual(list(respuesta["analisis"]), ["192.0.2.1"])
        pet.d.datos_publica.assert_called_once_with("p001", "192.0.2.1", {}, None, None, 0)
        self.assertNotIn("PASS", str(respuesta))
        pet.d.aidb_lote.assert_not_called()


class Acciones(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.arbol = _dash.Arbol(self.tmp.name)
        self.d = _dash.cargar(self.arbol)
        self.d.nodos.asegurar_dirs()
        self.pet = SimpleNamespace(d=self.d, h=SimpleNamespace(_puede=Mock(return_value=True)),
                                   cuerpo={}, params={}, metodo="POST", ruta="", nodo="p001")

    def tearDown(self):
        self.d.nodos.quitar_nodo()
        _dash.restaurar()
        self.tmp.cleanup()

    def test_cuarentena_permiso_por_lista(self):
        self.pet.cuerpo = {"ip": "192.0.2.1", "lista": "dns"}
        self.pet.h._puede.return_value = False
        with patch.object(self.d, "mk_add") as enviar:
            with self.assertRaises(ErrorApi):
                api.cuarentena_enviar(self.pet)
            enviar.assert_not_called()
        self.pet.h._puede.assert_called_once_with("cuarentena.dns")

    def test_cuarentena_evidencia_vieja_no_envia(self):
        self.pet.cuerpo = {"ip": "p001|192.0.2.1", "lista": "normal"}
        with patch.object(self.d, "_destino_ok", return_value=True), \
             patch.object(self.d, "es_mi_cpe", return_value=True), \
             patch.object(self.d, "publica_ajena", return_value=False), \
             patch.object(self.d, "nunca_bloquear", return_value=False), \
             patch.object(self.d, "es_publica_declarada", return_value=""), \
             patch.object(self.d, "_router_de_pid", return_value={"id": "p001"}), \
             patch.object(self.d, "cargar_mk_de", return_value={}), \
             patch.object(self.d, "mk_listo", return_value=True), \
             patch.object(self.d, "evidencia_sin_confirmar", return_value="evidencia vieja"), \
             patch.object(self.d, "mk_add") as enviar:
            with self.assertRaises(ErrorApi):
                api.cuarentena_enviar(self.pet)
            enviar.assert_not_called()

    def test_cuarentena_dns_confirmada_notifica_y_guarda_la_lista(self):
        self.pet.cuerpo = {"ip": "p001|192.0.2.1", "lista": "dns", "confirmar_vieja": True}
        with patch.object(self.d, "_destino_ok", return_value=True), \
             patch.object(self.d, "es_mi_cpe", return_value=True), \
             patch.object(self.d, "nunca_bloquear", return_value=False), \
             patch.object(self.d, "_router_de_pid", return_value={"id": "p001"}), \
             patch.object(self.d, "cargar_mk_de", return_value={"LIST_DNS": "lista-dns"}), \
             patch.object(self.d, "mk_listo", return_value=True), \
             patch.object(self.d, "_ttl_efectivo", return_value=""), \
             patch.object(self.d, "evidencia_sin_confirmar", return_value="") as evidencia, \
             patch.object(self.d, "mk_add", return_value=(True, "")) as enviar, \
             patch.object(self.d, "_motivo_bloqueo", return_value={}), \
             patch.object(self.d, "_registrar_enviados") as registrar, \
             patch.object(self.d, "mk_log"), patch.object(self.d, "notificar_cuarentena") as telegram:
            estado, _ = api.cuarentena_enviar(self.pet)
        self.assertEqual(estado, 200)
        self.assertEqual(evidencia.call_args.args[1]["confirmar_vieja"], ["1"])
        self.assertEqual(enviar.call_args.kwargs["lista"], "lista-dns")
        self.assertEqual(registrar.call_args.args[1]["p001|192.0.2.1"]["lista"], "lista-dns")
        telegram.assert_called_once()

    def test_quitar_varias_informa_resultado_individual(self):
        self.pet.cuerpo = {"ips": ["192.0.2.1", "192.0.2.2"], "lista": "dns"}
        respuestas = [{"ip": "192.0.2.1", "ok": True, "err": ""},
                      {"ip": "192.0.2.2", "ok": False, "err": "no está"}]
        with patch.object(self.d, "accion_cuarentena_quitar_uno", side_effect=respuestas):
            _, resultado = api.cuarentena_quitar(self.pet)
        self.assertEqual(resultado["resultados"][1]["error"], "no está")
        self.assertTrue(resultado["resultados"][0]["ok"])

    def test_quitar_usa_lista_guardada_y_conserva_registro_si_falla(self):
        clave = "p001|192.0.2.1"
        registros = {clave: {"lista": "lista-anterior"}}
        with patch.object(self.d, "_destino_ok", return_value=True), \
             patch.object(self.d, "_router_de_pid", return_value={"id": "p001"}), \
             patch.object(self.d, "cargar_enviados", return_value=registros), \
             patch.object(self.d, "cargar_mk_de", return_value={}), \
             patch.object(self.d, "mk_remove", return_value=(False, "sin respuesta")) as quitar, \
             patch.object(self.d, "quitar_enviados") as borrar, patch.object(self.d, "mk_log"):
            resultado = self.d.accion_cuarentena_quitar_uno("normal", clave)
        self.assertFalse(resultado["ok"])
        self.assertEqual(quitar.call_args.kwargs["lista"], "lista-anterior")
        borrar.assert_not_called()

    def test_envio_masivo_dns_exige_ambos_permisos(self):
        self.pet.cuerpo = {"lista": "dns"}
        self.pet.h._puede.return_value = False
        with patch.object(self.d, "_enviar_confirmados") as enviar, \
             patch.object(self.d, "enviar_telegram") as telegram:
            with self.assertRaises(ErrorApi):
                api.cuarentena_enviar_confirmados(self.pet)
            enviar.assert_not_called()
            telegram.assert_not_called()

    def test_denuncia_limitada_no_llama_abuseipdb(self):
        self.pet.h._sin_limite = Mock(return_value=False)
        self.pet.cuerpo = {"ip": "192.0.2.1"}
        with patch.object(self.d, "aidb_denunciar") as denunciar, patch.object(self.d, "bitacora"):
            with self.assertRaises(ErrorApi):
                api.reputacion_denunciar(self.pet)
            denunciar.assert_not_called()

    def test_publicas_reutiliza_acciones(self):
        self.pet.params = {"rid": "p001"}
        self.pet.cuerpo = {"entrada": "192.0.2.0/24"}
        with patch.object(self.d, "accion_publicas_agregar", return_value=(["192.0.2.0/24"], [])) as agregar:
            _, resultado = api.publicas_entradas(self.pet)
        agregar.assert_called_once_with("p001", "192.0.2.0/24")
        self.assertEqual(resultado["nuevas"], ["192.0.2.0/24"])

    def test_publicas_detectar_sin_router_no_consulta(self):
        self.pet.params = {"rid": "p009"}
        with patch.object(self.d, "_router_de_pid", return_value=None), \
             patch.object(self.d, "mk_publicas_detectadas") as detectar:
            with self.assertRaises(ErrorApi):
                api.publicas_detectar(self.pet)
            detectar.assert_not_called()

    def test_destino_bloqueado_reutiliza_accion(self):
        self.pet.cuerpo = {"ip": "192.0.2.1"}
        self.pet.metodo = "DELETE"
        with patch.object(self.d, "accion_cuarentena_destino", return_value=(True, "retirado")) as accion:
            _, resultado = api.cuarentena_destinos(self.pet)
        accion.assert_called_once_with("192.0.2.1", quitar=True)
        self.assertEqual(resultado["mensaje"], "retirado")

    def test_destino_confiable_invalido_no_modifica(self):
        self.pet.cuerpo = {"destino": "invalido"}
        with patch.object(self.d, "modificar_dest_ok") as modificar:
            with self.assertRaises(ErrorApi):
                api.cuarentena_confianza(self.pet)
            modificar.assert_not_called()

    def test_exclusiones_crear_editar_borrar_y_exportar(self):
        self.pet.h._post_exclusiones = lambda q, respuesta: self.d.H._post_exclusiones(None, q, respuesta)
        self.pet.ruta = "/api/v1/exclusiones"
        self.pet.cuerpo = {"ip": "192.0.2.1", "tipo": "dst", "motivo": "prueba"}
        self.assertEqual(api.exclusiones_accion(self.pet)[0], 201)
        regla = api.exclusiones(self.pet)[1]["exclusiones"][0]
        self.pet.params = {"id": regla["id"]}
        self.pet.metodo = "PUT"
        self.pet.cuerpo["motivo"] = "actualizada"
        self.assertEqual(api.exclusiones_accion(self.pet)[0], 200)
        regla = api.exclusiones(self.pet)[1]["exclusiones"][0]
        self.assertEqual(regla["motivo"], "actualizada")
        self.assertIn(b"192.0.2.1", api.exclusiones_exportar(self.pet).datos)
        self.pet.params = {"id": regla["id"]}
        self.pet.metodo = "DELETE"
        self.assertEqual(api.exclusiones_accion(self.pet)[0], 200)
        self.assertEqual(api.exclusiones(self.pet)[1]["exclusiones"], [])

    def test_exclusiones_importacion_invalida_conserva_reglas(self):
        self.pet.h._post_exclusiones = lambda q, respuesta: self.d.H._post_exclusiones(None, q, respuesta)
        self.pet.ruta = "/api/v1/exclusiones/importar"
        self.pet.cuerpo = {"exclusiones": [{"ip": "incorrecta"}]}
        with self.assertRaises(ErrorApi):
            api.exclusiones_accion(self.pet)

    def test_atacantes_sin_puntos_es_conflicto(self):
        with patch.object(self.d, "accion_atacantes_enviar", return_value=(409, {"ok": False, "mensaje": "Sin puntos"})):
            with self.assertRaises(ErrorApi):
                api.atacantes_enviar(self.pet)

    def test_cuarentena_estado_del_envio_y_salud_del_sensor(self):
        estado = self.d.estado_envio_cuarentena
        # los tres avisos de la página vieja: verde, rojo «Falta configurar la conexión» y gris
        self.assertEqual(estado([{"ENABLED": "1", "USER": "ids-api"}], ["p001"]), "activo")
        self.assertEqual(estado([{"ENABLED": "1", "USER": "ids-api"}], []), "falta_conexion")
        self.assertEqual(estado([{"ENABLED": "1", "USER": "ids-api", "PASS": "x"}], []), "sugerencia")
        self.assertEqual(estado([{"ENABLED": "0"}], []), "sugerencia")
        datos = {"datos": {}, "routers": [{"id": "p001", "ENABLED": "1", "USER": "ids-api", "PASS": ""}],
                 "listos": [], "enviados": {}, "enviados_dns": {}, "enviados_graduada": {},
                 "destinos": [], "destinos_confianza": []}
        sensor = {"nivel": "ok", "titulo": "Viendo tráfico", "suricata": True, "ts": 1}
        with patch.object(self.d, "datos_cuarentena", return_value=datos), \
             patch.object(self.d, "estado_sensor", return_value=sensor):
            _, respuesta = api.cuarentena(self.pet)
        self.assertEqual(respuesta["estado_envio"], "falta_conexion")
        self.assertEqual(respuesta["sensor"], sensor)
        self.assertEqual(respuesta["refresco_s"], self.d.REFRESH_SECS)
        self.assertNotIn("routers", respuesta)
        with patch.object(self.d, "datos_cuarentena", return_value=datos), \
             patch.object(self.d, "estado_sensor", return_value={}):
            self.assertIsNone(api.cuarentena(self.pet)[1]["sensor"])

    def test_publicas_candidatos_con_cuarentena_y_que_toca_hacer(self):
        culp = [("p001|10.0.0.5", {"riesgo": 7}, 3, ["3 alertas por 25/tcp"], False),
                ("p001|10.0.0.6", {}, 1, ["1 de spam"], True)]
        listado = {"solo_infra": False, "por_que": "correo saliente", "culpables": []}
        with patch.object(self.d, "culpables_de", return_value=culp) as por_categoria, \
             patch.object(self.d, "datos_culpables_listado", return_value=listado), \
             patch.object(self.d, "datos_salida_listas", return_value={"estado": "espera"}):
            r = self.d.datos_publica("p001", "192.0.2.1", {"ultimo_score": 40}, {"cats": [[11, 3]]},
                                     {"n_listadas": 2, "ts": 1}, 3)
        por_categoria.assert_called_once_with("p001", [11])
        self.assertTrue(r["con_categorias"])
        self.assertEqual(r["causantes"][0], {"clave": "p001|10.0.0.5", "ip": "10.0.0.5",
                                             "motivos": ["3 alertas por 25/tcp"], "riesgo": 7,
                                             "en_cuarentena": False})
        self.assertEqual((r["causantes"][1]["riesgo"], r["causantes"][1]["en_cuarentena"]), (0, True))
        self.assertEqual(r["listado"]["por_que"], "correo saliente")
        self.assertEqual(r["salida"], {"estado": "espera"})
        # sin denuncias no se busca a nadie, y sin revisar las listas no hay «qué toca hacer»
        with patch.object(self.d, "culpables_de") as por_categoria:
            r = self.d.datos_publica("p001", "192.0.2.1", {"ultimo_score": 0}, {"cats": [[11, 3]]}, {}, 0)
        por_categoria.assert_not_called()
        self.assertEqual((r["causantes"], r["listado"], r["salida"]), ([], None, None))

    def test_salida_de_listas_negras_como_datos(self):
        est = {"estado": "pedir", "titulo": "Ya puedes pedir la salida", "detalle": "7 días limpio",
               "listas": [{"nombre": "Lista de ejemplo", "politica": "formulario",
                           "url": "https://example.org/", "nota": "pide pruebas"}]}
        with patch.object(self.d, "dnsbl_salida", return_value=est), \
             patch.object(self.d, "dnsbl_tendencia", return_value={"pico": 5, "hoy": 1, "desde_pico": 2}), \
             patch.object(self.d, "dnsbl_expediente", return_value="texto en inglés") as expediente, \
             patch.object(self.d, "datos_plan_bloqueo", return_value=None):
            s = self.d.datos_salida_listas("192.0.2.0/29", {"ts": 1}, 7)
        self.assertEqual(s["listas"][0]["politica"], "hay que pedirla")
        self.assertEqual((s["expediente"], s["tendencia"]["pico"], s["plan"]), ("texto en inglés", 5, None))
        expediente.assert_called_once()
        with patch.object(self.d, "dnsbl_salida", return_value={"estado": "limpio"}):
            self.assertIsNone(self.d.datos_salida_listas("192.0.2.0/29", {"ts": 1}, 7))
        self.assertIsNone(self.d.datos_salida_listas("192.0.2.0/29", {}, 7))
        with patch.object(self.d, "senal_de_listas", return_value=([], [], [], True)):
            self.assertTrue(self.d.datos_culpables_listado("p001", {"n_listadas": 1})["solo_infra"])
        with patch.object(self.d, "senal_de_listas", return_value=([], [], [], False)):
            self.assertIsNone(self.d.datos_culpables_listado("p001", {"n_listadas": 1}))
