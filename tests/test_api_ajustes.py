"""Pruebas de los ajustes de perfil con el panel real."""

import http.client
import io
import json
import os
import tempfile
import threading
import time
import unittest
import urllib.error
from contextlib import nullcontext
from unittest.mock import patch

from fixtures.panel2._dash_p import CLAVE, PanelP


class PerfilApi(unittest.TestCase):
    def setUp(self):
        self.panel = PanelP()
        self.addCleanup(self.panel.cerrar)
        self.cookie = self.panel.entrar("ana")

    def pedir(self, ruta, cuerpo, metodo="PUT"):
        conexion = http.client.HTTPConnection("127.0.0.1", self.panel.puerto, timeout=30)
        conexion.request(metodo, ruta, json.dumps(cuerpo),
                         {"Content-Type": "application/json", "Cookie": self.cookie})
        respuesta = conexion.getresponse()
        estado, datos = respuesta.status, json.loads(respuesta.read())
        conexion.close()
        return estado, datos

    def test_modelo_groq_y_revision_manual(self):
        d = self.panel.d
        modelo = "/api/v1/ajustes/feeds/groq/comprobar-modelo"
        revision = "/api/v1/ajustes/dns-ids/revisar-ia"
        respuesta = {"choices": [{"message": {"content": '{"ok": true}'}}]}
        with patch.object(d.urllib.request, "urlopen", return_value=io.BytesIO(json.dumps(respuesta).encode())), \
             patch.object(d, "groq_key", return_value="gsk_ejemplo"), \
             patch.object(d, "groq_modelo", return_value="llama-3.3-70b-versatile"):
            estado, datos = self.pedir(modelo, {"modelo": "llama-3.3-70b-versatile"}, "POST")
            self.assertEqual((estado, datos["ok"]), (200, True))
        estado, datos = self.pedir("/api/v1/ajustes/feeds", {}, "GET")
        self.assertTrue(datos["groq"]["modelo_estado"]["ok"])
        self.assertEqual(self.pedir(revision, {"dominio": "192.0.2.1"}, "POST")[0], 422)
        with patch.object(d, "ia_activa", return_value=False):
            self.assertEqual(self.pedir(revision, {"dominio": "ejemplo-phish.test"}, "POST")[0], 409)
        with patch.object(d, "ia_activa", return_value=True), patch.object(d, "ia_restantes", return_value=0):
            estado, datos = self.pedir(revision, {"dominio": "ejemplo-phish.test"}, "POST")
            self.assertEqual((estado, datos["codigo"]), (409, "IA_NO_DISPONIBLE"))
        veredicto = {"veredicto": "dudoso", "motivo": "Sin certeza", "revisado": 1, "modelo": "modelo"}
        with patch.object(d, "ia_activa", return_value=True), patch.object(d, "ia_restantes", return_value=1), \
             patch.object(d, "ia_revisar_dominios", return_value={"ejemplo-phish.test": veredicto}), \
             patch.object(d.dns_ids, "cargar", return_value={"listas": [{"id": "lista-ejemplo"}]}), \
             patch.object(d.dns_ids, "_dominios_de", side_effect=lambda _: iter(["ejemplo-phish.test"])), \
             patch.object(d.dns_ids, "excluido", return_value=False), \
             patch.object(d, "bitacora") as bitacora:
            estado, datos = self.pedir(revision, {"dominio": "ejemplo-phish.test"}, "POST")
            self.assertEqual((estado, datos["veredicto"]), (200, veredicto))
            self.assertEqual(datos["en_listas"], ["feeds", "phishing", "lista-ejemplo"])
            bitacora.assert_called_with("IA-DOMINIO", "ejemplo-phish.test dudoso")
        self.cookie = self.panel.entrar("luis")
        self.assertEqual(self.pedir(modelo, {"modelo": "modelo"}, "POST")[0], 403)
        self.assertEqual(self.pedir(revision, {"dominio": "ejemplo-phish.test"}, "POST")[0], 403)

    def test_comprobacion_groq_errores_y_filtro(self):
        d = self.panel.d
        with patch.object(d, "groq_key", return_value="gsk_ejemplo"):
            self.assertFalse(d.groq_probar_modelo("meta/llama-prompt-guard")["ok"])
            error = urllib.error.HTTPError("https://example.com", 400, "error", {}, io.BytesIO(b'{"error":{"message":"modelo incorrecto"}}'))
            with patch.object(d.urllib.request, "urlopen", side_effect=error):
                self.assertIn("HTTP 400: modelo incorrecto", d.groq_probar_modelo("modelo")["msg"])
            with patch.object(d.urllib.request, "urlopen", return_value=io.BytesIO(b"no es json")):
                self.assertIn("no en JSON", d.groq_probar_modelo("modelo")["msg"])
            # Corrección de defecto (el user, 2026-12-24): «Comprobar modelo» salía «HTTP 403:» con la
            # clave válida. La petición iba con el User-Agent de Python y el cortafuegos de Groq la
            # rechaza («error code: 1010»). Ahora lleva el propio y, si pasa, el mensaje lo explica.
            vistos = []
            bloqueo = urllib.error.HTTPError("https://example.com", 403, "Forbidden", {}, io.BytesIO(b"error code: 1010"))
            def abrir(req, timeout=None):
                vistos.append(req.get_header("User-agent"))
                raise bloqueo
            with patch.object(d.urllib.request, "urlopen", side_effect=abrir):
                msg = d.groq_probar_modelo("modelo")["msg"]
            self.assertEqual(vistos, ["suricata-panel/1.0"])
            self.assertIn("HTTP 403: el cortafuegos de Groq", msg)
            with patch.object(d.urllib.request, "urlopen", side_effect=TimeoutError):
                self.assertFalse(d.groq_probar_modelo("modelo")["ok"])
            with patch.object(d.urllib.request, "urlopen", side_effect=http.client.IncompleteRead(b"datos")):
                self.assertFalse(d.groq_probar_modelo("modelo")["ok"])
            modelos = {"data": [{"id": x} for x in ("llama-3.3-70b-versatile", "prompt-guard", "whisper", "tts")]}
            with patch.object(d.urllib.request, "urlopen", return_value=io.BytesIO(json.dumps(modelos).encode())):
                self.assertEqual(d.groq_modelos(), ["llama-3.3-70b-versatile"])
            with patch.object(d.urllib.request, "urlopen", return_value=io.BytesIO(json.dumps(modelos).encode())):
                estado, _, detalle = d.groq_modelos_detalle()
                self.assertTrue(estado)
                self.assertEqual([m["id"] for m in detalle], ["llama-3.3-70b-versatile"])

    def test_modelo_distinto_no_altera_estado(self):
        d = self.panel.d
        with patch.object(d, "groq_key", return_value="gsk_ejemplo"), \
             patch.object(d, "groq_modelo", return_value="modelo-guardado"), \
             patch.object(d, "claves_estado_set") as guardar, \
             patch.object(d.urllib.request, "urlopen", side_effect=TimeoutError):
            d.groq_probar_modelo("otro-modelo")
            guardar.assert_not_called()
            d.groq_probar_modelo("modelo-guardado")
            self.assertEqual(guardar.call_args.args[:2], ("groq_modelo", "invalida"))

    def test_revision_manual_cache_cuota_y_nunca_de_serie(self):
        d = self.panel.d
        ruta = "/api/v1/ajustes/dns-ids/revisar-ia"
        veredicto = {"veredicto": "dudoso", "motivo": "Sin certeza", "revisado": 1, "modelo": "modelo"}
        with patch.object(d, "ia_dominios_cache", return_value={"ejemplo.test": veredicto}), \
             patch.object(d, "ia_activa", return_value=True), patch.object(d, "ia_restantes", return_value=0), \
             patch.object(d, "ia_revisar_dominios") as revisar:
            estado, datos = self.pedir(ruta, {"dominio": "ejemplo.test"}, "POST")
            self.assertEqual((estado, datos["veredicto"]), (200, veredicto))
            revisar.assert_not_called()
        with patch.object(d, "ia_activa", return_value=False):
            estado, datos = self.pedir(ruta, {"dominio": "google.com"}, "POST")
            self.assertEqual((estado, datos["nunca"], datos["veredicto"], datos["msg"]),
                             (200, True, None, "Está en nunca bloquear"))
        def agotar(_dominios, _contexto, cuota_agotada):
            cuota_agotada.append(True)
            return {}
        with patch.object(d, "ia_activa", return_value=True), patch.object(d, "ia_restantes", return_value=1), \
             patch.object(d, "ia_revisar_dominios", side_effect=agotar):
            estado, datos = self.pedir(ruta, {"dominio": "ejemplo.test"}, "POST")
            self.assertEqual((estado, datos["codigo"]), (409, "IA_NO_DISPONIBLE"))

    def test_revision_manual_recorre_fuentes_hasta_encontrar(self):
        d = self.panel.d
        ruta = "/api/v1/ajustes/dns-ids/revisar-ia"
        vistos = []
        def fuente(nombre):
            vistos.append((nombre, "primero"))
            yield "ejemplo.test"
            vistos.append((nombre, "sobrante"))
            yield "otro.test"
        with patch.object(d, "ia_dominios_cache", return_value={"ejemplo.test": {"veredicto": "dudoso"}}), \
             patch.object(d.dns_ids, "_leer", side_effect=AssertionError("No debe cargar listas")), \
             patch.object(d.dns_ids, "_dominios_de", side_effect=fuente):
            estado, datos = self.pedir(ruta, {"dominio": "ejemplo.test"}, "POST")
            self.assertEqual(estado, 200)
            self.assertIn("feeds", datos["en_listas"])
            self.assertIn("phishing", datos["en_listas"])
            self.assertTrue(vistos)
            self.assertFalse(any(paso == "sobrante" for _, paso in vistos))

    def test_victimas_y_aviso_con_ia(self):
        d = self.panel.d
        dominio = "ejemplo-phish.test"
        victima = {"pid": "p001", "ip": "192.0.2.1", "dominios": [[dominio, 1]],
                   "visitas": 1, "ultima": int(time.time())}
        veredicto = {"veredicto": "legitimo", "motivo": "Servicio conocido", "revisado": int(time.time()), "modelo": "modelo"}
        with patch.object(d, "_cargar_cuarentena", return_value={"victimas_phishing": [victima]}), \
             patch.object(d, "ia_dominios_cache", return_value={dominio: veredicto}), \
             patch.object(d.nodos, "hay_nodo", return_value=True), patch.object(d.nodos, "nodo_actual", return_value="p001"), \
             patch.object(d, "datos_conducta", return_value={"pendiente": True}):
            estado, datos = self.pedir("/api/v1/conducta", {}, "GET")
            self.assertEqual((estado, datos["victimas_phishing"][0]["ia"]), (200, {dominio: veredicto}))
        with patch.object(d, "_cargar_cuarentena", return_value={"victimas_phishing": [victima]}), \
             patch.object(d, "ia_dominios_cache", return_value={dominio: veredicto}), \
             patch.object(d, "telegram_avisar_phishing", return_value=True), \
             patch.object(d, "enviar_telegram", return_value=True) as enviar, \
             patch.object(d, "enviar_telegram_punto", return_value=True), patch.object(d, "mk_log"):
            d.notificar_phishing(["p001"])
            self.assertIn("IA: parece legítimo (Servicio conocido)", enviar.call_args.args[0])

    def test_revision_victimas_prioriza_dominios_sin_cache(self):
        d = self.panel.d
        dominios = ["ejemplo-%d.test" % i for i in range(85)]
        reporte = {"victimas_phishing": [{"dominios": [[x, 1] for x in dominios]}]}
        vigentes = {dominio: {"veredicto": "dudoso"} for dominio in dominios[:45]}
        with patch.object(d, "ia_activa", return_value=True), \
             patch.object(d, "_cargar_cuarentena", return_value=reporte), \
             patch.object(d, "ia_dominios_cache", return_value=vigentes), \
             patch.object(d, "ia_revisar_dominios") as revisar:
            d.ia_revisar_victimas(["p001"])
            revisar.assert_called_once_with(dominios[45:85], "Víctimas de phishing")
        with patch.object(d, "ia_activa", return_value=False), \
             patch.object(d, "_cargar_cuarentena") as cargar, \
             patch.object(d, "ia_revisar_dominios") as revisar:
            d.ia_revisar_victimas(["p001"])
            cargar.assert_not_called()
            revisar.assert_not_called()

    def test_revision_victimas_omite_intentos_recientes(self):
        d = self.panel.d
        dominios = ["ejemplo-%d.test" % i for i in range(45)]
        reporte = {"victimas_phishing": [{"dominios": [[x, 1] for x in dominios]}]}
        with patch.object(d, "ia_activa", return_value=True), \
             patch.object(d, "_cargar_cuarentena", return_value=reporte), \
             patch.object(d, "ia_dominios_cache", return_value={}), \
             patch.object(d.ia_dominios, "intentos_recientes", return_value=set(dominios[:40])), \
             patch.object(d, "ia_revisar_dominios") as revisar:
            d.ia_revisar_victimas(["p001"])
            revisar.assert_called_once_with(dominios[40:], "Víctimas de phishing")

    def test_red_de_dominios_no_retiene_cerrojo_ia(self):
        d = self.panel.d
        dentro_red = threading.Event()
        liberar_red = threading.Event()
        resultado = []

        def abrir(req, timeout):
            dentro_red.set()
            if not liberar_red.wait(5):
                raise TimeoutError("Tiempo de prueba agotado")
            contenido = {"dominios": {"ejemplo.test": {"veredicto": "dudoso", "motivo": "Sin certeza"}}}
            return io.BytesIO(json.dumps({"choices": [{"message": {"content": json.dumps(contenido)}}]}).encode())

        with patch.object(d, "groq_key", return_value="gsk_ejemplo"), \
             patch.object(d, "groq_modelo", return_value="modelo"), \
             patch.object(d.urllib.request, "urlopen", side_effect=abrir):
            hilo = threading.Thread(target=lambda: resultado.append(d.ia_revisar_dominios(["ejemplo.test"], "prueba")))
            hilo.start()
            try:
                self.assertTrue(dentro_red.wait(5))
                adquirido = d._IA_LOCK.acquire(timeout=1)
                if adquirido:
                    d._IA_LOCK.release()
                self.assertTrue(adquirido, "La red mantiene ocupado el cerrojo de IA")
                self.assertEqual(d.ia_dominios_cache(["ejemplo.test"]), {})
            finally:
                liberar_red.set()
                hilo.join(timeout=5)
            self.assertFalse(hilo.is_alive())
            self.assertIn("ejemplo.test", resultado[0])

    def test_clave_renueva_sesion_y_rechaza_clave_actual_incorrecta(self):
        datos = {"actual": "incorrecta", "nueva": "otra-clave-de-prueba", "nueva2": "otra-clave-de-prueba"}
        self.assertEqual(self.pedir("/api/v1/yo/clave", datos)[0], 422)
        datos["actual"] = CLAVE
        self.assertEqual(self.pedir("/api/v1/yo/clave", datos)[0], 200)
        self.assertTrue(self.panel.d.verificar_login("ana", datos["nueva"]))
        self.assertEqual(self.panel.pedir("GET", "/api/v1/sesion", cookie=self.cookie).status, 200)

    def test_foto_validacion_guardado_y_borrado(self):
        self.assertEqual(self.pedir("/api/v1/yo/foto", {"avatar": "texto"})[0], 422)
        imagen = "data:image/png;base64,YWJj"
        self.assertEqual(self.pedir("/api/v1/yo/foto", {"avatar": imagen})[0], 200)
        self.assertEqual(self.panel.d.buscar_usuario("ana")["avatar"], imagen)
        self.assertEqual(self.pedir("/api/v1/yo/foto", {"avatar": "__BORRAR__"})[0], 200)
        self.assertEqual(self.panel.d.buscar_usuario("ana")["avatar"], "")

    def test_empresa_y_dns(self):
        empresa = "/api/v1/ajustes/empresa"
        self.assertEqual(self.pedir(empresa, {"nombre": "Empresa ejemplo", "logo": "data:image/png;base64,YWJj"})[0], 200)
        estado, datos = self.pedir(empresa, {}, "GET")
        self.assertEqual((estado, datos["nombre"], datos["tiene_logo"]), (200, "Empresa ejemplo", True))
        self.assertEqual(self.pedir(empresa, {"nombre": "Ejemplo", "logo": "texto"})[0], 422)
        dns = "/api/v1/ajustes/dns"
        self.assertEqual(self.pedir(dns, {"resolutores": "192.0.2.1\n"})[0], 200)
        self.assertIn("192.0.2.1", self.pedir(dns, {}, "GET")[1]["resolutores"])

    def test_dns_detalle_y_nota(self):
        ruta = "/api/v1/ajustes/dns"
        cuerpo = {"resolutores": "1.1.1.1\n203.0.113.53\n", "notas": {"203.0.113.53": "Ejemplo"}}
        self.assertEqual(self.pedir(ruta, cuerpo)[0], 200)
        detalle = {x["red"]: x for x in self.pedir(ruta, {}, "GET")[1]["detalle"]}
        self.assertEqual(detalle["1.1.1.1"]["proveedor"], "Cloudflare")
        self.assertEqual(detalle["1.1.1.1"]["origen"], "serie")
        self.assertEqual(detalle["203.0.113.53"]["nota"], "Ejemplo")
        self.assertEqual(detalle["203.0.113.53"]["por"], "ana")
        self.assertIsInstance(detalle["203.0.113.53"]["agregado"], int)
        self.assertEqual(self.pedir(ruta, {"resolutores": "", "notas": []})[0], 422)
        # nota de más de 200 caracteres: 422 y no se guarda nada
        estado, datos = self.pedir(ruta, {"resolutores": "1.1.1.1\n203.0.113.54\n",
                                          "notas": {"203.0.113.54": "n" * 201}})
        self.assertEqual((estado, datos["codigo"]), (422, "DATOS_INVALIDOS"))
        self.assertNotIn("203.0.113.54", self.pedir(ruta, {}, "GET")[1]["resolutores"])
        self.assertEqual(self.pedir(ruta, {"resolutores": "1.1.1.1\n203.0.113.53\n",
                                           "notas": {"203.0.113.53": "n" * 200}})[0], 200)
        # el meta no se puede escribir: error controlado que dice que la lista sí se guardó
        import tempfile as _tempfile
        real = _tempfile.mkstemp

        def mkstemp(*a, **k):
            if str(k.get("prefix", "")).startswith(".resolutores-meta-"):
                raise OSError(28, "No queda espacio")
            return real(*a, **k)
        with patch.object(_tempfile, "mkstemp", side_effect=mkstemp):
            estado, datos = self.pedir(ruta, {"resolutores": "1.1.1.1\n203.0.113.55\n",
                                              "notas": {"203.0.113.55": "Otra"}})
        self.assertEqual((estado, datos["codigo"]), (500, "INTERNO"))
        self.assertIn("se guardó", datos["mensaje"])
        self.assertIn("pero no sus notas", datos["mensaje"])
        self.assertIn("203.0.113.55", self.pedir(ruta, {}, "GET")[1]["resolutores"])

    def test_dns_consultas_del_informe_mas_reciente(self):
        ruta = "/api/v1/ajustes/dns"
        self.assertEqual(self.pedir(ruta, {"resolutores": "203.0.113.0/24\n"})[0], 200)
        with tempfile.TemporaryDirectory() as carpeta:
            for nombre, cantidad in (("report-20260101-0000.json", 2), ("report-20260102-0000.json", 7)):
                with open(os.path.join(carpeta, nombre), "w", encoding="utf-8") as archivo:
                    json.dump({"resolutores": [{"ip": "203.0.113.53", "consultas": cantidad}]}, archivo)
            with patch.object(self.panel.d, "logdir", return_value=carpeta):
                detalle = self.pedir(ruta, {}, "GET")[1]["detalle"]
        self.assertEqual(detalle[0]["consultas_24h"], 7)

    def test_usuarios_roles_y_confianza(self):
        usuarios = "/api/v1/usuarios"
        alta = {"usuario": "prueba", "clave": "clave-de-prueba-2", "rol": "lectura", "nombre": "Prueba"}
        self.assertEqual(self.pedir(usuarios, alta, "POST")[0], 201)
        estado, listado = self.pedir(usuarios, {}, "GET")
        self.assertEqual(estado, 200)
        self.assertNotIn("hash", json.dumps(listado))
        self.assertNotIn("salt", json.dumps(listado))
        self.assertEqual(self.pedir(usuarios + "/prueba/rol", {"rol": "operador"})[0], 200)
        self.assertEqual(self.pedir(usuarios + "/prueba", {"nombre": "Prueba editada", "role": "operador"})[0], 200)
        self.assertEqual(self.pedir(usuarios + "/prueba/activo", {"activo": False})[0], 200)
        self.assertFalse(self.panel.d.buscar_usuario("prueba")["activo"])
        self.assertEqual(self.pedir(usuarios + "/prueba/activo", {"activo": True})[0], 200)
        self.assertEqual(self.pedir(usuarios + "/prueba", {}, "DELETE")[0], 200)
        rol = "/api/v1/roles/lectura"
        self.assertEqual(self.pedir(rol, {"permisos": ["resumen.ver"]})[0], 200)
        self.assertEqual(self.pedir(rol, {}, "GET")[1]["permisos"], ["resumen.ver"])
        confianza = "/api/v1/ajustes/confianza"
        self.assertEqual(self.pedir(confianza, {}, "GET")[0], 200)
        self.assertEqual(self.pedir(confianza, {"ip": "no es una ip"}, "POST")[0], 422)
        with patch.object(self.panel.d, "ip_en_lista", return_value=True):
            self.assertEqual(self.pedir(confianza, {"ip": "192.0.2.0/24", "nota": "Prueba"}, "POST")[0], 200)
            self.assertEqual(self.pedir(confianza, {"ip": "192.0.2.0/24"}, "DELETE")[0], 200)
        with patch.object(self.panel.d, "LOGIN_FAILS", {"192.0.2.5": [8, 0, {}]}):
            self.assertEqual(self.pedir(confianza + "/desbloquear", {"ip": "192.0.2.5"}, "POST")[0], 200)

    def test_feeds_y_telegram_sin_revelar_secretos(self):
        d = self.panel.d
        feeds = "/api/v1/ajustes/feeds"
        with patch.object(d, "feeds_auth_probar", return_value=(True, "válida")), \
             patch.object(d, "aidb_probar", return_value=(True, "válida")), \
             patch.object(d, "groq_probar", return_value=(True, "válida", ["modelo"])), \
             patch.object(d, "probar_clave", return_value=("valida", "válida", False)), \
             patch.object(d, "actualizar_feeds_async"), \
             patch.object(d, "telegram_probar", return_value=(True, "válido", "bot_ejemplo")), \
             patch.object(d, "telegram_chat_probar", return_value=(True, "válido")), \
             patch.object(d, "telegram_detectar_chats", return_value=([{"id": "123"}], "listo")), \
             patch.object(d, "telegram_enviar_prueba", return_value=(True, "enviado")):
            self.assertEqual(self.pedir(feeds + "/authkey", {"clave": "auth-ejemplo"})[0], 200)
            self.assertEqual(self.pedir(feeds + "/aidb", {"clave": "clave-ejemplo"})[0], 200)
            self.assertEqual(self.pedir(feeds + "/groq", {"clave": "gsk_ejemplo", "modelo": "modelo"})[0], 200)
            self.assertEqual(self.pedir(feeds + "/reportar", {"reportar": True})[0], 200)
            self.assertEqual(self.pedir(feeds + "/probar", {"servicio": "aidb"}, "POST")[0], 200)
            self.assertEqual(self.pedir(feeds + "/actualizar", {}, "POST")[0], 200)
            estado, datos = self.pedir(feeds, {}, "GET")
            self.assertEqual(estado, 200)
            self.assertNotIn("clave-ejemplo", json.dumps(datos))
            self.assertNotIn("gsk_ejemplo", json.dumps(datos))
            telegram = "/api/v1/ajustes/telegram"
            self.assertEqual(self.pedir(telegram, {"token": "123456:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghi", "chat": "123"})[0], 200)
            self.assertEqual(self.pedir(telegram + "/detectar", {}, "POST")[0], 200)
            self.assertEqual(self.pedir(telegram + "/prueba", {}, "POST")[0], 200)
            self.assertNotIn("ABCDEFGHIJKLMNOPQRSTUVWXYZ", json.dumps(self.pedir(telegram, {}, "GET")[1]))
            self.assertEqual(self.pedir(telegram, {"avisar_phishing": False})[0], 200)
            self.assertFalse(self.pedir(telegram, {}, "GET")[1]["avisar_phishing"])
            self.assertEqual(self.pedir(telegram, {"avisar_phishing": "no"})[0], 422)

    def test_modelos_groq(self):
        d = self.panel.d
        ruta = "/api/v1/ajustes/feeds/groq/modelos"
        ms = [{"id": "llama-3.3-70b-versatile", "dueno": "Meta", "contexto": 131072}]
        with patch.object(d, "groq_modelos_detalle", return_value=(True, "1 modelos disponibles.", ms)) as det, \
             patch.object(d, "groq_modelo", return_value="llama-3.3-70b-versatile"):
            estado, datos = self.pedir(ruta, {}, "POST")
            self.assertEqual(estado, 200)
            self.assertEqual((datos["ok"], datos["modelos"], datos["actual"]), (True, ms, "llama-3.3-70b-versatile"))
            det.assert_called_with("")                                   # la guardada
            self.assertEqual(self.pedir(ruta, {"clave": "gsk_nueva-ejemplo"}, "POST")[0], 200)
            det.assert_called_with("gsk_nueva-ejemplo")                  # la que se está escribiendo
            self.assertEqual(self.pedir(ruta, {"clave": "otra-cosa"}, "POST")[0], 422)
        with patch.object(d, "groq_modelos_detalle", return_value=(None, "sin red", [])):
            estado, datos = self.pedir(ruta, {}, "POST")
            self.assertEqual((estado, datos["ok"], datos["modelos"]), (200, False, []))

    def test_nunca_dns_ids(self):
        ruta = "/api/v1/ajustes/dns-ids/nunca"
        with patch.object(self.panel.d, "_dns_ids_recargar_async"), patch.object(self.panel.d, "bitacora") as bitacora:
            codigo, datos = self.pedir(ruta, {"dominio": "google.com"}, "POST")
            self.assertEqual(codigo, 422)
            self.assertIn("ya está en la lista de serie", json.dumps(datos, ensure_ascii=False))
            self.assertEqual(self.pedir(ruta, {"dominio": "Protegido.Ejemplo.Test.", "nota": "prueba"}, "POST")[0], 200)
            self.assertEqual(self.pedir(ruta, {"dominio": "protegido.ejemplo.test"}, "POST")[0], 422)
            self.assertEqual(self.pedir(ruta, {"dominio": "*.ejemplo.test"}, "POST")[0], 422)
            self.assertEqual(self.pedir(ruta, {"dominio": "otro.ejemplo.test", "nota": "x" * 201}, "POST")[0], 422)
            self.assertEqual(self.pedir(ruta + "/com", {}, "DELETE")[0], 422)
            self.assertEqual(self.pedir(ruta + "/ausente.ejemplo.test", {}, "DELETE")[0], 404)
            self.assertEqual(self.pedir(ruta + "/protegido.ejemplo.test", {}, "DELETE")[0], 200)
            bitacora.assert_any_call("CONFIG-DNS-IDS", "nunca +protegido.ejemplo.test")
            bitacora.assert_any_call("CONFIG-DNS-IDS", "nunca -protegido.ejemplo.test")

    def test_dns_ids_y_mikrotik(self):
        dns = "/api/v1/ajustes/dns-ids"
        punto = {"pid": "p001", "nombre": "norte", "sensor": "100.64.1.1"}
        with patch.object(self.panel.d, "_dns_ids_estado_real", return_value=True), \
                patch.object(self.panel.d, "_dns_ids_puntos", return_value=[punto]):
            estado, datos = self.pedir(dns, {}, "GET")
        self.assertEqual(estado, 200)
        self.assertIs(datos["estado"]["propio_real"], True)
        self.assertEqual(datos["puntos"], [punto])
        self.assertEqual(datos["fuentes"][0]["id"], "feeds")
        self.assertEqual(datos["fuentes"][1]["id"], "phishing")
        self.assertEqual(datos["fuentes"][2]["id"], "ia")
        self.assertEqual(datos["fuentes"][3]["id"], "hagezi-tif-medium")
        self.assertEqual(self.pedir(dns + "/activo", {"activo": False})[0], 200)
        with patch.object(self.panel.d.puntos_web, "cliente") as cliente:
            cliente.return_value.pedir.return_value = {"ok": True}
            self.assertEqual(self.pedir(dns + "/propio", {"activo": False})[0], 200)
        with patch.object(self.panel.d, "_dns_ids_recargar", return_value=True), \
                patch.object(self.panel.d, "_dns_ids_recargar_async", return_value=True) as recarga, \
                patch.object(self.panel.d, "_dns_ids_descargar_async") as descarga, \
                patch.object(self.panel.d, "bitacora") as bitacora:
            listas = dns + "/listas"
            self.assertEqual(self.pedir(listas, {"nombre": "", "url": "https://example.com"}, "POST")[0], 422)
            self.assertEqual(self.pedir(listas, {"nombre": "Ejemplo", "url": "file:///tmp/lista"}, "POST")[0], 422)
            estado, datos = self.pedir(listas, {"nombre": "Ejemplo", "url": "https://example.com/lista"}, "POST")
            self.assertEqual(estado, 200)
            self.assertEqual(datos["fuente"]["estado"], "pendiente")
            ident = datos["fuente"]["id"]
            self.assertEqual(self.pedir(listas, {"nombre": "ejemplo", "url": "https://example.com"}, "POST")[0], 422)
            self.assertEqual(self.pedir(listas + "/" + ident, {"activa": False})[0], 200)
            self.assertEqual(self.pedir(listas + "/feeds", {"activa": False})[0], 200)
            self.assertEqual(self.pedir(listas + "/phishing", {"activa": False})[0], 200)
            self.assertEqual(self.pedir(listas + "/hagezi-tif-medium", {}, "DELETE")[0], 422)
            self.assertEqual(self.pedir(listas + "/ausente", {}, "DELETE")[0], 404)
            self.assertEqual(self.pedir(listas + "/" + ident, {}, "DELETE")[0], 200)
            self.assertEqual(self.pedir(listas + "/actualizar", {}, "POST")[0], 200)
            descarga.assert_any_call(forzar=True)
            self.assertEqual(recarga.call_count, 5)
            self.assertTrue(any("Ejemplo" in c.args[1] for c in bitacora.call_args_list if c.args[0] == "CONFIG-DNS-IDS"))
            # disco que no deja guardar: error controlado, no un 500 sin mensaje
            with patch.object(self.panel.d.dns_ids, "guardar", side_effect=OSError("solo lectura")):
                estado, datos = self.pedir(listas, {"nombre": "Otra", "url": "https://example.com/otra"}, "POST")
                self.assertEqual((estado, datos["codigo"]), (500, "INTERNO"))
                self.assertIn("disco", datos["mensaje"])
                self.assertEqual(self.pedir(listas + "/feeds", {"activa": True})[0], 500)
        # SSRF: listas que apuntan a la red interna (la resolución es falsa: sin Internet)
        internas = {"local.example": "127.0.0.1", "privada.example": "10.20.30.40",
                    "cgnat.example": "100.64.9.9"}

        def resolver(host, puerto):
            import socket
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (internas.get(host, "93.184.215.14"), puerto))]
        with patch.object(self.panel.d, "_dns_ids_recargar_async", return_value=True), \
                patch.object(self.panel.d, "_dns_ids_descargar_async"), \
                patch.object(self.panel.d.dns_ids, "_resolver", side_effect=resolver):
            listas = dns + "/listas"
            for host in list(internas) + ["169.254.169.254", "[::1]"]:
                estado, datos = self.pedir(listas, {"nombre": "Int " + host, "url": "http://%s/l" % host}, "POST")
                self.assertEqual((estado, datos.get("codigo")), (422, "DATOS_INVALIDOS"), (host, datos))
                self.assertEqual(datos["mensaje"], "La URL apunta a una red interna.")
            estado, datos = self.pedir(listas, {"nombre": "x" * 81, "url": "https://lista.example/l"}, "POST")
            self.assertEqual(estado, 422)
            estado, datos = self.pedir(listas, {"nombre": "Larga", "url": "https://lista.example/" + "a" * 2050}, "POST")
            self.assertEqual(estado, 422)
        self.assertEqual(self.pedir(dns + "/token", {}, "POST")[0], 404)
        self.assertEqual(self.pedir(dns + "/decidir", {}, "POST")[0], 404)
        mk = "/api/v1/ajustes/mikrotik"
        self.assertEqual(self.pedir(mk, {}, "GET")[0], 200)
        self.assertEqual(self.pedir(mk, {"doble": True})[0], 200)
        with patch.object(self.panel.d, "_router_de_pid", return_value=None):
            estado, datos = self.pedir(mk + "/reglas/estado?rid=p001", {}, "GET")
            self.assertEqual(estado, 200)
            self.assertFalse(datos["ok"])
            for accion in ("aplicar", "quitar", "verificar"):
                estado, datos = self.pedir(mk + "/reglas/" + accion, {"rid": "p001", "cat": "desconocida"}, "POST")
                self.assertEqual(estado, 200)
                self.assertIn("texto", datos)
            self.assertEqual(self.pedir(mk + "/listas/recargar", {"rid": "p001"}, "POST")[0], 200)
            self.assertEqual(self.pedir(mk + "/reglas/ver?cat=desconocida", {}, "GET")[0], 200)
            estado, datos = self.pedir(mk + "/reglas/plan", {"rid": "p001", "cat": "atacantes"}, "POST")
            self.assertEqual(estado, 200)
            self.assertFalse(datos["ok"])

    def test_mikrotik_atacantes_por_punto(self):
        d = self.panel.d
        routers = [{"id": "p001", "nombre": "norte", "ENABLED": "1", "USER": "ids-api", "PASS": "secreto"},
                   {"id": "p002", "nombre": "sur", "ENABLED": "0"}]
        with patch.object(d, "cargar_routers", return_value=routers), \
             patch.object(d, "atacantes_api_lista", side_effect=lambda pid, r=None: pid == "p001"), \
             patch.object(d, "atacantes_modo", side_effect=lambda pid: "auto" if pid == "p001" else ""), \
             patch.object(d, "atacantes_enviados", side_effect=lambda pid=None: {"p001|198.51.100.7": {}}
                          if pid == "p001" else {}):
            estado, datos = self.pedir("/api/v1/ajustes/mikrotik", {}, "GET")
        self.assertEqual(estado, 200)
        self.assertEqual(datos["atacantes_puntos"], [
            {"id": "p001", "nombre": "norte", "modo": "auto", "api": "lista", "en_router": 1},
            {"id": "p002", "nombre": "sur", "modo": "", "api": "falta_clave", "en_router": 0}])
        self.assertEqual(datos["atacantes_lista"], d.BL_LISTA)
        self.assertNotIn("secreto", json.dumps(datos))

    def test_actualizacion_y_reglas(self):
        d = self.panel.d
        actualizacion = "/api/v1/actualizacion"
        with patch.object(d, "act_busqueda", return_value={}), \
             patch.object(d, "act_avance", return_value={}), \
             patch.object(d, "act_buscar_ahora", return_value={"disponible": False}), \
             patch.object(d, "act_pedir", return_value=("operacion-ejemplo", {"codigo": "ACEPTADA"})) as pedir, \
             patch.object(d, "accion_actualizar_reglas", return_value=True):
            self.assertEqual(self.pedir(actualizacion, {}, "GET")[0], 200)
            self.assertEqual(self.pedir(actualizacion + "/buscar", {}, "POST")[0], 200)
            self.assertEqual(self.pedir(actualizacion + "/pedir", {"commit": "a" * 40}, "POST")[0], 202)
            pedir.assert_called_once()
            self.assertEqual(self.pedir("/api/v1/ajustes/reglas/actualizar", {}, "POST")[0], 200)

    def test_mikrotik_ejecuta_acciones_en_el_router_elegido(self):
        d = self.panel.d
        mk = "/api/v1/ajustes/mikrotik"
        router = {"id": "p001", "nombre": "Ejemplo", "USER": "usuario", "PASS": "clave"}
        plan = {"cambios": 1, "accion": "nada", "lista": "ejemplo", "aviso": "",
                "verificacion": [], "rsc": ["/ip firewall filter print"]}
        with patch.object(d, "_router_de_pid", return_value=router), \
             patch.object(d, "plan_reglas", return_value=plan) as planificar, \
             patch.object(d, "aplicar_reglas", return_value=(True, "aplicadas", {})) as aplicar, \
             patch.object(d, "quitar_reglas", return_value=(True, "quitadas", {})) as quitar, \
             patch.object(d, "recargar_listas", return_value=(True, "recargadas")) as recargar, \
             patch.object(d, "atacantes_modo", return_value=True), \
             patch.object(d, "cerrojo_operacion", side_effect=lambda *a: nullcontext()), \
             patch.object(d, "bitacora") as bitacora:
            cuerpo = {"rid": "p001", "cat": "atacantes"}
            for accion in ("plan", "aplicar", "quitar"):
                estado, datos = self.pedir(mk + "/reglas/" + accion, cuerpo, "POST")
                self.assertEqual(estado, 200)
                self.assertTrue(datos["ok"])
            self.assertTrue(self.pedir(mk + "/listas/recargar", {"rid": "p001"}, "POST")[1]["ok"])
            planificar.assert_called_once_with(router, "atacantes")
            aplicar.assert_called_once()
            quitar.assert_called_once()
            recargar.assert_called_once()
            self.assertEqual(sum(c.args[0] == "REGLAS-ROUTER" for c in bitacora.call_args_list), 2)

    def test_descargas_y_permisos(self):
        d = self.panel.d
        with patch.object(d, "destinos_rsc", return_value="destinos de ejemplo"), \
             patch.object(d, "blocklist_rsc", return_value="lista de ejemplo"):
            destinos = self.panel.pedir("GET", "/api/v1/mikrotik/destinos.rsc", cookie=self.cookie)
            lista = self.panel.pedir("GET", "/api/v1/mikrotik/blocklist.rsc", cookie=self.cookie)
        self.assertEqual((destinos.status, destinos.texto), (200, "destinos de ejemplo"))
        self.assertEqual((lista.status, lista.texto), (200, "lista de ejemplo"))
        self.cookie = self.panel.entrar("luis")
        self.assertEqual(self.pedir("/api/v1/usuarios", {}, "GET")[0], 403)
        self.assertEqual(self.pedir("/api/v1/roles/lectura", {}, "GET")[0], 403)
        self.assertEqual(self.pedir("/api/v1/ajustes/empresa", {}, "GET")[0], 403)

    def test_usuario_no_gestionable_no_aparece(self):
        d = self.panel.d
        usuario = {"user": "superior", "role": "admin", "nombre": "Ejemplo", "hash": "reservado"}
        cargar = d.cargar_usuarios
        with patch.object(d, "cargar_usuarios", side_effect=lambda: cargar() + [usuario]), \
             patch.object(d, "usuario_gestionable", return_value=False):
            estado, datos = self.pedir("/api/v1/usuarios", {}, "GET")
        self.assertEqual(estado, 200)
        self.assertEqual([u["user"] for u in datos["usuarios"]], ["ana"])

    def test_rutas_antiguas_invocan_acciones_y_conservan_respuesta(self):
        d = self.panel.d
        with patch.object(d, "perfil_page", return_value="Aviso de ejemplo") as pagina, \
             patch.object(d, "accion_perfil", return_value=("pagina", "guardado", True)) as perfil, \
             patch.object(d, "accion_resolutores", return_value=1) as dns, \
             patch.object(d, "accion_post_ajustes", return_value=("pagina", "guardado", True)) as ajustes, \
             patch.object(d, "accion_mikrotik", side_effect=[("pagina", "guardado", True),
                                                             ("texto", "OK ejemplo"),
                                                             ("estado", {"botnet": {"estado": "ninguna"}})]) as mikrotik:
            respuesta = self.panel.pedir("POST", "/perfil", {"accion": "mi_foto", "avatar": "x"}, self.cookie)
            self.assertEqual((respuesta.status, respuesta.texto), (200, "Aviso de ejemplo"))
            perfil.assert_called_once()
            pagina.assert_called_with("guardado", ok=True)
            respuesta = self.panel.pedir("POST", "/dns", {"resolutores": "192.0.2.1"}, self.cookie)
            self.assertEqual((respuesta.status, respuesta.texto), (200, "Aviso de ejemplo"))
            dns.assert_called_once_with("192.0.2.1")
            pagina.assert_called_with("Resolutores DNS guardados (1). Las consultas maliciosas a ellos "
                                     "cuentan contra el CPE, no como ataque al DNS; se nota en el próximo reporte.",
                                     ok=True)
            respuesta = self.panel.pedir("POST", "/feeds/groq", {"groqkey": ""}, self.cookie)
            self.assertEqual((respuesta.status, respuesta.texto), (200, "Aviso de ejemplo"))
            self.assertEqual(ajustes.call_args.args[1], "/feeds/groq")
            pagina.assert_called_with("guardado", ok=True)
            respuesta = self.panel.pedir("POST", "/mikrotik", {}, self.cookie)
            self.assertEqual((respuesta.status, respuesta.texto), (200, "Aviso de ejemplo"))
            pagina.assert_called_with("guardado", ok=True)
            respuesta = self.panel.pedir("POST", "/mikrotik/reglas/plan", {"cat": "botnet"}, self.cookie)
            self.assertEqual((respuesta.status, respuesta.texto), (200, "OK ejemplo"))
            self.assertEqual(mikrotik.call_args.args[1], "/mikrotik/reglas/plan")
            respuesta = self.panel.pedir("POST", "/mikrotik/reglas/estado", {"rid": "p001"}, self.cookie)
            self.assertEqual(respuesta.status, 200)
            self.assertEqual(json.loads(respuesta.texto), {"botnet": {"estado": "ninguna"}})
