"""Ajustes > Reputacion: como sacar cada clave (enlaces comprobados) y validacion de cada una.

Tipo: correccion de defecto + capacidad nueva (el user, 2026-10-14: «no manda los link donde se
deben crear las api», «que valide bien los link para crear cuentas y api y que valide los token»).
  - Cada servicio tiene su bloque con pasos y botones a la pagina exacta; el panel solo enlaza las
    direcciones de FEEDS_ENLACES (la de AbuseIPDB que habia, /account/api, daba 404; ahora
    /account/api/keys, la que paso el user).
  - Telegram: antes solo se miraba la FORMA del token; ahora getMe (token) y getChat (chat) antes
    de guardar, y «Detectar Chat ID» (getUpdates) para no leer JSON a mano.
  - Una clave pegada en el campo de otro servicio se rechaza con un mensaje que lo dice.
Sin red: la Bot API y las validaciones se simulan. Con IDS_PRUEBAS_RED=1 se comprueba ademas que
cada enlace responde 200 de verdad.
"""
import json
import os
import re
import sys
import unittest
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_f1_cuarentena import Panel  # noqa: E402

TOK = "123456789:" + "B" * 35
CHAT = "-1001234567890"


class Bloques(unittest.TestCase):
    def setUp(self):
        self.p = Panel(http=True)
        self.addCleanup(self.p.cerrar)
        self.d = self.p.d
        _s, _c, h = self.p.pedir("GET", "/ajustes")
        i = h.index("<h2>Reputación / feeds</h2>")
        self.card = h[i:h.index("</section>", i)]

    def test_solo_enlaces_comprobados_y_todos_presentes(self):
        enlaces = set(re.findall(r"href='(https?://[^']+)' target=_blank", self.card))
        self.assertEqual(enlaces, set(self.d.FEEDS_ENLACES.values()))
        self.assertNotIn("abuseipdb.com/account/api'", self.card)      # la que daba 404 (sin /keys)
        self.assertIn("https://www.abuseipdb.com/account/api/keys", enlaces)   # la que paso el user
        for url in enlaces:
            self.assertIn("href='%s' target=_blank rel='noopener noreferrer'" % url, self.card)

    def test_un_bloque_por_servicio_con_sus_pasos(self):
        for ident in ("feed-abusech", "feed-aidb", "feed-groq", "feed-telegram"):
            self.assertIn("<div class=fsrv id=%s>" % ident, self.card)
        self.assertEqual(self.card.count("<div class=fcomo>Cómo sacar la clave</div>"), 4)
        # la casilla de denunciar va en el bloque de AbuseIPDB, no debajo de Telegram
        aidb = self.card[self.card.index("id=feed-aidb"):self.card.index("id=feed-groq")]
        self.assertIn("name=reportar", aidb)
        self.assertIn("Detectar Chat ID", self.card[self.card.index("id=feed-telegram"):])

    def test_configurar_en_las_fuentes_sin_clave(self):
        """Cada fuente sin clave (tambien las variantes como threatfox-c2) lleva a su bloque."""
        self.d.cargar_feeds_meta = lambda: {"sources": {
            n: {"estado": "sin-clave"} for n in ("urlhaus", "threatfox-c2", "abuseipdb", "cins")}}
        _s, _c, h = self.p.pedir("GET", "/ajustes")
        filas = dict(re.findall(r"<tr><td class=mono>([a-z0-9-]+)</td><td>(.*?)</td>", h))
        self.assertIn("feed-abusech", filas["urlhaus"])
        self.assertIn("feed-abusech", filas["threatfox-c2"])
        self.assertIn("feed-aidb", filas["abuseipdb"])
        self.assertNotIn("Configurar", filas["cins"])       # no pide clave


class Telegram(unittest.TestCase):
    def setUp(self):
        self.p = Panel(http=True)
        self.addCleanup(self.p.cerrar)
        self.d = self.p.d
        self.llamadas = []
        self.resp = {}

        def falso(tok, metodo, params=None, timeout=12):
            self.llamadas.append(metodo)
            return self.resp.get(metodo, (False, "sin respuesta de Telegram", 0))
        self.d._tg_api = falso

    def guardar(self, **campos):
        return self.p.pedir("POST", "/telegram", campos)[2]

    def test_token_rechazado_no_se_guarda(self):
        self.resp["getMe"] = (False, "Unauthorized", 401)
        txt = self.guardar(tgtoken=TOK, tgchat=CHAT)
        self.assertIn("No se guardó", txt)
        self.assertIn("Telegram rechazó el token", txt)
        self.assertFalse(self.d.telegram_configurado())

    def test_chat_donde_el_bot_no_esta_no_se_guarda(self):
        self.resp["getMe"] = (True, {"username": "avisos_bot"}, 200)
        self.resp["getChat"] = (False, "Bad Request: chat not found", 400)
        txt = self.guardar(tgtoken=TOK, tgchat=CHAT)
        self.assertIn("el bot no tiene acceso a ese chat", txt)
        self.assertFalse(self.d.telegram_configurado())

    def test_token_y_chat_buenos_se_guardan_y_lo_dice(self):
        self.resp["getMe"] = (True, {"username": "avisos_bot"}, 200)
        self.resp["getChat"] = (True, {"id": int(CHAT), "title": "NOC", "type": "supergroup"}, 200)
        txt = self.guardar(tgtoken=TOK, tgchat=CHAT)
        self.assertIn("Telegram guardado", txt)
        self.assertIn("@avisos_bot", txt)
        self.assertIn("NOC", txt)
        self.assertEqual(self.d.telegram_token(), TOK)
        self.assertEqual(self.d.telegram_chat(), CHAT)

    def test_sin_red_se_guarda_y_avisa_que_no_se_comprobo(self):
        txt = self.guardar(tgtoken=TOK, tgchat=CHAT)
        self.assertIn("Telegram guardado", txt)
        self.assertIn("no se pudo comprobar", txt)

    def test_forma_mala_ni_pregunta(self):
        txt = self.guardar(tgtoken="no-es-un-token")
        self.assertIn("no parece un token de bot", txt)
        self.assertEqual(self.llamadas, [])

    def test_detectar_chat_id(self):
        self.resp["getUpdates"] = (True, [
            {"message": {"chat": {"id": 5551234, "first_name": "Ana", "type": "private"}}},
            {"message": {"chat": {"id": int(CHAT), "title": "NOC", "type": "supergroup"}}},
            {"message": {"chat": {"id": 5551234, "first_name": "Ana", "type": "private"}}}], 200)
        st, _c, txt = self.p.pedir("POST", "/telegram/detectar", {"tgtoken": TOK})
        j = json.loads(txt)
        self.assertTrue(j["ok"])
        self.assertEqual(sorted(c["id"] for c in j["chats"]), sorted(["5551234", CHAT]))
        self.resp["getUpdates"] = (True, [], 200)
        j = json.loads(self.p.pedir("POST", "/telegram/detectar", {"tgtoken": TOK})[2])
        self.assertFalse(j["ok"])
        self.assertIn("mándale un mensaje", j["msg"])
        self.resp["getUpdates"] = (False, "Conflict: webhook is active", 409)
        j = json.loads(self.p.pedir("POST", "/telegram/detectar", {"tgtoken": TOK})[2])
        self.assertIn("webhook", j["msg"])
        # solo administradores
        self.assertEqual(self.p.pedir("POST", "/telegram/detectar", {"tgtoken": TOK}, "olga")[0], 403)


class TelegramFacil(Telegram):
    """Telegram en 4 pasos con botones (el user, 2026-10-14: «eso para telegram debe ser algo
    facil»; sus notas: token de BotFather, getUpdates para el Chat ID y un sendMessage de prueba
    con curl). Ahora: Detectar da el enlace del bot y rellena el chat si solo hay uno, y «Enviar
    mensaje de prueba» hace el sendMessage sin curl."""

    def pedir_json(self, ruta, **campos):
        st, _c, txt = self.p.pedir("POST", ruta, campos)
        return st, json.loads(txt) if st == 200 else txt

    def test_mensaje_de_prueba(self):
        self.resp["sendMessage"] = (True, {"message_id": 7}, 200)
        st, j = self.pedir_json("/telegram/prueba", tgtoken=TOK, tgchat=CHAT)
        self.assertTrue(j["ok"])
        self.assertIn("mensaje enviado", j["msg"])
        self.assertIn("sendMessage", self.llamadas)
        self.assertFalse(self.d.telegram_configurado())             # probar no guarda nada
        self.resp["sendMessage"] = (False, "Bad Request: chat not found", 400)
        j = self.pedir_json("/telegram/prueba", tgtoken=TOK, tgchat=CHAT)[1]
        self.assertFalse(j["ok"])
        self.assertIn("no dejó escribir", j["msg"])
        self.assertIn("faltan", self.pedir_json("/telegram/prueba", tgtoken=TOK)[1]["msg"])
        self.assertEqual(self.p.pedir("POST", "/telegram/prueba", {"tgtoken": TOK, "tgchat": CHAT}, "olga")[0], 403)

    def test_detectar_da_el_bot_y_para_si_el_token_no_vale(self):
        self.resp["getMe"] = (True, {"username": "avisos_bot"}, 200)
        self.resp["getUpdates"] = (True, [{"message": {"chat": {"id": 5551234, "first_name": "Ana",
                                                                "type": "private"}}}], 200)
        j = self.pedir_json("/telegram/detectar", tgtoken=TOK)[1]
        self.assertEqual((j["ok"], j["bot"], len(j["chats"])), (True, "avisos_bot", 1))
        self.resp["getMe"] = (False, "Unauthorized", 401)
        self.llamadas.clear()
        j = self.pedir_json("/telegram/detectar", tgtoken=TOK)[1]
        self.assertFalse(j["ok"])
        self.assertIn("rechazó el token", j["msg"])
        self.assertNotIn("getUpdates", self.llamadas)

    def test_los_botones_y_la_ayuda_del_chat_id(self):
        _s, _c, h = self.p.pedir("GET", "/ajustes")
        tg = h[h.index("id=feed-telegram"):]
        for txt in ("tgDetectar(this)'>Detectar Chat ID</button>", "tgPrueba(this)'>Enviar mensaje de prueba</button>",
                    "<b>Personal:</b> un número", "<b>Grupo:</b> empieza por"):
            self.assertIn(txt, tg)


class ActualizarSinRecargar(unittest.TestCase):
    """«Actualizar feeds ahora» ya no recarga Ajustes (el user, 2026-10-14: «como que palpita la web,
    veo que sube y regresa»): el boton lanza la corrida con ajax=1 y la tabla se refresca con
    GET /feeds/tabla mientras dura."""

    def setUp(self):
        self.p = Panel(http=True)
        self.addCleanup(self.p.cerrar)
        self.d = self.p.d
        self.lanzadas = []
        self.d.actualizar_feeds_async = lambda: self.lanzadas.append(1) or True
        self.d.cargar_feeds_meta = lambda: {"generated": 1792000000, "sources": {
            "cins": {"estado": "valido", "vigente": True, "count": 15000}}}

    def test_ajax_contesta_json_y_la_tabla_se_pide_sola(self):
        st, _c, txt = self.p.pedir("POST", "/feeds/actualizar", {"ajax": "1"})
        self.assertEqual(st, 200)
        self.assertTrue(json.loads(txt)["ok"])
        self.assertEqual(self.lanzadas, [1])
        st, _c, txt = self.p.pedir("GET", "/feeds/tabla")
        j = json.loads(txt)
        self.assertIn("<td class=mono>cins</td>", j["filas"])
        self.assertIn("15,000", j["filas"])
        self.assertFalse(j["corriendo"])
        # sin ajax (navegador sin JavaScript) sigue funcionando como antes
        txt = self.p.pedir("POST", "/feeds/actualizar", {})[2]
        self.assertIn("Actualizando feeds en segundo plano", txt)

    def test_el_boton_va_por_javascript_y_solo_admin(self):
        _s, _c, h = self.p.pedir("GET", "/ajustes")
        self.assertIn("onsubmit='return window.feedsAct?feedsAct(this):true'", h)
        self.assertIn("<tbody id=feedtb>", h)
        self.assertEqual(self.p.pedir("GET", "/feeds/tabla", quien="olga")[0], 403)


class CampoEquivocado(unittest.TestCase):
    def setUp(self):
        self.p = Panel(http=True)
        self.addCleanup(self.p.cerrar)
        self.d = self.p.d
        no = lambda *a, **k: self.fail("no deberia preguntar al servicio")   # noqa: E731
        self.d.feeds_auth_probar = no
        self.d.aidb_probar = no
        self.d.groq_probar = no

    def test_clave_de_otro_servicio_se_rechaza_explicandolo(self):
        txt = self.p.pedir("POST", "/feeds", {"authkey": "gsk_" + "x" * 40})[2]
        self.assertIn("parece la clave de Groq", txt)
        txt = self.p.pedir("POST", "/feeds/aidb", {"aidbkey": TOK})[2]
        self.assertIn("parece la clave de un bot de Telegram", txt)
        txt = self.p.pedir("POST", "/feeds/groq", {"groqkey": "a" * 80})[2]
        self.assertIn("las claves de Groq empiezan por gsk_", txt)


class Comprobar(unittest.TestCase):
    """«Comprobar» prueba la clave sin guardarla (la pegada, o la guardada con el campo vacio) y la
    etiqueta del bloque dice como salio la ultima comprobacion de la guardada, con fecha (el user,
    2026-10-14: «mejorar interfaz para verificar que si sean apis»)."""

    def setUp(self):
        self.p = Panel(http=True)
        self.addCleanup(self.p.cerrar)
        self.d = self.p.d
        self.resp = {"aidb": (True, "valida")}
        self.d.aidb_probar = lambda k: self.resp["aidb"]
        self.d.feeds_auth_probar = lambda k: (False, "abuse.ch rechazo la clave (unknown_auth_key)")
        self.lanzadas = []
        self.d.actualizar_feeds_async = lambda: self.lanzadas.append(1) or True

    def marca(self, auth):
        return os.path.join(self.d.nodos.FEEDS, "src", "forzar-" + auth)

    def test_guardada_valida_descarga_sus_indicadores_ya(self):
        """2026-12-24: «cuando se ponga comprobar y esté válida, que descargue los indicadores»."""
        self.p.pedir("POST", "/feeds/aidb", {"aidbkey": "c" * 80})          # guardar = forzar
        self.assertTrue(os.path.exists(self.marca("aidb")))
        os.remove(self.marca("aidb"))
        n = len(self.lanzadas)
        st, j = self.probar("aidb")                                          # la guardada, válida
        self.assertEqual(j["estado"], "valida")
        self.assertIn("se descargan sus indicadores ahora", j["msg"])
        self.assertTrue(os.path.exists(self.marca("aidb")))
        self.assertEqual(len(self.lanzadas), n + 1)
        os.remove(self.marca("aidb"))
        self.probar("aidb", "d" * 80)                                        # la pegada: no descarga
        self.resp["aidb"] = (False, "rechazada")
        self.probar("aidb")                                                  # inválida: tampoco
        self.assertFalse(os.path.exists(self.marca("aidb")))
        self.assertEqual(len(self.lanzadas), n + 1)

    def probar(self, servicio, clave="", quien="ana"):
        st, _c, txt = self.p.pedir("POST", "/feeds/probar", {"servicio": servicio, "clave": clave}, quien)
        return st, (json.loads(txt) if st == 200 else txt)

    def chip(self, ident):
        _s, _c, h = self.p.pedir("GET", "/ajustes")
        i = h.index("<div class=fsrv id=%s>" % ident)
        return h[i:h.index("</div>", i)]

    def test_la_pegada_se_comprueba_y_no_se_guarda(self):
        st, j = self.probar("aidb", "a" * 80)
        self.assertEqual((j["estado"], j["guardada"]), ("valida", False))
        self.assertFalse(self.d.aidb_configurada())
        self.assertNotIn("aidb", self.d.claves_estado())
        st, j = self.probar("abusech", "b" * 48)
        self.assertEqual(j["estado"], "invalida")
        self.assertIn("unknown_auth_key", j["msg"])

    def test_sin_clave_guardada_lo_dice(self):
        self.assertEqual(self.probar("aidb")[1]["estado"], "sin_clave")

    def test_la_etiqueta_dice_como_salio_la_ultima_comprobacion(self):
        self.assertIn("sin configurar", self.chip("feed-aidb"))
        self.p.pedir("POST", "/feeds/aidb", {"aidbkey": "c" * 80})        # se valida y se guarda
        self.assertIn("válida &middot; comprobada", self.chip("feed-aidb"))
        self.resp["aidb"] = (False, "AbuseIPDB rechazo la clave (HTTP 401)")  # la revocaron
        st, j = self.probar("aidb")                                          # comprobar la guardada
        self.assertEqual((j["estado"], j["guardada"]), ("invalida", True))
        self.assertIn("rechazada &middot;", self.chip("feed-aidb"))
        self.resp["aidb"] = (None, "no se pudo comprobar ahora (sin red?)")
        self.probar("aidb")
        self.assertIn("configurada &middot; sin comprobar", self.chip("feed-aidb"))
        self.p.pedir("POST", "/feeds/aidb", {"aidbkey": "BORRAR"})
        self.assertNotIn("aidb", self.d.claves_estado())

    def test_groq_sin_gsk_y_clave_de_otro_servicio(self):
        self.assertIn("gsk_", self.probar("groq", "x" * 50)[1]["msg"])
        j = self.probar("aidb", TOK)[1]
        self.assertEqual(j["estado"], "invalida")
        self.assertIn("Telegram", j["msg"])

    def test_boton_en_cada_bloque_y_solo_admin(self):
        _s, _c, h = self.p.pedir("GET", "/ajustes")
        for serv in ("abusech", "aidb", "groq", "telegram"):
            self.assertIn("fProbar(this,'%s')\">Comprobar</button>" % serv, h)
        self.assertEqual(self.probar("aidb", "a" * 80, "olga")[0], 403)
        self.assertEqual(self.probar("nada", "x")[1]["estado"], "invalida")


class ModeloDeGroqEnUnaLinea(unittest.TestCase):
    """Correccion de defecto (2026-10-18): el modelo de Groq se guardaba tal cual en feeds.conf, y un
    salto de linea en el campo anadia lineas propias (p. ej. URLHAUS_URL=, que feeds_update usaba con
    la clave de abuse.ch). Ahora no se guarda nada; un nombre normal se guarda igual que antes."""

    MALO = "llama\nURLHAUS_URL=https://attacker.example/x\r\nABUSEIPDB_URL=http://attacker.example/y"

    def setUp(self):
        self.p = Panel(http=True)
        self.addCleanup(self.p.cerrar)
        self.d = self.p.d
        self.d.groq_modelos = lambda key="": []          # sin red: el campo del modelo queda de texto
        self.d.groq_probar = lambda k: (None, "no se pudo comprobar ahora (sin red?)", [])
        self.assertTrue(self.d.groq_set("gsk_" + "x" * 40))

    def conf(self):
        with open(self.d.FEEDS_CONF, encoding="utf-8") as f:
            return f.read()

    def test_un_salto_de_linea_no_cuela_lineas(self):
        # solo el modelo, o con una clave nueva que Groq no puede validar (sin lista de modelos)
        for k in ("", "gsk_" + "y" * 40):
            txt = self.p.pedir("POST", "/feeds/groq", {"groqkey": k, "groqmodel": self.MALO})[2]
            self.assertIn("tiene que ir en una sola línea", txt)
            self.assertNotIn("_URL=", self.conf())
        self.assertEqual(self.d.groq_modelo(), "")
        self.assertEqual(self.d.groq_key(), "gsk_" + "x" * 40)          # la clave de antes sigue
        self.assertFalse(self.d._feeds_conf_set("GROQ_MODEL", self.MALO))   # tampoco por debajo
        self.assertNotIn("_URL=", self.conf())

    def test_un_nombre_normal_se_guarda_como_siempre(self):
        txt = self.p.pedir("POST", "/feeds/groq", {"groqkey": "", "groqmodel": "llama-3.3-70b-versatile"})[2]
        self.assertIn("Modelo de Groq guardado: llama-3.3-70b-versatile", txt)
        self.assertEqual(self.d.groq_modelo(), "llama-3.3-70b-versatile")


    def test_un_modelo_que_la_cuenta_no_tiene_no_se_guarda(self):
        """2026-12-24: el modelo se elige de la lista de Groq; uno que no está fallaría en la
        primera consulta. Sin lista (Groq no contesta) se guarda igual, como antes."""
        self.d.groq_modelos = lambda key="": ["llama-3.3-70b-versatile"]
        txt = self.p.pedir("POST", "/feeds/groq", {"groqkey": "", "groqmodel": "inventado-1b"})[2]
        self.assertIn("no tiene el modelo «inventado-1b»", txt)
        self.assertEqual(self.d.groq_modelo(), "")
        txt = self.p.pedir("POST", "/feeds/groq", {"groqkey": "", "groqmodel": "llama-3.3-70b-versatile"})[2]
        self.assertIn("Modelo de Groq guardado", txt)


class ListaDeModelosDeGroq(unittest.TestCase):
    """GET /openai/v1/models de Groq -> los modelos para elegir: sin inactivos ni de audio."""

    def setUp(self):
        self.p = Panel()
        self.addCleanup(self.p.cerrar)
        self.d = self.p.d

    def con_respuesta(self, cuerpo=None, error=None):
        d = self.d
        pedidas = []

        class R:
            def __init__(self, b):
                self.b = b
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False
            def read(self, *a):
                return self.b

        def falso(req, timeout=None):
            pedidas.append(req)
            if error:
                raise error
            return R(json.dumps(cuerpo).encode())
        viejo = d.urllib.request.urlopen
        d.urllib.request.urlopen = falso
        self.addCleanup(setattr, d.urllib.request, "urlopen", viejo)
        return pedidas

    def test_filtra_y_ordena(self):
        pedidas = self.con_respuesta({"object": "list", "data": [
            {"id": "openai/gpt-oss-120b", "owned_by": "OpenAI", "active": True, "context_window": 131072},
            {"id": "llama-3.3-70b-versatile", "owned_by": "Meta", "active": True, "context_window": 131072},
            {"id": "whisper-large-v3", "owned_by": "OpenAI", "active": True, "context_window": 448},
            {"id": "playai-tts", "owned_by": "PlayAI", "active": True},
            {"id": "retirado-8b", "owned_by": "X", "active": False, "context_window": 8192},
            {"id": "sin-contexto", "owned_by": "Y"}, "basura", {"id": ""}]})
        ok, msg, ms = self.d.groq_modelos_detalle("gsk_" + "k" * 40)
        self.assertIs(ok, True)
        self.assertEqual([m["id"] for m in ms],
                         ["llama-3.3-70b-versatile", "openai/gpt-oss-120b", "sin-contexto"])
        self.assertEqual(ms[0], {"id": "llama-3.3-70b-versatile", "dueno": "Meta", "contexto": 131072})
        self.assertIsNone(ms[2]["contexto"])
        self.assertEqual(pedidas[0].full_url, "https://api.groq.com/openai/v1/models")
        self.assertEqual(pedidas[0].get_header("Authorization"), "Bearer gsk_" + "k" * 40)

    def test_sin_clave_y_clave_rechazada(self):
        self.assertIs(self.d.groq_modelos_detalle("")[0], False)        # no hay ninguna guardada
        self.con_respuesta(error=urllib.error.HTTPError("u", 401, "no", {}, None))
        ok, msg, ms = self.d.groq_modelos_detalle("gsk_" + "k" * 40)
        self.assertEqual((ok, ms), (False, []))
        self.assertIn("rechazó", msg)


@unittest.skipUnless(os.environ.get("IDS_PRUEBAS_RED") == "1", "sin red: IDS_PRUEBAS_RED=1 para comprobar los enlaces")
class EnlacesVivos(unittest.TestCase):
    def test_cada_enlace_responde(self):
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "panel2"))
        p = Panel()
        self.addCleanup(p.cerrar)
        # las que piden sesion: sin ella, abuse.ch da 401 y AbuseIPDB manda al login (200 tras seguirlo)
        con_sesion = {"abusech_perfil"}
        for nombre, url in p.d.FEEDS_ENLACES.items():
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            try:
                with urllib.request.urlopen(req, timeout=20) as r:
                    st = r.status
            except urllib.error.HTTPError as e:
                st = e.code
            self.assertIn(st, (200, 401) if nombre in con_sesion else (200,), "%s %s" % (nombre, url))


if __name__ == "__main__":
    unittest.main()
