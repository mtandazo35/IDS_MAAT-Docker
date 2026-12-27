"""feeds_update.py en el contenedor del panel (CONTRATO-F2 §8 y §10.3): rutas bajo IDS_PANEL_DIR, claves
cifradas con la clave maestra, sin dataset ni recarga de Suricata. Las fuentes se sirven desde un HTTP
local en 127.0.0.1 (feeds.conf permite cambiar cada URL): nada sale a internet."""

import ast
import contextlib
import http.server
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
LIB = REPO / "images" / "panel" / "rootfs" / "usr" / "local" / "lib" / "ids-panel"
SCRIPT = LIB / "feeds_update.py"
CLAVE_MAESTRA = "00112233445566778899aabbccddeeff" * 2
AIDB = "clave-aidb-de-prueba-7f3a"
ABUSECH = "clave-abusech-de-prueba-91c2"

HAY_CRYPTO = importlib.util.find_spec("cryptography") is not None


def cargar_secretos(ruta_clave):
    spec = importlib.util.spec_from_file_location("secretos_prueba_feeds", LIB / "secretos.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.ruta_clave = lambda: str(ruta_clave)      # secretos lee la ruta en cada uso
    return mod


class Servidor(http.server.BaseHTTPRequestHandler):
    """Fuentes falsas: cada ruta devuelve una lista; guarda las cabeceras recibidas."""
    vistas = []
    caidas = set()
    cuota = {}          # ruta -> X-RateLimit-Reset (epoch): responde 429 como AbuseIPDB
    cuerpos_extra = {}  # ruta -> cuerpo (pisa al de siempre)
    ultima_mod = {}     # ruta -> Last-Modified: lo manda y responde 304 a un If-Modified-Since igual
    etags = {}          # ruta -> ETag: con If-None-Match igual responde 304 (issue #20)

    def log_message(self, *a):
        pass

    def _responder(self):
        Servidor.vistas.append((self.path, dict(self.headers)))
        if self.path in Servidor.caidas:
            self.send_response(500)
            self.end_headers()
            return
        if self.path in Servidor.cuota:
            self.send_response(429)
            self.send_header("X-RateLimit-Limit", "5")
            self.send_header("X-RateLimit-Remaining", "0")
            self.send_header("X-RateLimit-Reset", str(Servidor.cuota[self.path]))
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        cuerpos = {
            "/feodo": "# feodo\n192.0.2.10\n",
            "/cins": "198.51.100.20\n",
            "/drop": "203.0.113.0/24 ; SBL1\n",
            # Spamhaus en JSON (issue #19): un objeto por línea + metadatos con «records»
            "/drop-v6": ('{"cidr": "2001:db8:dead::/48", "sblid": "SBL9", "rir": "ripencc"}\n'
                         '{"type": "metadata", "timestamp": 1798250000, "records": 1, "copyright": "x"}\n'),
            "/asndrop": ('{"asn": 64500, "rir": "arin", "domain": "malo.example", "cc": "ZZ", "asname": "X"}\n'
                         '{"asn": 64501, "rir": "arin", "domain": "otro.example", "cc": "ZZ", "asname": "Y"}\n'
                         '{"type": "metadata", "timestamp": 1798250000, "records": 2}\n'),
            "/aidb": "192.0.2.30\n",
            "/et": "192.0.2.40\n",
            "/tor": "192.0.2.50\n",
            "/tfx-api": json.dumps({"query_status": "ok", "data": [
                {"ioc_type": "ip:port", "ioc": "192.0.2.60:4444", "confidence_level": 90},
                {"ioc_type": "domain", "ioc": "C2dom.example.org", "confidence_level": 75},
                {"ioc_type": "domain", "ioc": "dudoso.example.org", "confidence_level": 20},
                {"ioc_type": "url", "ioc": "http://url.example.org/x", "confidence_level": 100}]}),
            # API de URLhaus (urls/recent): solo el dominio de las que siguen en linea
            "/urlhaus-api": json.dumps({"query_status": "ok", "urls": [
                {"url_status": "online", "host": "vivo.example.com", "url": "http://vivo.example.com/a"},
                {"url_status": "offline", "host": "muerto.example.com", "url": "http://muerto.example.com/b"},
                {"url_status": "online", "host": "192.0.2.77", "url": "http://192.0.2.77/c"},
                # plataformas compartidas: el dominio es de todos, no se marca
                {"url_status": "online", "host": "github.com", "url": "https://github.com/x/y/raw/z.exe"},
                {"url_status": "online", "host": "raw.githubusercontent.com", "url": "https://raw.githubusercontent.com/x"},
                {"url_status": "online", "host": "drive.google.com", "url": "https://drive.google.com/uc?id=1"}]}),
            "/urlhaus": "127.0.0.1 malo.example.com\n",
            "/threatfox": "127.0.0.1 c2.example.net\n",
            "/openphish": ("https://EJEMPLO-PHISH.test:443/ruta\nhttp://otro.ejemplo.test:8080/x\n"
                           "https://192.0.2.1/x\nhttps://[2001:db8::1]/x\nhttps://github.com/x\n"
                           "https://mal.ejemplo.test:puerto/x\n"),
            "/phishing-army": "# lista\notro-phish.test\nnotifications.googleapis.com\nx.storage.googleapis.com\n",
            # CIRCL (issue #21): manifest vacío de serie; las pruebas de test_feed_circl ponen eventos
            "/circl/manifest.json": "{}",
        }
        cuerpos.update(Servidor.cuerpos_extra)
        ruta = self.path.split("?")[0]
        lm = Servidor.ultima_mod.get(ruta)
        etag = Servidor.etags.get(ruta)
        if etag and self.headers.get("If-None-Match") == etag:
            self.send_response(304)
            self.send_header("ETag", etag)
            self.end_headers()
            return
        if lm and self.headers.get("If-Modified-Since") == lm:
            self.send_response(304)
            self.end_headers()
            return
        cuerpo = cuerpos.get(ruta, "").encode()
        self.send_response(200)
        if lm:
            self.send_header("Last-Modified", lm)
        if etag:
            self.send_header("ETag", etag)
        self.send_header("Content-Type", "application/json" if self.path.startswith(("/tfx", "/urlhaus-api"))
                         else "text/plain")
        self.send_header("Content-Length", str(len(cuerpo)))
        self.end_headers()
        self.wfile.write(cuerpo)

    do_GET = _responder

    def do_POST(self):
        largo = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(largo)
        self._responder()


@unittest.skipUnless(HAY_CRYPTO, "falta cryptography (python3-cryptography en la imagen)")
class Feeds(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Servidor)
        cls.hilo = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls.hilo.start()
        cls.base = "http://127.0.0.1:%d" % cls.srv.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def setUp(self):
        Servidor.vistas = []
        Servidor.caidas = set()
        Servidor.cuota = {}
        Servidor.cuerpos_extra = {}
        Servidor.ultima_mod = {}
        Servidor.etags = {}
        self.dir = Path(tempfile.mkdtemp(prefix="ids-feeds-"))
        self.panel = self.dir / "panel"
        (self.panel / "conf").mkdir(parents=True)
        self.clave = self.dir / "master_key"
        self.clave.write_text(CLAVE_MAESTRA + "\n", encoding="ascii")
        sec = cargar_secretos(self.clave)
        b = self.base
        conf = ["FEODO_URL=%s/feodo" % b, "CINS_URL=%s/cins" % b, "SPAMHAUS_DROP_URL=%s/drop" % b,
                "SPAMHAUS_DROP_V6_URL=%s/drop-v6" % b, "SPAMHAUS_ASNDROP_URL=%s/asndrop" % b,
                "ABUSEIPDB_URL=%s/aidb" % b, "ET_COMPROMISED_URL=%s/et" % b, "TOR_EXIT_URL=%s/tor" % b,
                "THREATFOX_API_URL=%s/tfx-api" % b, "URLHAUS_URL=%s/urlhaus" % b,
                "THREATFOX_URL=%s/threatfox" % b,
                "OPENPHISH_URL=%s/openphish" % b, "PHISHING_ARMY_URL=%s/phishing-army" % b,
                # issue #20: también las nuevas, al servidor local (si no, saldrían a internet)
                "IPSUM_URL=%s/ipsum" % b, "PHISHDB_URL=%s/phishdb" % b,
                "CIRCL_OSINT_URL=%s/circl/manifest.json" % b,
                "ABUSEIPDB_KEY=" + sec.cifrar(AIDB, "feeds:ABUSEIPDB_KEY"),
                "ABUSE_CH_AUTH_KEY=" + sec.cifrar(ABUSECH, "feeds:ABUSE_CH_AUTH_KEY")]
        (self.panel / "conf" / "feeds.conf").write_text("\n".join(conf) + "\n", encoding="utf-8")

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def correr(self, clave=True):
        env = dict(os.environ, IDS_PANEL_DIR=str(self.panel), IDS_DATOS=str(self.dir / "datos"),
                   IDS_RUN=str(self.dir / "run"), PYTHONDONTWRITEBYTECODE="1",
                   IDS_MASTER_KEY=str(self.clave if clave else self.dir / "no-existe"))
        env.pop("HTTP_PROXY", None)
        env.pop("http_proxy", None)
        env["NO_PROXY"] = "127.0.0.1"
        return subprocess.run([sys.executable, str(SCRIPT)], capture_output=True, text=True, env=env, timeout=120)

    def meta(self):
        return json.loads((self.panel / "feeds" / "reputation.meta").read_text(encoding="utf-8"))

    def test_escribe_en_feeds_del_panel_sin_dataset(self):
        """Adaptada (conservación + quitar lo del servidor viejo): reputation.lst, domains.lst y
        c2ports.lst con su fuente, en IDS_PANEL_DIR/feeds; no hay domains.dataset ni nada fuera
        del directorio del panel."""
        r = self.correr()
        self.assertEqual(r.returncode, 0, r.stderr)
        feeds = self.panel / "feeds"
        rep = (feeds / "reputation.lst").read_text(encoding="utf-8").splitlines()
        self.assertIn("192.0.2.10\tfeodo", rep)
        self.assertIn("203.0.113.0/24\tspamhaus-drop", rep)
        self.assertIn("192.0.2.60\tthreatfox-c2", rep)
        self.assertEqual((feeds / "c2ports.lst").read_text(encoding="utf-8"), "192.0.2.60:4444\tthreatfox-c2\n")
        dom = (feeds / "domains.lst").read_text(encoding="utf-8").splitlines()
        self.assertEqual(sorted(dom), ["c2.example.net\tthreatfox", "malo.example.com\turlhaus"])
        phishing = (feeds / "phishing.lst").read_text(encoding="utf-8").splitlines()
        self.assertEqual(sorted(phishing), ["ejemplo-phish.test\topenphish", "otro-phish.test\tphishing-army",
                                           "otro.ejemplo.test\topenphish"])
        self.assertEqual(self.meta()["total_phishing"], 3)
        self.assertFalse((feeds / "domains.dataset").exists())
        self.assertEqual(sorted(p.name for p in self.dir.iterdir()), ["master_key", "panel"])
        self.assertEqual(self.meta()["sources"]["abuseipdb"]["estado"], "valido")

    def test_phishing_caido_no_impide_las_demas_fuentes(self):
        Servidor.caidas.add("/openphish")
        self.assertEqual(self.correr().returncode, 0)
        feeds = self.panel / "feeds"
        self.assertIn("otro-phish.test\tphishing-army", (feeds / "phishing.lst").read_text(encoding="utf-8"))
        self.assertIn("malo.example.com\turlhaus", (feeds / "domains.lst").read_text(encoding="utf-8"))
        self.assertEqual(self.meta()["sources"]["openphish"]["estado"], "error")

    def test_filtra_plataformas_en_cache_anterior(self):
        self.assertEqual(self.correr().returncode, 0)
        archivo = self.panel / "feeds" / "src" / "phishing-army.lst"
        with archivo.open("a", encoding="utf-8") as f:
            f.write("notifications.googleapis.com\nx.storage.googleapis.com\n")
        self.assertEqual(self.correr().returncode, 0)
        salida = (self.panel / "feeds" / "phishing.lst").read_text(encoding="utf-8")
        self.assertNotIn("googleapis.com", salida)
        self.assertIn("otro-phish.test", salida)

    def test_urlhaus_y_threatfox_por_la_api(self):
        """2026-10-28: abuse.ch quito las descargas hostfile (410 Gone). URLhaus sale de la API
        urls/recent (dominio de las URLs en linea, sin IPs ni las caidas) y ThreatFox de get_iocs
        (dominios con confianza >= TFX_CONFIANZA_MIN; ni URLs ni ip:port)."""
        conf = self.panel / "conf" / "feeds.conf"
        txt = conf.read_text(encoding="utf-8")
        txt = txt.replace("URLHAUS_URL=%s/urlhaus\n" % self.base, "URLHAUS_URL=%s/urlhaus-api\n" % self.base)
        txt = txt.replace("THREATFOX_URL=%s/threatfox\n" % self.base, "THREATFOX_URL=%s/tfx-api\n" % self.base)
        conf.write_text(txt, encoding="utf-8")
        r = self.correr()
        self.assertEqual(r.returncode, 0, r.stderr)
        dom = (self.panel / "feeds" / "domains.lst").read_text(encoding="utf-8").splitlines()
        self.assertEqual(sorted(dom), ["c2dom.example.org\tthreatfox", "vivo.example.com\turlhaus"])
        src = self.meta()["sources"]
        self.assertEqual((src["urlhaus"]["estado"], src["urlhaus"]["count"]), ("valido", 1))
        self.assertEqual((src["threatfox"]["estado"], src["threatfox"]["count"]), ("valido", 1))
        # threatfox-c2 sigue igual con la misma respuesta: solo el ip:port
        self.assertEqual((self.panel / "feeds" / "c2ports.lst").read_text(encoding="utf-8"),
                         "192.0.2.60:4444\tthreatfox-c2\n")

    def pedidas(self, ruta):
        return sum(1 for r, _h in Servidor.vistas if r.split("?")[0] == ruta)

    # --- Spamhaus DROP en JSON, IPv6 y ASN-DROP (issue #19) ---------------------------------------
    DROP_V4 = ('{"cidr": "203.0.113.0/24", "sblid": "SBL1", "rir": "lacnic"}\n'
               '{"cidr": "198.51.100.0/25", "sblid": "SBL2", "rir": "arin"}\n'
               '{"type": "metadata", "timestamp": 1798250000, "records": 2, "copyright": "(c) Spamhaus"}\n')

    def envejecer(self, *fuentes, minutos=1441):
        """Como si la última descarga válida de esas fuentes fuera de hace `minutos`."""
        m = self.meta()
        for f in fuentes:
            m["sources"][f]["fetched_valid"] = int(time.time()) - minutos * 60
        (self.panel / "feeds" / "reputation.meta").write_text(json.dumps(m), encoding="utf-8")

    def test_spamhaus_json_v4_v6_y_asn(self):
        Servidor.cuerpos_extra = {"/drop": self.DROP_V4}
        r = self.correr()
        self.assertEqual(r.returncode, 0, r.stderr)
        feeds = self.panel / "feeds"
        rep = (feeds / "reputation.lst").read_text(encoding="utf-8").splitlines()
        self.assertIn("203.0.113.0/24\tspamhaus-drop", rep)
        self.assertIn("198.51.100.0/25\tspamhaus-drop", rep)
        self.assertIn("2001:db8:dead::/48\tspamhaus-drop-v6", rep)        # contexto, categoría propia
        self.assertFalse(any("AS64500" in x for x in rep))                  # un ASN no es una IP
        self.assertEqual((feeds / "asndrop.lst").read_text(encoding="utf-8").splitlines(),
                         ["AS64500\tspamhaus-asndrop", "AS64501\tspamhaus-asndrop"])
        src = self.meta()["sources"]
        self.assertEqual((src["spamhaus-drop"]["estado"], src["spamhaus-drop"]["count"],
                          src["spamhaus-drop"]["categoria"]), ("valido", 2, "infra-delictiva"))
        self.assertEqual(src["spamhaus-drop-v6"]["categoria"], "infra-delictiva-ipv6")
        self.assertEqual(src["spamhaus-asndrop"]["count"], 2)
        for f in ("spamhaus-drop", "spamhaus-drop-v6", "spamhaus-asndrop"):
            self.assertEqual(src[f]["atribucion"], "The Spamhaus Project")
        self.assertEqual(src["feodo"]["atribucion"], "")

    def test_spamhaus_records_que_no_cuadran_conserva_la_copia(self):
        """La lista solo vale entera: si la metadata no cuadra con las filas (descarga cortada) o
        falta, se descarta y queda la copia anterior, que sigue vigente hasta su caducidad."""
        Servidor.cuerpos_extra = {"/drop": self.DROP_V4}
        self.assertEqual(self.correr().returncode, 0)
        self.envejecer("spamhaus-drop")
        Servidor.cuerpos_extra = {"/drop": ('{"cidr": "192.0.2.0/24", "sblid": "SBL3"}\n'
                                            '{"type": "metadata", "timestamp": 1798260000, "records": 5}\n')}
        r = self.correr()
        self.assertEqual(r.returncode, 0, r.stderr)
        s = self.meta()["sources"]["spamhaus-drop"]
        self.assertEqual((s["estado"], s["count"], s["vigente"]), ("error", 2, True))
        self.assertGreaterEqual(s["reintento"], int(time.time()) + 3500)   # no antes de una hora
        rep = (self.panel / "feeds" / "reputation.lst").read_text(encoding="utf-8")
        self.assertIn("203.0.113.0/24\tspamhaus-drop", rep)
        self.assertNotIn("192.0.2.0/24", rep)
        # sin línea de metadatos, igual
        self.envejecer("spamhaus-drop")
        s0 = self.meta()["sources"]["spamhaus-drop"]["intentado"]
        m = self.meta(); m["sources"]["spamhaus-drop"]["reintento"] = 0
        (self.panel / "feeds" / "reputation.meta").write_text(json.dumps(m), encoding="utf-8")
        Servidor.cuerpos_extra = {"/drop": '{"cidr": "192.0.2.0/24", "sblid": "SBL3"}\n'}
        self.assertEqual(self.correr().returncode, 0)
        self.assertNotIn("192.0.2.0/24", (self.panel / "feeds" / "reputation.lst").read_text(encoding="utf-8"))
        self.assertGreaterEqual(self.meta()["sources"]["spamhaus-drop"]["intentado"], s0)

    def test_el_ciclo_baja_spamhaus_cuando_le_toca_y_no_antes(self):
        """Las fuentes nuevas van en el ciclo de siempre (el panel corre feeds_update cada 15 min):
        una vuelta las baja la primera vez, las siguientes no hasta pasar su intervalo (1440 min, como
        pide Spamhaus), y entonces sí."""
        rutas = ("/drop", "/drop-v6", "/asndrop")
        self.assertEqual(self.correr().returncode, 0)
        self.assertEqual([self.pedidas(r) for r in rutas], [1, 1, 1])
        self.assertEqual(self.correr().returncode, 0)                 # 15 min después: nada
        self.assertEqual([self.pedidas(r) for r in rutas], [1, 1, 1])
        self.envejecer("spamhaus-drop-v6", "spamhaus-asndrop", minutos=1430)   # aún no le toca
        self.assertEqual(self.correr().returncode, 0)
        self.assertEqual([self.pedidas(r) for r in rutas], [1, 1, 1])
        self.envejecer("spamhaus-drop-v6", "spamhaus-asndrop")        # pasaron 24 h: le toca
        self.assertEqual(self.correr().returncode, 0)
        self.assertEqual([self.pedidas(r) for r in rutas], [1, 2, 2])
        s = self.meta()["sources"]["spamhaus-drop-v6"]
        self.assertEqual((s["estado"], s["vigente"]), ("valido", True))

    def test_spamhaus_sin_cambios_responde_304_y_sigue_valida(self):
        lm = "Sat, 26 Dec 2026 08:00:00 GMT"
        Servidor.ultima_mod = {"/drop-v6": lm}
        self.assertEqual(self.correr().returncode, 0)
        s = self.meta()["sources"]["spamhaus-drop-v6"]
        self.assertEqual((s["estado"], s["last_modified"]), ("valido", lm))
        self.envejecer("spamhaus-drop-v6")
        antes = self.meta()["sources"]["spamhaus-drop-v6"]["fetched_valid"]
        self.assertEqual(self.correr().returncode, 0)
        self.assertEqual(self.pedidas("/drop-v6"), 2)
        cab = [h for r, h in Servidor.vistas if r == "/drop-v6"][-1]
        self.assertEqual(cab.get("If-Modified-Since"), lm)
        s = self.meta()["sources"]["spamhaus-drop-v6"]
        self.assertEqual((s["estado"], s["count"], s["vigente"]), ("valido", 1, True))
        self.assertGreater(s["fetched_valid"], antes)                 # la caducidad se renueva
        self.assertIn("2001:db8:dead::/48\tspamhaus-drop-v6",
                      (self.panel / "feeds" / "reputation.lst").read_text(encoding="utf-8"))

    def test_cuota_agotada_no_es_error_ni_se_repite(self):
        """2026-12-24 (.149): AbuseIPDB da 5 descargas al día de la blacklist. La fuente nunca había
        bajado bien, así que cada vuelta de 15 min la volvía a pedir, gastaba la cuota y quedaba en
        «error» con «Configurar», aunque la clave era válida. Ahora un 429 deja «cuota», guarda la
        hora de reinicio que manda el proveedor y no se pide hasta entonces."""
        reinicio = int(time.time()) + 5 * 3600
        Servidor.cuota = {"/aidb": reinicio}
        self.assertEqual(self.correr().returncode, 0)
        s = self.meta()["sources"]["abuseipdb"]
        self.assertEqual((s["estado"], s["reintento"], s["vigente"]), ("cuota", reinicio, False))
        self.assertEqual(self.pedidas("/aidb"), 1)
        self.assertEqual(self.correr().returncode, 0)
        self.assertEqual(self.pedidas("/aidb"), 1)                 # la segunda vuelta no la pide
        self.assertEqual(self.meta()["sources"]["abuseipdb"]["estado"], "cuota")
        # pasada la hora de reinicio, se vuelve a pedir y baja
        m = self.meta()
        m["sources"]["abuseipdb"]["reintento"] = int(time.time()) - 1
        (self.panel / "feeds" / "reputation.meta").write_text(json.dumps(m), encoding="utf-8")
        Servidor.cuota = {}
        self.assertEqual(self.correr().returncode, 0)
        self.assertEqual(self.pedidas("/aidb"), 2)
        s = self.meta()["sources"]["abuseipdb"]
        self.assertEqual((s["estado"], s["reintento"]), ("valido", 0))

    def test_clave_nueva_o_comprobada_salta_la_espera(self):
        """2026-12-24: con otra clave de AbuseIPDB seguía «reintenta 19:00» sin intentarlo: la espera
        era de la clave anterior. La marca src/forzar-aidb (la deja el panel al guardar o comprobar
        una clave válida) hace que esa vuelta la pida; se borra, y un 429 nuevo sí vuelve a esperar."""
        reinicio = int(time.time()) + 5 * 3600
        Servidor.cuota = {"/aidb": reinicio}
        self.assertEqual(self.correr().returncode, 0)
        self.assertEqual(self.pedidas("/aidb"), 1)
        Servidor.cuota = {}                                          # la cuenta nueva sí tiene
        marca = self.panel / "feeds" / "src" / "forzar-aidb"
        marca.write_text("1", encoding="utf-8")
        self.assertEqual(self.correr().returncode, 0)
        self.assertEqual(self.pedidas("/aidb"), 2)
        self.assertFalse(marca.exists())
        s = self.meta()["sources"]["abuseipdb"]
        self.assertEqual((s["estado"], s["reintento"]), ("valido", 0))
        # la marca de otra clave no toca a AbuseIPDB
        m = self.meta()
        m["sources"]["abuseipdb"].update(estado="cuota", reintento=reinicio, fetched_valid=0)
        (self.panel / "feeds" / "reputation.meta").write_text(json.dumps(m), encoding="utf-8")
        (self.panel / "feeds" / "src" / "forzar-abusech").write_text("1", encoding="utf-8")
        self.assertEqual(self.correr().returncode, 0)
        self.assertEqual(self.pedidas("/aidb"), 2)

    def test_cuota_con_lista_anterior_la_conserva(self):
        """Con una descarga válida anterior, un 429 deja el estado de antes y la lista sigue vigente."""
        self.assertEqual(self.correr().returncode, 0)
        m = self.meta()
        m["sources"]["abuseipdb"]["fetched_valid"] -= 49 * 3600    # fuera del intervalo mínimo (48 h)
        (self.panel / "feeds" / "reputation.meta").write_text(json.dumps(m), encoding="utf-8")
        Servidor.cuota = {"/aidb": int(time.time()) + 3600}
        self.assertEqual(self.correr().returncode, 0)
        s = self.meta()["sources"]["abuseipdb"]
        self.assertEqual((s["estado"], s["vigente"]), ("valido", True))
        self.assertGreater(s["reintento"], time.time())
        self.assertIn("192.0.2.30\tabuseipdb",
                      (self.panel / "feeds" / "reputation.lst").read_text(encoding="utf-8").splitlines())

    def test_abuseipdb_cada_48_horas(self):
        """2026-12-25: AbuseIPDB se baja cada 48 h (no cada 6) y la lista vale 72 h."""
        self.assertEqual(self.correr().returncode, 0)
        s = self.meta()["sources"]["abuseipdb"]
        self.assertEqual((s["estado"], s["ttl_horas"]), ("valido", 72))
        for horas, esperadas in ((47, 1), (49, 2)):
            m = self.meta()
            m["sources"]["abuseipdb"]["fetched_valid"] = int(time.time()) - horas * 3600
            (self.panel / "feeds" / "reputation.meta").write_text(json.dumps(m), encoding="utf-8")
            self.assertEqual(self.correr().returncode, 0)
            self.assertEqual(self.pedidas("/aidb"), esperadas, horas)
            self.assertTrue(self.meta()["sources"]["abuseipdb"]["vigente"], horas)

    def test_nunca_valida_espera_antes_de_reintentar(self):
        """Una fuente que nunca bajó bien no se repite en cada vuelta: una hora (las de cuota diaria,
        6 h aunque AbuseIPDB se baje cada 48 h)."""
        Servidor.caidas = {"/cins", "/aidb"}
        antes = time.time()
        self.assertEqual(self.correr().returncode, 0)
        src = self.meta()["sources"]
        self.assertEqual(src["cins"]["estado"], "error")
        self.assertAlmostEqual(src["cins"]["reintento"] - antes, 3600, delta=120)
        self.assertAlmostEqual(src["abuseipdb"]["reintento"] - antes, 6 * 3600, delta=120)
        Servidor.caidas = set()
        self.assertEqual(self.correr().returncode, 0)
        self.assertEqual((self.pedidas("/cins"), self.pedidas("/aidb")), (1, 1))

    def test_sin_clave_no_espera(self):
        """Sin clave no se pide nada ni se pone espera: al guardar la clave, la siguiente vuelta baja."""
        self.assertEqual(self.correr(clave=False).returncode, 0)
        self.assertEqual(self.meta()["sources"]["abuseipdb"]["reintento"], 0)

    def test_urlhaus_acumula_siete_dias(self):
        """La API de URLhaus solo da las 1000 últimas URLs (menos de una hora; el 24/12 casi todas en
        raw.githubusercontent.com, que no se marca): se acumulan los dominios de 7 días."""
        conf = self.panel / "conf" / "feeds.conf"
        conf.write_text(conf.read_text(encoding="utf-8").replace(
            "URLHAUS_URL=%s/urlhaus\n" % self.base, "URLHAUS_URL=%s/urlhaus-api\n" % self.base), encoding="utf-8")

        def api(*hosts):
            return json.dumps({"query_status": "ok", "urls": [
                {"url_status": "online", "host": h, "url": "http://%s/x" % h} for h in hosts]})
        Servidor.cuerpos_extra = {"/urlhaus-api": api("uno.example.com", "raw.githubusercontent.com")}
        self.assertEqual(self.correr().returncode, 0)
        acum = self.panel / "feeds" / "src" / "urlhaus.acum.json"
        visto = json.loads(acum.read_text(encoding="utf-8"))
        visto["viejo.example.com"] = int(time.time()) - 8 * 86400       # fuera de la ventana
        acum.write_text(json.dumps(visto), encoding="utf-8")
        m = self.meta()
        m["sources"]["urlhaus"]["fetched_valid"] -= 3600                  # fuera del intervalo (30 min)
        (self.panel / "feeds" / "reputation.meta").write_text(json.dumps(m), encoding="utf-8")
        # la siguiente solo trae lo compartido: el de antes sigue, el de hace 8 días no
        Servidor.cuerpos_extra = {"/urlhaus-api": api("dos.example.com", "raw.githubusercontent.com")}
        self.assertEqual(self.correr().returncode, 0)
        s = self.meta()["sources"]["urlhaus"]
        self.assertEqual((s["estado"], s["count"]), ("valido", 2))
        dom = (self.panel / "feeds" / "domains.lst").read_text(encoding="utf-8").splitlines()
        self.assertIn("uno.example.com\turlhaus", dom)
        self.assertIn("dos.example.com\turlhaus", dom)
        self.assertNotIn("viejo.example.com\turlhaus", dom)

    def test_urlhaus_con_error_de_la_api_no_pasa_por_valida(self):
        """Si la API responde con un error (clave, consulta), no se da por buena lo acumulado."""
        conf = self.panel / "conf" / "feeds.conf"
        conf.write_text(conf.read_text(encoding="utf-8").replace(
            "URLHAUS_URL=%s/urlhaus\n" % self.base, "URLHAUS_URL=%s/urlhaus-api\n" % self.base), encoding="utf-8")
        Servidor.cuerpos_extra = {"/urlhaus-api": json.dumps({"query_status": "unknown_auth_key"})}
        self.assertEqual(self.correr().returncode, 0)
        self.assertEqual(self.meta()["sources"]["urlhaus"]["estado"], "error")

    def test_sin_fuentes_vigentes_vacia_domains_lst(self):
        self.assertEqual(self.correr().returncode, 0)
        meta = self.meta()
        for nombre in ("urlhaus", "threatfox"):
            meta["sources"][nombre]["fetched_valid"] = 1
        (self.panel / "feeds" / "reputation.meta").write_text(json.dumps(meta), encoding="utf-8")
        Servidor.caidas.update({"/urlhaus", "/threatfox"})
        self.assertEqual(self.correr().returncode, 0)
        self.assertEqual((self.panel / "feeds" / "domains.lst").read_text(encoding="utf-8"), "")

    def test_por_defecto_apuntan_a_la_api(self):
        """Sin URL en feeds.conf, las dos fuentes de dominios van a la API (los hostfile dan 410)."""
        fuente = SCRIPT.read_text(encoding="utf-8")
        self.assertIn('"https://urlhaus-api.abuse.ch/v1/urls/recent/"', fuente)
        self.assertNotIn("/downloads/hostfile/", fuente)

    def test_claves_cifradas_se_descifran_y_no_salen(self):
        """Capacidad nueva (§10.3): la clave guardada cifrada se descifra (sus fuentes se bajan, no
        quedan sin-clave) y nunca sale en la salida ni en meta. (adaptada, 2026-10-18: aqui feeds.conf
        apunta las fuentes a un HTTP local, que no es su proveedor, asi que la clave ya no viaja; que
        llegue en la cabecera de su proveedor lo prueba ClaveSoloASuProveedor.)"""
        r = self.correr()
        self.assertEqual(r.returncode, 0, r.stderr)
        cab = {ruta.split("?")[0]: h for ruta, h in Servidor.vistas}
        src = self.meta()["sources"]
        for fuente in ("abuseipdb", "urlhaus", "threatfox-c2"):
            self.assertEqual(src[fuente]["estado"], "valido", fuente)
        self.assertNotIn("Key", cab["/aidb"])
        self.assertNotIn("Auth-Key", cab["/urlhaus"])
        self.assertNotIn("Auth-Key", cab["/tfx-api"])
        self.assertIn("fuera de su proveedor", r.stderr)
        self.assertNotIn("Key", cab["/feodo"])
        texto = r.stdout + r.stderr + (self.panel / "feeds" / "reputation.meta").read_text(encoding="utf-8")
        for secreto in (AIDB, ABUSECH):
            self.assertNotIn(secreto, texto)

    def test_sin_clave_maestra_sigue_sin_esas_fuentes(self):
        """Capacidad nueva (§10.3): sin la clave maestra no se rompe ni se borra nada: las fuentes
        con clave quedan sin-clave, las abiertas se bajan y se avisa por stderr."""
        r = self.correr(clave=False)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("no se puede descifrar", r.stderr)
        src = self.meta()["sources"]
        self.assertEqual(src["abuseipdb"]["estado"], "sin-clave")
        self.assertEqual(src["urlhaus"]["estado"], "sin-clave")
        self.assertEqual(src["feodo"]["estado"], "valido")
        self.assertNotIn("/aidb", [x[0].split("?")[0] for x in Servidor.vistas])
        self.assertIn("ABUSEIPDB_KEY=enc1:", (self.panel / "conf" / "feeds.conf").read_text(encoding="utf-8"))

    def test_fuente_caida_conserva_la_ultima_valida(self):
        """Conservación: si una fuente falla, se conserva su última versión válida y sigue vigente."""
        self.assertEqual(self.correr().returncode, 0)
        meta = self.panel / "feeds" / "reputation.meta"
        m = json.loads(meta.read_text(encoding="utf-8"))
        m["sources"]["cins"]["fetched_valid"] -= 13 * 3600       # fuera del intervalo mínimo (12 h)
        meta.write_text(json.dumps(m), encoding="utf-8")
        Servidor.caidas = {"/cins"}
        r = self.correr()
        self.assertEqual(r.returncode, 0, r.stderr)
        s = self.meta()["sources"]["cins"]
        self.assertEqual((s["estado"], s["vigente"]), ("error", True))
        self.assertIn("198.51.100.20\tcins",
                      (self.panel / "feeds" / "reputation.lst").read_text(encoding="utf-8").splitlines())


def piezas(*nombres, **extra):
    """Piezas sueltas de feeds_update.py, sacadas con ast: importarlo entero bajaria los feeds."""
    fuente = SCRIPT.read_text(encoding="utf-8")
    ns = {"json": json, "sys": sys, "urllib": urllib}
    ns.update(extra)
    for n in ast.parse(fuente).body:
        nom = getattr(n, "name", None) or (
            getattr(n.targets[0], "id", "") if isinstance(n, ast.Assign) and n.targets else "")
        if nom in nombres:
            exec(ast.get_source_segment(fuente, n), ns)
    return ns


class _Resp(object):
    def __init__(self, body):
        self._b = body.encode("utf-8"); self.headers = {"Content-Type": "text/plain"}
    def read(self): return self._b
    def __enter__(self): return self
    def __exit__(self, *a): return False


class ClaveSoloASuProveedor(unittest.TestCase):
    """Correccion de defecto (2026-10-18): feeds.conf puede cambiar la URL de cualquier fuente (y un
    salto de linea colado en el modelo de Groq podia anadir una), y _fetch le ponia la clave de
    abuse.ch o de AbuseIPDB a la URL que fuera. Ahora la clave solo va por https a su proveedor (o a
    un subdominio suyo), tampoco tras una redireccion; a otra URL la fuente se baja sin clave."""

    def setUp(self):
        self.f = piezas("CABECERA", "PROVEEDOR", "_de_su_proveedor", "_RedirClave", "_ULTIMA", "_fetch",
                        _clave_de=lambda a: {"abusech": ABUSECH, "aidb": AIDB}.get(a, ""))

    def test_solo_https_al_dominio_del_proveedor(self):
        de = self.f["_de_su_proveedor"]
        for url, auth in (("https://api.abuseipdb.com/api/v2/blacklist?plaintext&limit=10000", "aidb"),
                          ("https://urlhaus.abuse.ch/downloads/hostfile/", "abusech"),
                          ("https://threatfox-api.abuse.ch/api/v1/", "abusech"),
                          ("HTTPS://API.AbuseIPDB.com:443/api/v2/blacklist", "aidb"),
                          ("https://abuse.ch", "abusech")):
            self.assertTrue(de(url, auth), url)
        for url, auth in (("http://api.abuseipdb.com/api/v2/blacklist", "aidb"),      # sin https
                          ("https://attacker.example/x", "abusech"),
                          ("https://api.abuseipdb.com.attacker.example/", "aidb"),
                          ("https://evilabuse.ch/", "abusech"),
                          ("https://api.abuseipdb.com@attacker.example/", "aidb"),
                          ("https://attacker.example#.abuse.ch", "abusech"),
                          ("https://attacker.example?.abuse.ch", "abusech"),
                          ("https://api.abuseipdb.com:8443/", "aidb"),
                          ("https://[::1]/", "aidb"),
                          ("https://urlhaus.abuse.ch/downloads/hostfile/", "aidb"),  # la de otro proveedor
                          ("https://api.abuseipdb.com/", "")):
            self.assertFalse(de(url, auth), url)

    def _fetch(self, url, auth):
        visto = {}

        class _UR(object):
            class Request(object):
                def __init__(self, url, data=None, headers=None):
                    visto["url"] = url; visto["headers"] = dict(headers or {})

            @staticmethod
            def urlopen(req, timeout=30):
                return _Resp("192.0.2.1\n")
        self.f["urllib"] = type("U", (), {"request": _UR})
        self.f["_fetch"](url, auth)
        return visto

    def test_fetch_no_pone_la_clave_fuera_de_su_proveedor(self):
        self.assertEqual(self._fetch("https://api.abuseipdb.com/api/v2/blacklist", "aidb")["headers"].get("Key"), AIDB)
        self.assertEqual(self._fetch("https://urlhaus.abuse.ch/downloads/hostfile/", "abusech")["headers"].get("Auth-Key"),
                         ABUSECH)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            v = self._fetch("http://attacker.example/y?k={AUTH}", "aidb")
            w = self._fetch("https://attacker.example/x/{AUTH}", "abusech")
        self.assertNotIn("Key", v["headers"])
        self.assertEqual(v["url"], "http://attacker.example/y?k=")            # ni en {AUTH}
        self.assertNotIn("Auth-Key", w["headers"])
        self.assertEqual(w["url"], "https://attacker.example/x/")
        self.assertIn("fuera de su proveedor", err.getvalue())
        for secreto in (AIDB, ABUSECH):
            self.assertNotIn(secreto, err.getvalue())

    def test_una_redireccion_fuera_del_proveedor_sale_sin_la_clave(self):
        h = self.f["_RedirClave"]()
        req = urllib.request.Request("https://api.abuseipdb.com/api/v2/blacklist",
                                     headers={"Key": AIDB, "User-Agent": "suricata-feeds/2.0"})
        fuera = h.redirect_request(req, None, 302, "Found", {}, "http://attacker.example/y")
        self.assertFalse(fuera.has_header("Key"))
        self.assertEqual(fuera.get_header("User-agent"), "suricata-feeds/2.0")   # lo demas sigue
        dentro = h.redirect_request(req, None, 301, "Moved Permanently", {}, "https://www.abuseipdb.com/otra")
        self.assertEqual(dentro.get_header("Key"), AIDB)
        req = urllib.request.Request("https://urlhaus.abuse.ch/downloads/hostfile/", headers={"Auth-Key": ABUSECH})
        fuera = h.redirect_request(req, None, 307, "Temporary Redirect", {}, "https://urlhaus.abuse.ch.attacker.example/")
        self.assertFalse(fuera.has_header("Auth-key"))
        # y es el manejador de redirecciones con el que baja el script
        self.assertIn("urllib.request.install_opener(urllib.request.build_opener(_RedirClave))",
                      SCRIPT.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
