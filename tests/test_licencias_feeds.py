"""Edición comercial: solo fuentes de inteligencia con licencia, en todos los caminos (issue #23).

Feeds del panel (descarga, copias previas y listas armadas), reglas de Suricata, listas DNS, AbuseIPDB,
DNSBL, orquestador y control de publicación. Nada sale a internet: HTTP local y registros de prueba.
Datos de ejemplo: 192.0.2.x, 198.51.100.x, dominios .test.
"""
import argparse
import contextlib
import datetime
import importlib.util
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _ayuda_suricata as A  # noqa: E402
import test_feeds_panel as base  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
LIB = base.LIB


def _modulo(nombre, ruta):
    spec = importlib.util.spec_from_file_location(nombre, ruta)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


P = _modulo("licencias_feeds_prueba", LIB / "licencias_feeds.py")
H = _modulo("licencias_herramienta_prueba", REPO / "scripts" / "licencias_feeds.py")
COM = {"IDS_EDICION": "comercial", "IDS_FEEDS_AUTORIZADOS": "", "IDS_SHARE": ""}


def entorno(**k):
    return mock.patch.dict(os.environ, dict(COM, **k))


class Politica(unittest.TestCase):
    def test_laboratorio_no_bloquea_nada(self):
        for v in ("", "laboratorio", " Laboratorio "):
            with entorno(IDS_EDICION=v):
                self.assertEqual(P.permitida("openphish", "https://openphish.com/feed.txt"), (True, ""))
                self.assertEqual(P.permitida("no-existe"), (True, ""))
                self.assertTrue(P.lista_permitida("https://x.test/l")[0])

    def test_edicion_desconocida_cuenta_como_comercial(self):
        with entorno(IDS_EDICION="comersial"):
            self.assertFalse(P.permitida("openphish")[0])

    def test_comercial_solo_aprobadas(self):
        with entorno():
            for ident, x in P.registro().items():
                self.assertEqual(P.permitida(ident)[0], x["estado"] == "aprobado", ident)
            self.assertFalse(P.permitida("nueva-sin-ficha")[0])

    def test_registro_ilegible_lo_bloquea_todo(self):
        with tempfile.TemporaryDirectory() as d, entorno(IDS_SHARE=d):
            self.assertFalse(P.permitida("feodo")[0])
            (Path(d) / P.ARCHIVO).write_text("{roto", encoding="utf-8")
            self.assertFalse(P.permitida("feodo")[0])

    def test_la_aprobacion_es_de_la_url_revisada(self):
        with entorno():
            self.assertTrue(P.permitida("feodo", "https://feodotracker.abuse.ch/downloads/x.txt")[0])
            for mala in ("https://openphish.com/feed.txt", "http://feodotracker.abuse.ch/downloads/x.txt",
                         "https://feodotracker.abuse.ch.malo.test/downloads/x", "https://feodotracker.abuse.ch/otra",
                         "https://a@feodotracker.abuse.ch/downloads/x", "https://feodotracker.abuse.ch/downloads/../x",
                         "https://feodotracker.abuse.ch/downloads/%2e%2e/x", ""):
                self.assertFalse(P.permitida("feodo", mala)[0], mala)

    def test_autorizacion_por_contrato(self):
        url = "https://listas.test/a.txt"
        with entorno(IDS_FEEDS_AUTORIZADOS="abuseipdb, %s" % P.clave_lista(url)):
            self.assertTrue(P.permitida("abuseipdb")[0])
            self.assertFalse(P.permitida("openphish")[0])
            self.assertTrue(P.lista_permitida(url)[0])
            self.assertFalse(P.lista_permitida(url + "?otra")[0])
        with entorno(IDS_FEEDS_AUTORIZADOS="sin-ficha"):
            self.assertFalse(P.permitida("sin-ficha")[0])


@unittest.skipUnless(base.HAY_CRYPTO, "falta cryptography (python3-cryptography en la imagen)")
class FeedsDelPanel(unittest.TestCase):
    """feeds_update.py real. Las URL de prueba son http://127.0.0.1: ninguna es la revisada, así que en
    comercial tiene que quedar todo bloqueado, también lo aprobado."""
    setUpClass = base.Feeds.__dict__["setUpClass"]
    tearDownClass = base.Feeds.__dict__["tearDownClass"]
    setUp = base.Feeds.setUp
    tearDown = base.Feeds.tearDown
    correr = base.Feeds.correr
    meta = base.Feeds.meta

    def _leer(self, n):
        return (self.panel / "feeds" / n).read_text(encoding="utf-8")

    def test_de_laboratorio_a_comercial_y_vuelta(self):
        with mock.patch.dict(os.environ, {"IDS_EDICION": ""}):
            self.assertEqual(self.correr().returncode, 0)
        feeds = self.panel / "feeds"
        self.assertIn("openphish", self._leer("phishing.lst"))
        (feeds / "abuseipdb.json").write_text("{}", encoding="utf-8")
        (feeds / "shadowserver.json").write_text('{"hallazgos": {}}', encoding="utf-8")
        base.Servidor.vistas = []
        with entorno():
            r = self.correr()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(base.Servidor.vistas, [])                    # no se pidió nada
        for n in P.COMPILADAS:
            self.assertEqual(self._leer(n), "", n)
        self.assertEqual([p.name for p in (feeds / "src").iterdir()], [])
        self.assertFalse((feeds / "abuseipdb.json").exists())
        self.assertTrue((feeds / "shadowserver.json").exists())       # evidencia: se conserva
        self.assertEqual({s["estado"] for s in self.meta()["sources"].values()}, {"bloqueada"})
        with mock.patch.dict(os.environ, {"IDS_EDICION": ""}):
            self.assertEqual(self.correr().returncode, 0)
        self.assertIn("openphish", self._leer("phishing.lst"))        # al volver, se baja de nuevo

    def test_purgar_conserva_lo_aprobado(self):
        feeds = self.panel / "feeds"
        (feeds / "src").mkdir(parents=True)
        for n in ("feodo.lst", "openphish.lst", "urlhaus.acum.json", "rpz-x.lst", "forzar-aidb"):
            (feeds / "src" / n).write_text("x\n", encoding="utf-8")
        (feeds / "reputation.lst").write_text("192.0.2.1\tfeodo\n192.0.2.2\tcins\n192.0.2.3\n", encoding="utf-8")
        with entorno():
            self.assertEqual(P.purgar(str(feeds)), ["?", "cins", "openphish", "urlhaus"])
            self.assertEqual(P.purgar(str(feeds)), [])
        self.assertEqual(self._leer("reputation.lst"), "192.0.2.1\tfeodo\n")
        self.assertEqual(sorted(p.name for p in (feeds / "src").iterdir()), ["feodo.lst", "forzar-aidb", "rpz-x.lst"])

    def test_purgar_en_laboratorio_no_toca_nada(self):
        feeds = self.panel / "feeds"
        feeds.mkdir()
        (feeds / "reputation.lst").write_text("192.0.2.2\tcins\n", encoding="utf-8")
        with entorno(IDS_EDICION=""):
            self.assertEqual(P.purgar(str(feeds)), [])
        self.assertEqual(self._leer("reputation.lst"), "192.0.2.2\tcins\n")


class ReglasDeSuricata(unittest.TestCase):
    def setUp(self):
        self.R = A.cargar("ids-reglas")
        self.dir = Path(tempfile.mkdtemp(prefix="ids-lic-"))
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.cfg = self.R.cargar_feeds_json(str(A.SHARE / "feeds.json"))

    def _generar(self, pedidas):
        feeds, cache = self.dir / "feeds", self.dir / "cache"
        feeds.mkdir(exist_ok=True)
        cache.mkdir(exist_ok=True)
        def bajar(url):
            pedidas.append(url)
            return b"https://malo.test/x\nmalo.test\n"
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return self.R.generar_feeds(self.cfg, str(feeds), str(cache), bajar, 1.8e9)

    def test_comercial_ni_descarga_ni_usa_la_cache(self):
        pedidas = []
        with entorno(IDS_EDICION=""):
            self._generar(pedidas)
        self.assertEqual(len(pedidas), 4)
        self.assertNotEqual((self.dir / "feeds" / "phishing.dataset").read_bytes(), b"")
        pedidas.clear()
        with entorno():
            fuentes, n, ph = self._generar(pedidas)
        self.assertEqual((pedidas, n, ph), ([], 0, 0))
        self.assertTrue(all(f["bloqueada"] for f in fuentes))
        self.assertEqual((self.dir / "feeds" / "phishing.dataset").read_bytes(), b"")   # existe, vacío
        self.assertEqual(list((self.dir / "cache").iterdir()), [])

    def test_sin_et_open_no_hay_release_ni_descarga(self):
        with tempfile.TemporaryDirectory() as share, entorno(IDS_SHARE=share):
            salida = io.StringIO()
            nunca = mock.Mock(side_effect=AssertionError("no debía ejecutarse"))
            with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
                rc = self.R.descargar("20261229T000000Z", raiz=str(self.dir), ejecutar=nunca, bajar=nunca, salida=salida)
        self.assertEqual(rc, 1)
        self.assertIn("ET Open", json.loads(salida.getvalue())["error"])


class ListasDns(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="ids-lic-dns-"))
        self.addCleanup(shutil.rmtree, self.dir, True)
        sys.path.insert(0, str(LIB))
        self.addCleanup(sys.path.remove, str(LIB))
        import dns_ids
        self.D = dns_ids
        for a, v in (("CONF", self.dir / "conf"), ("FEEDS", self.dir / "feeds")):
            p = mock.patch.object(dns_ids.nodos, a, str(v))
            p.start()
            self.addCleanup(p.stop)
        (self.dir / "feeds" / "src").mkdir(parents=True)
        (self.dir / "conf").mkdir()
        self.url = "https://listas.test/a.txt"
        st = dns_ids._vacio()
        st["listas"].append({"id": "mia", "nombre": "Mía", "url": self.url, "activa": True, "de_serie": False,
                             "agregada_por": "x", "agregada": 1, "dominios": 1, "estado": "ok", "error": ""})
        (self.dir / "conf" / dns_ids.ARCHIVO).write_text(json.dumps(st), encoding="utf-8")
        for ident, dom in (("mia", "mia.test"), ("hagezi-tif-medium", "serie.test")):
            Path(dns_ids._ruta_lista(ident)).write_text(dom + "\n", encoding="utf-8")

    def test_bloqueadas_no_se_bajan_ni_cuentan(self):
        abrir = mock.Mock(side_effect=AssertionError("no debía descargar"))
        with entorno():
            self.D.descargar_listas(forzar=True, abrir=abrir)
            self.assertEqual(self.D.ya_bloqueados(["mia.test", "serie.test"]), set())
            estados = {f["id"]: (f["estado"], f.get("aviso")) for f in self.D.fuentes() if f["tipo"] == "lista"}
            self.assertEqual({e for e, _a in estados.values()}, {"bloqueada"})
            self.assertIn(P.clave_lista(self.url), estados["mia"][1])
            self.D.purgar()
        abrir.assert_not_called()
        self.assertFalse(os.path.exists(self.D._ruta_lista("mia")))

    def test_autorizada_por_su_url(self):
        with entorno(IDS_FEEDS_AUTORIZADOS=P.clave_lista(self.url)):
            self.D.purgar()
            self.assertEqual(self.D.ya_bloqueados(["mia.test", "serie.test"]), {"mia.test"})

    def test_laboratorio_igual_que_siempre(self):
        with entorno(IDS_EDICION=""):
            self.D.purgar()
            self.assertEqual(self.D.ya_bloqueados(["mia.test", "serie.test"]), {"mia.test", "serie.test"})

    def test_la_zona_sale_sin_las_bloqueadas(self):
        if not hasattr(os, "fchmod"):
            self.skipTest("sin os.fchmod")
        zona = self.dir / "ids.zone"
        with entorno():
            self.assertTrue(self.D.regenerar(str(zona))[0])
        self.assertNotIn(".test CNAME", zona.read_text(encoding="utf-8"))
        with entorno(IDS_EDICION=""):
            self.assertTrue(self.D.regenerar(str(zona))[0])
        self.assertIn("serie.test CNAME", zona.read_text(encoding="utf-8"))


@unittest.skipUnless(base.HAY_CRYPTO, "falta cryptography (python3-cryptography en la imagen)")
class ConsultasDirectas(unittest.TestCase):
    """El dashboard.py real, en un directorio propio."""
    @classmethod
    def setUpClass(cls):
        cls.dir = Path(tempfile.mkdtemp(prefix="ids-lic-panel-"))
        cls.addClassCleanup(shutil.rmtree, cls.dir, True)
        for d in ("panel", "datos", "run"):
            (cls.dir / d).mkdir()
        (cls.dir / "master_key").write_text(base.CLAVE_MAESTRA + "\n", encoding="ascii")
        guion = cls.dir / "guion.py"
        guion.write_text(GUION, encoding="utf-8")
        cls.guion = guion

    def correr(self, **k):
        import subprocess
        env = dict(os.environ, PYTHONPATH=str(LIB), PYTHONDONTWRITEBYTECODE="1", PYTHONUTF8="1", IDS_TZ="UTC",
                   IDS_PANEL_DIR=str(self.dir / "panel"), IDS_DATOS=str(self.dir / "datos"), IDS_RUN=str(self.dir / "run"),
                   IDS_MASTER_KEY=str(self.dir / "master_key"), IDS_ORQ_SOCK=str(self.dir / "s"),
                   IDS_ORQ_TOKEN=str(self.dir / "t"), IDS_FEEDS_AUTORIZADOS="", IDS_EDICION="")
        env.pop("IDS_SHARE", None)
        env.update(k)
        r = subprocess.run([sys.executable, str(self.guion)], capture_output=True, text=True, encoding="utf-8",
                           env=env, timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        return json.loads(r.stdout.strip().splitlines()[-1])

    def test_laboratorio(self):
        d = self.correr()
        self.assertEqual((d["aidb"], d["red"], d["omitidas"], d["dnsbl"]), (True, 3, [], 6))

    def test_comercial(self):
        d = self.correr(IDS_EDICION="comercial")
        self.assertEqual((d["aidb"], d["red"], d["dnsbl"]), (False, 0, 0))
        self.assertEqual(len(d["omitidas"]), 6)
        self.assertTrue(d["sin_consultar"])
        self.assertEqual(d["titulo"], "Listas negras sin consultar")     # nunca «no estás en ninguna»
        self.assertEqual(d["eventos"], [])                               # ni «salió» por dejar de mirar
        self.assertEqual(d["hallazgos"], "bloqueada")

    def test_comercial_con_contrato(self):
        d = self.correr(IDS_EDICION="comercial", IDS_FEEDS_AUTORIZADOS="abuseipdb,dnsbl-psbl")
        self.assertEqual((d["aidb"], d["dnsbl"], d["sin_consultar"]), (True, 1, False))


GUION = r'''
import json, socket, urllib.request, urllib.error
import dashboard as d
red = []
def sin_red(req, *a, **k):
    red.append(req.full_url)
    raise urllib.error.URLError("sin red")
urllib.request.urlopen = sin_red
d._feeds_conf_get = lambda k: "clave-de-prueba"
consultas = []
def resolver(n):
    consultas.append(n)
    raise socket.gaierror()
d.socket.gethostbyname_ex = resolver
d._aidb_pedir("8.8.8.8"); d._aidb_pedir_red("8.8.8.0/24"); d.aidb_probar("x" * 80)
r = d.dnsbl_revisar("8.8.8.8")
antes = {"ips": {"8.8.8.8": {"listas": ["Spamhaus ZEN - SBL: origen de spam"], "solo_pbl": False}}}
ev = d.dnsbl_cambios(antes, r) if r["sin_consultar"] else None
print(json.dumps({"aidb": d.aidb_configurada(), "red": len(red), "dnsbl": len(consultas),
                  "omitidas": r["omitidas"], "sin_consultar": r["sin_consultar"], "eventos": ev,
                  "titulo": d.dnsbl_salida(r, 0)["titulo"], "hallazgos": d.hallazgos_red()["estado"]}))
'''


class Orquestador(unittest.TestCase):
    KV = {"VERSION": "1", "NOMBRE_DNS": "ids.test", "TUN_BASE": "100.64", "REDES_GESTION": "192.0.2.0/24",
          "REDES_PANEL": "192.0.2.0/24", "PUERTO_PANEL": "8080", "POOL_DOCKER": "10.254.0.0/16"}

    @classmethod
    def setUpClass(cls):
        cls.O = _modulo("ids_orq_licencias", REPO / "orquestador" / "ids_orq.py")

    def test_laboratorio_no_cambia_el_compose(self):
        self.assertNotIn("IDS_EDICION", self.O.entorno_panel(self.O.Config(self.KV)))

    def test_comercial_llega_al_panel(self):
        cfg = self.O.Config(dict(self.KV, EDICION="comercial", FEEDS_AUTORIZADOS="abuseipdb,abuseipdb, lista:0123456789ab"))
        e = self.O.entorno_panel(cfg)
        self.assertEqual((e["IDS_EDICION"], e["IDS_FEEDS_AUTORIZADOS"]), ("comercial", "abuseipdb,lista:0123456789ab"))

    def test_revision_de_seguridad(self):
        """`ids-orq seguridad` (issue #31): señala lo abierto y lo que va sin cifrar, sin cambiar nada."""
        raiz = Path(tempfile.mkdtemp(prefix="ids-seg-"))
        self.addCleanup(shutil.rmtree, raiz, True)
        with mock.patch.object(self.O, "ruta", lambda x: raiz / x.lstrip("/")):
            abierto = self.O.Config(dict(self.KV, REDES_GESTION="0.0.0.0/0", REDES_PANEL="0.0.0.0/0"))
            mal = {c: (e, d) for c, e, d in self.O.seguridad_revisar(
                abierto, {"p001": {"modo": "directo", "api_puerto": 8729}, "p002": {"api_puerto": 8728}, "p003": {}},
                {"p001": {"USER": "u", "TLS": "1", "CERT_FP": "aa"}, "p002": {"USER": "u"}, "p003": {}})}
            self.assertEqual({c for c, (e, _d) in mal.items() if e == "ok"}, set())
            self.assertEqual({c for c, (e, _d) in mal.items() if e == "aviso"},
                             {"espejo cifrado", "API del router cifrada", "certificado del router confirmado", "edición comercial"})
            self.assertIn("p002", mal["API del router cifrada"][1])
            self.assertNotIn("p003", " ".join(d for _e, d in mal.values()))
            self.assertEqual(list(raiz.iterdir()), [])
            for f in ("srv/ids/tls/cert.pem", "etc/ids-maat/master.key", "root/backups/ids-maat-diario-x.tar.gz"):
                (raiz / f).parent.mkdir(parents=True, exist_ok=True)
                (raiz / f).write_text("x", encoding="utf-8")
            os.chmod(raiz / "etc/ids-maat/master.key", 0o440)
            bien = self.O.seguridad_revisar(
                self.O.Config(dict(self.KV, DOMINIO_PANEL="ids.example.test", EDICION="comercial")), {"p001": {}},
                {"p001": {"USER": "u", "CERT_FP": "aa", "CERT_FP_QUIEN": "admin"}})
            esperado = {"clave maestra protegida"} if os.name == "nt" else set()     # Windows no tiene esos permisos
            self.assertEqual({c for c, e, _d in bien if e != "ok"}, esperado)
            # la orden entera, con los archivos como los deja el servidor
            for f, texto in (("srv/ids/run/estado.json", {"puntos": {"p009": {}}}),
                             ("srv/ids/panel/conf/routers.json", {"routers": {"p009": {"USER": "u", "TLS": "0"}}})):
                (raiz / f).parent.mkdir(parents=True, exist_ok=True)
                (raiz / f).write_text(json.dumps(texto), encoding="utf-8")
            salida = io.StringIO()
            with mock.patch.object(self.O, "config", return_value=abierto), contextlib.redirect_stdout(salida):
                self.assertEqual(self.O.main(["seguridad"]), 1)
            self.assertIn("API sin SSL: p009", salida.getvalue())

    def test_valores_malos(self):
        for k in ({"EDICION": "otra"}, {"FEEDS_AUTORIZADOS": 'a"\n b'}, {"FEEDS_AUTORIZADOS": "A B"}):
            with self.assertRaises(self.O.ErrorOrden):
                self.O.Config(dict(self.KV, **k))

    def _conf(self):
        d = Path(tempfile.mkdtemp(prefix="ids-lic-orq-"))
        self.addCleanup(shutil.rmtree, d, True)
        f = d / "ids.conf"
        f.write_text("VERSION=1\n", encoding="utf-8")
        p = mock.patch.object(self.O, "ruta", lambda x: f if x.endswith("ids.conf") else d / "nada")
        p.start()
        self.addCleanup(p.stop)
        return f

    def test_cambiar_y_vuelta_atras(self):
        f = self._conf()
        with mock.patch.object(self.O, "panel_aplicar") as panel:
            self.O.edicion_cambiar("comercial", "abuseipdb")
            self.assertEqual(f.read_text(encoding="utf-8"), "VERSION=1\nEDICION=comercial\nFEEDS_AUTORIZADOS=abuseipdb\n")
            self.O.edicion_cambiar("comercial", "")
            self.assertEqual(f.read_text(encoding="utf-8"), "VERSION=1\nEDICION=comercial\n")
            panel.side_effect = self.O.ErrorOrden("FALLO", "no sano")
            with self.assertRaises(self.O.ErrorOrden):
                self.O.edicion_cambiar("laboratorio")
        self.assertIn("EDICION=comercial", f.read_text(encoding="utf-8"))

    def test_si_las_reglas_fallan_lo_dice(self):
        a = argparse.Namespace(cmd="edicion", edicion="comercial", autorizar=None)
        err = io.StringIO()
        with mock.patch.object(self.O, "edicion_cambiar"), mock.patch.object(self.O, "main", return_value=1), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            self.assertEqual(self.O.cli_edicion(a), 1)
        self.assertIn("siguen las de antes", err.getvalue())


class Publicacion(unittest.TestCase):
    def test_registro_copias_y_tabla_al_dia(self):
        f = H.cargar()
        self.assertEqual(H.problemas_registro(f) + H.problemas_copias(f), [])

    def test_fuente_nueva_sin_ficha_se_detecta(self):
        f = [x for x in H.cargar() if x["id"] not in ("ipsum", "dnsbl-psbl")]
        malos = "\n".join(H.problemas_registro(f))
        self.assertIn("ipsum: se usa (panel) y no tiene ficha", malos)
        self.assertIn("psbl.surriel.com: lista DNSBL sin ficha", malos)

    def test_control_comercial(self):
        hoy = datetime.date(2027, 1, 1)
        x = {"id": "et-open", "estado": "aprobado", "evidencia": [{"url": "u"}], "aprobado_por": "Responsable",
             "revisado": "2026-12-29"}
        self.assertEqual(H.problemas_comercial([x], hoy), [])
        for cambio in ({"aprobado_por": None}, {"aprobado_por": " "}, {"evidencia": []}, {"revisado": "2025-12-01"},
                       {"estado": "pendiente"}):
            self.assertEqual(len(H.problemas_comercial([dict(x, **cambio)], hoy)), 1, cambio)

    def test_openphish_nunca_aprobada_sin_mas(self):
        self.assertEqual(next(x for x in H.cargar() if x["id"] == "openphish")["estado"], "prohibido")


if __name__ == "__main__":
    unittest.main()
