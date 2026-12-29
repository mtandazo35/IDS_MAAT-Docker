"""Edición comercial: ninguna consulta sale hacia una IA sin aprobar (issue #32), y la baja de un punto no
deja sus datos en las cachés (issue #26). Claves y dominios inventados; nada sale a internet."""
import importlib.util
import io
import json
import os
import sys
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

AQUI = Path(__file__).resolve().parent
REPO = AQUI.parent
LIB = REPO / "images/panel/rootfs/usr/local/lib/ids-panel"
for ruta in (str(AQUI), str(LIB)):
    if ruta not in sys.path:
        sys.path.insert(0, ruta)
import ia_licencias as L  # noqa: E402
import ia_proveedores as IP  # noqa: E402
from fixtures.panel2._dash_p import PanelP  # noqa: E402

spec = importlib.util.spec_from_file_location("licencias_herramienta_ia", REPO / "scripts" / "licencias_feeds.py")
H = importlib.util.module_from_spec(spec)
spec.loader.exec_module(H)

GROQ = "https://api.groq.com/openai/v1"
CLAVE = "ia:api.groq.com:openai/gpt-oss-20b"


def edicion(valor="comercial", autorizados=""):
    return mock.patch.dict(os.environ, {"IDS_EDICION": valor, "IDS_FEEDS_AUTORIZADOS": autorizados, "IDS_SHARE": ""})


def consulta(url=GROQ, modelo="openai/gpt-oss-20b", cuerpo=None):
    datos = json.dumps({"model": modelo}).encode() if cuerpo is None else cuerpo
    return urllib.request.Request(url + "/chat/completions", data=datos)


class Puerta(unittest.TestCase):
    def sale(self, req):
        abrir = mock.Mock(return_value="ok")
        try:
            IP.abrir(req, 1, urlopen=abrir)
        except urllib.error.URLError as e:
            self.assertIsInstance(e, IP.NoPermitida)
        return abrir.called

    def test_laboratorio_no_cambia(self):
        with edicion(""):
            self.assertTrue(self.sale(consulta(modelo="lo-que-sea")))
            self.assertTrue(self.sale(consulta(cuerpo=b"no es json")))

    def test_comercial_denegado_por_defecto(self):
        with edicion():
            for url in (GROQ, "https://openrouter.ai/api/v1", IP.DECISION_BASE, "https://ia.example.net/v1",
                        "http://10.0.0.5:11434/v1"):
                self.assertFalse(self.sale(consulta(url)), url)
            for cuerpo in (b"no es json", b"[]", b"{}"):
                self.assertFalse(self.sale(consulta(cuerpo=cuerpo)))

    def test_la_autorizacion_es_de_ese_servidor_y_ese_modelo(self):
        with edicion(autorizados="feodo, " + CLAVE):
            self.assertTrue(self.sale(consulta()))
            self.assertFalse(self.sale(consulta(modelo="openai/gpt-oss-120b")))
            self.assertFalse(self.sale(consulta("https://api.groq.com.malo.test/v1")))
            self.assertFalse(self.sale(consulta("https://api.groq.com@malo.test/v1")))

    def test_configurar_no_necesita_autorizacion(self):
        with edicion():
            self.assertTrue(self.sale(urllib.request.Request(GROQ + "/models")))

    def test_modelo_aprobado_en_el_registro(self):
        ficha = dict(H.cargar_ia()[0], estado="aprobado", modelos_aprobados=["a"])
        with edicion(), mock.patch.object(L, "registro", return_value={"groq": ficha}):
            self.assertTrue(L.permitida(GROQ, "a")[0])
            self.assertFalse(L.permitida(GROQ, "b")[0])

    def test_registro_ilegible_lo_bloquea_todo(self):
        with edicion(), mock.patch.object(L, "registro", return_value={}):
            self.assertFalse(L.permitida(GROQ, "a")[0])

    def test_condiciones_antes_de_escribir_la_url(self):
        with edicion(""):
            self.assertEqual(L.resumen("", "", "ollama")["estado"], "condicionado")
            self.assertEqual(L.resumen("", "", "otro")["estado"], "pendiente")

    def test_fuera_del_reparto(self):
        r = {"chat": GROQ, "key": "k", "modelo": "openai/gpt-oss-20b"}
        with edicion():
            self.assertFalse(IP.en_reparto(r))
        with edicion(autorizados=CLAVE):
            self.assertTrue(IP.en_reparto(r))

    def test_el_orquestador_acepta_la_misma_forma(self):
        import _ayuda_orq as A
        orq = A.cargar_orq()
        self.assertEqual(orq.feeds_autorizados("abuseipdb," + CLAVE), ["abuseipdb", CLAVE])
        for mala in ("ia:", "ia:a b:c", 'ia:x"y:z', "ia:$(id):m"):
            with self.assertRaises(orq.ErrorOrden):
                orq.feeds_autorizados(mala)


class Registro(unittest.TestCase):
    def test_todas_las_ia_del_codigo_tienen_ficha(self):
        self.assertEqual(H.problemas_ia(H.cargar_ia()), [])
        self.assertTrue(H.problemas_ia([x for x in H.cargar_ia() if x["id"] != "groq"]))

    def test_no_se_publica_un_modelo_aprobado_sin_firma(self):
        ficha = dict(H.cargar_ia()[0], estado="aprobado", modelos_aprobados=["a"])
        self.assertTrue(H.problemas_aprobadas([ficha]))
        ficha.update(aprobado_por="Responsable", revisado=str(H.datetime.date.today()))
        self.assertEqual(H.problemas_aprobadas([ficha]), [])
        self.assertTrue(H.problemas_ia([dict(ficha, estado="pendiente")]))


class Panel(unittest.TestCase):
    def setUp(self):
        self.p = PanelP()
        self.addCleanup(self.p.cerrar)
        self.d = self.p.d

    def test_no_se_guarda_ni_se_prueba_un_modelo_sin_aprobar(self):
        modelos = io.BytesIO(json.dumps({"data": [{"id": "openai/gpt-oss-20b"}]}).encode())
        pedidas = []

        def abrir(req, timeout=0):
            pedidas.append((req.get_method(), req.full_url))
            modelos.seek(0)
            return io.BytesIO(modelos.read())

        with edicion(), mock.patch.object(urllib.request, "urlopen", abrir):
            ok, msg, campos = self.d.ia_guardar_ranura("groq", {"clave": "gsk_prueba", "modelo": "openai/gpt-oss-20b"})
        self.assertFalse(ok)
        self.assertIn(CLAVE, msg)
        self.assertIn("modelo", campos)
        self.assertTrue(pedidas)
        self.assertEqual({m for m, _u in pedidas}, {"GET"})

    def test_el_registro_dura_un_ano_en_comercial(self):
        with edicion(""):
            self.assertEqual(self.d.log_retencion_dias(), 15)
        with edicion():
            self.assertEqual(self.d.log_retencion_dias(), 365)
        for valor, dias in (("90", 90), ("1", 15), ("99999", 1825), ("x", 15)):
            with edicion(""), mock.patch.object(self.d, "conf", return_value={"RETENCION_REGISTRO_DIAS": valor}):
                self.assertEqual(self.d.log_retencion_dias(), dias, valor)

    def test_la_baja_limpia_las_caches(self):
        d = self.d
        d.guardar_publicas({"p001": ["198.51.100.1", "198.51.100.9"], "p002": ["198.51.100.9"]})
        historial = {"198.51.100.1": {"x": 1}, "198.51.100.9": {"x": 2}}
        for ruta in (d.PUB_HIST, d.DNSBL_HIST):
            Path(ruta).write_text(json.dumps(historial), encoding="utf-8")
        d._ia_guardar_cache({"huella": {"explicacion": "texto", "ts": 1}})
        d.purgar_punto("p001")
        for ruta in (d.PUB_HIST, d.DNSBL_HIST):      # la que comparte con otro punto se queda
            self.assertEqual(json.loads(Path(ruta).read_text(encoding="utf-8")), {"198.51.100.9": {"x": 2}})
        self.assertEqual(d._ia_cache(), {})


if __name__ == "__main__":
    unittest.main()
