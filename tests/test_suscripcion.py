"""Suscripción por licencia firmada (issue #28): firma, vencimiento, límite de puntos y API. Datos inventados."""
import contextlib
import datetime
import io
import json
import os
import sys
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest import mock

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
except ImportError as e:
    raise unittest.SkipTest("falta cryptography (python3-cryptography en la imagen)") from e

from fixtures.panel2._dash_p import PanelP

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))
import licencia as herramienta  # noqa: E402

PRIVADA = Ed25519PrivateKey.generate()
API = "/api/v1/ajustes/suscripcion"


def fecha(dias):
    return (datetime.datetime.now(datetime.timezone.utc).date() + datetime.timedelta(days=dias)).isoformat()


class Suscripcion(unittest.TestCase):
    def setUp(self):
        p = mock.patch.dict(os.environ, {"IDS_EDICION": "comercial", "IDS_FEEDS_AUTORIZADOS": "", "IDS_TZ": "UTC"})
        p.start()
        self.addCleanup(p.stop)
        self.panel = PanelP()
        self.addCleanup(self.panel.cerrar)
        sys.modules.pop("suscripcion", None)
        import suscripcion
        self.S = suscripcion
        kid, pub = herramienta.publica_de(PRIVADA)
        (Path(self.panel.nodos.SHARE) / suscripcion.CLAVES).write_text(json.dumps({"claves": {kid: pub}}), encoding="utf-8")
        self.cookie = self.panel.entrar("ana")

    def lic(self, dias=20, privada=PRIVADA, **k):
        d = dict(cliente="Empresa Ejemplo", instalacion=self.S.instalacion(), plan="mensual", puntos=3, gracia=15,
                 vence=fecha(dias))
        d.update(k)
        return herramienta.firmar(privada, **d)

    def pedir(self, metodo, ruta, cuerpo=None, cookie=None):
        import http.client
        c = http.client.HTTPConnection("127.0.0.1", self.panel.puerto, timeout=30)
        c.request(metodo, ruta, json.dumps(cuerpo) if cuerpo is not None else None,
                  {"Content-Type": "application/json", "Cookie": cookie or self.cookie})
        r = c.getresponse()
        datos = json.loads(r.read())
        c.close()
        return r.status, datos

    def test_estados_segun_la_fecha(self):
        for dias, estado, quedan in ((30, "activa", 30), (10, "por-vencer", 10), (0, "por-vencer", 0),
                                     (-1, "gracia", 14), (-15, "gracia", 0), (-16, "vencida", 0)):
            self.S.guardar(self.lic(dias))
            e = self.S.estado()
            self.assertEqual((e["estado"], e["dias"]), (estado, quedan), dias)
            self.assertEqual(bool(self.S.bloqueo("actualizar")), estado == "vencida")

    def test_laboratorio_no_exige_nada(self):
        with mock.patch.dict(os.environ, {"IDS_EDICION": ""}):
            self.assertEqual(self.S.bloqueo("alta", 999), "")
            self.assertEqual(self.pedir("GET", API)[1]["estado"], "no-aplica")

    def test_rechaza_lo_que_no_es_autentico(self):
        buena = self.lic()
        pref, cuerpo, firma = buena.split(".")
        d = json.loads(self.S._b64(cuerpo))
        cambiada = herramienta.b64(json.dumps(dict(d, puntos=99)).encode())
        otra = Ed25519PrivateKey.generate()
        for mala in ("", "x", buena[:-4], ".".join((pref, cambiada, firma)), ".".join(("IDSMAAT2", cuerpo, firma)),
                     self.lic(privada=otra), self.lic(privada=otra, clave=d["clave"]), "ñ." + cuerpo + "." + firma,
                     self.lic(instalacion="0000-0000-0000-0000-0000"), self.lic(puntos=0), self.lic(puntos=True),
                     self.lic(gracia=9999), self.lic(vence="2026-13-45"), self.lic(vence="20261231"), "a" * 9000):
            with self.assertRaises(self.S.Invalida, msg=mala[:60]):
                self.S.guardar(mala)
        self.assertEqual(self.S.estado()["estado"], "sin-licencia")
        self.S.guardar("  " + buena[:50] + "\n" + buena[50:] + "\n")          # pegada con saltos de línea
        self.assertEqual(self.S.estado()["estado"], "activa")

    def test_no_se_vuelve_a_una_licencia_anterior(self):
        self.S.guardar(self.lic(emitida=2000))
        with self.assertRaises(self.S.Invalida):
            self.S.guardar(self.lic(300, emitida=1000))

    def test_atrasar_el_reloj_no_la_alarga(self):
        self.S.guardar(self.lic(5))
        real = self.S.time.time()
        with mock.patch.object(self.S.time, "time", return_value=real + 40 * 86400):
            self.assertEqual(self.S.estado()["estado"], "vencida")
        self.assertEqual(self.S.estado()["estado"], "vencida")

    def test_un_salto_del_reloj_se_arregla_al_renovar(self):
        real = self.S.time.time()
        self.S.guardar(self.lic(20, emitida=int(real) - 100))
        with mock.patch.object(self.S.time, "time", return_value=real + 3650 * 86400):
            self.S.estado()
        self.assertEqual(self.S.estado()["estado"], "vencida")
        self.S.guardar(self.lic(20, emitida=int(real) - 100))                 # la misma no lo arregla
        self.assertEqual(self.S.estado()["estado"], "vencida")
        self.S.guardar(self.lic(20))
        self.assertEqual(self.S.estado()["estado"], "activa")

    def test_disco_lleno_no_cierra_el_panel(self):
        texto = self.lic()
        for falla in ("_guardar", "_leer"):
            with mock.patch.object(self.S, falla, side_effect=OSError(28, "sin espacio")):
                estado, r = self.pedir("GET", "/api/v1/sesion")
                self.assertEqual((estado, r["suscripcion"]["estado"]),
                                 (200, "invalida" if falla == "_leer" else "sin-licencia"), falla)
                self.assertEqual(self.pedir("GET", API)[0], 200)
                self.assertEqual(self.pedir("PUT", API, {"licencia": texto})[0], 503)

    def test_alta_de_puntos(self):
        alta = {"nombre": "nuevo", "perfil": "reducido", "ros_version": "7", "op": str(uuid.uuid4())}
        estado, r = self.pedir("POST", "/api/v1/puntos", alta)
        self.assertEqual(estado, 409)
        self.assertIn("no tiene licencia", r["mensaje"])
        self.S.guardar(self.lic(puntos=2))                                    # ya hay dos: p001 y p002
        estado, r = self.pedir("POST", "/api/v1/puntos", alta)
        self.assertEqual(estado, 409)
        self.assertIn("incluye 2", r["mensaje"])
        self.S.guardar(self.lic(puntos=3))
        self.assertEqual(self.pedir("POST", "/api/v1/puntos", alta)[0], 202)
        self.assertEqual(self.pedir("POST", "/api/v1/puntos", alta)[0], 202)  # el mismo formulario, repetido
        otra = dict(alta, nombre="otro", op=str(uuid.uuid4()))
        self.assertEqual(self.pedir("POST", "/api/v1/puntos", otra)[0], 409)  # la primera sigue en marcha

    def test_actualizar_sin_el_servicio_dice_por_que(self):
        self.S.guardar(self.lic())
        d = self.panel.d
        fallo = ("fallo", "op", {"codigo": d.orq_textos.SIN_SERVICIO, "mensaje": ""})
        with mock.patch.object(d, "accion_pedir_actualizacion", return_value=fallo):
            estado, r = self.pedir("POST", "/api/v1/actualizacion/pedir", {"commit": "a" * 40})
        self.assertEqual(estado, 503)
        self.assertIn("ids-orq", r["mensaje"])
        with mock.patch.object(d, "ORQ_SOCK", str(Path(d.nodos.RUN) / "no-existe.sock")):
            self.assertIs(self.pedir("GET", "/api/v1/actualizacion")[1]["servicio"], False)

    def test_vencida_no_quita_la_consulta(self):
        self.S.guardar(self.lic(-100))
        self.assertEqual(self.pedir("POST", "/api/v1/actualizacion/pedir", {"commit": "a" * 40})[0], 409)
        for ruta in ("/api/v1/puntos", "/api/v1/puntos/p001", "/api/v1/eventos", "/api/v1/cuarentena",
                     "/api/v1/dns/estado", "/api/v1/usuarios"):
            self.assertEqual(self.pedir("GET", ruta)[0], 200, ruta)

    def test_api(self):
        estado, r = self.pedir("GET", API)
        self.assertEqual((estado, r["estado"], r["puntos_usados"]), (200, "sin-licencia", 2))
        self.assertRegex(r["instalacion"], self.S.RE_INSTALACION)
        self.assertEqual(self.pedir("GET", "/api/v1/sesion")[1]["suscripcion"], {"estado": "sin-licencia"})
        self.assertEqual(self.pedir("PUT", API, {"licencia": "mala"})[0], 422)
        texto = self.lic()
        estado, r = self.pedir("PUT", API, {"licencia": texto})
        self.assertEqual((estado, r["estado"], r["puntos"], r["cliente"]), (200, "activa", 3, "Empresa Ejemplo"))
        self.assertNotIn(texto, json.dumps(r))
        self.assertIsNone(self.pedir("GET", "/api/v1/sesion")[1]["suscripcion"])
        luis = self.panel.entrar("luis")
        self.assertEqual(self.pedir("GET", API, cookie=luis)[0], 403)
        self.assertEqual(self.pedir("PUT", API, {"licencia": texto}, cookie=luis)[0], 403)


class Herramienta(unittest.TestCase):
    def test_clave_y_emision(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {"IDS_LICENCIA_FRASE": "frase de prueba larga"}), \
                contextlib.redirect_stdout(io.StringIO()) as salida, contextlib.redirect_stderr(io.StringIO()):
            claves, privada = Path(d) / "claves.json", Path(d) / "firma.pem"
            claves.write_text('{"claves": {}}', encoding="utf-8")
            herramienta.crear_clave(privada, claves)
            self.assertIn(b"ENCRYPTED", privada.read_bytes())
            self.assertEqual(len(json.loads(claves.read_text(encoding="utf-8"))["claves"]), 1)
            with self.assertRaises(SystemExit):
                herramienta.crear_clave(privada, claves)                       # no la pisa
            with self.assertRaises(SystemExit):
                herramienta.crear_clave(REPO / "firma.pem", claves)            # ni dentro del repo
            self.assertFalse((REPO / "firma.pem").exists())
            base = ["emitir", "--privada", str(privada), "--cliente", "Empresa Ejemplo", "--puntos", "2"]
            salida.truncate(0)
            herramienta.main(base + ["--instalacion", "0000-1111-2222-3333-4444"])
            self.assertIn("IDSMAAT1.", salida.getvalue())
            for malo in (["--instalacion", "x"], ["--instalacion", "0000-1111-2222-3333-4444", "--vence", "2020-01-01"]):
                with self.assertRaises(SystemExit):
                    herramienta.main(base + malo)

    def test_sumar_meses(self):
        d = datetime.date
        self.assertEqual(herramienta.sumar_meses(d(2027, 1, 31), 1), d(2027, 2, 28))
        self.assertEqual(herramienta.sumar_meses(d(2026, 12, 15), 1), d(2027, 1, 15))

    def test_sin_claves_privadas_en_el_repo(self):
        malos = [f for f in REPO.glob("compliance/**/*") if f.is_file() and b"PRIVATE KEY" in f.read_bytes()]
        self.assertEqual(malos, [])


if __name__ == "__main__":
    unittest.main()
