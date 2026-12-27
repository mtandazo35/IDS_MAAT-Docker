"""Shadowserver como «Hallazgos en mi red» (issue #22).

Tipo: capacidad nueva. Contra una API simulada (nada sale a internet): firma HMAC2 del cuerpo exacto,
reports/list + descarga del CSV, deduplicado, IP ajena descartada, retención de 30 días, el ciclo baja
cuando toca y no antes, la clave nunca sale por la API y los hallazgos no entran en ninguna lista.
Datos de ejemplo: 192.0.2.x (red propia), 198.51.100.x (ajena).
"""
import hashlib
import hmac
import io
import json
import os
import sys
import tempfile
import unittest
import urllib.error
from datetime import date
from types import SimpleNamespace
from unittest.mock import Mock

AQUI = os.path.dirname(os.path.abspath(__file__))
LIB = os.path.join(os.path.dirname(AQUI), "images", "panel", "rootfs", "usr", "local", "lib", "ids-panel")
if LIB not in sys.path:
    sys.path.insert(0, LIB)

import shadowserver as ss  # noqa: E402

KEY = "clave-ss-de-prueba"
SECRETO = "secreto-ss-de-prueba"
AHORA = 1798243200            # 2026-12-26 00:00 UTC
HOY = date(2026, 12, 26)

CSV_SSH = ("timestamp,ip,protocol,port,hostname,tag\n"
           "2026-12-25 10:00:00,192.0.2.10,tcp,22,,ssh\n"
           "2026-12-25 10:00:00,198.51.100.5,tcp,22,,ssh\n"
           "2026-12-25 10:00:00,no-es-ip,tcp,22,,ssh\n")
CSV_SINK = ("timestamp,src_ip,src_port,protocol,infection\n"
            "2026-12-25 11:30:00,192.0.2.20,51234,tcp,andromeda\n")


class _Resp:
    def __init__(self, cuerpo):
        self._b = cuerpo.encode("utf-8") if isinstance(cuerpo, str) else cuerpo

    def read(self, n=-1):
        return self._b if n is None or n < 0 else self._b[:n]

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class ApiFalsa:
    """Shadowserver simulado: verifica el HMAC2 de cada llamada como lo haría el servicio."""

    def __init__(self, informes=None, csv=None, error=None):
        self.informes = informes if informes is not None else {}
        self.csv = csv or {}
        self.error = error
        self.llamadas = []

    def __call__(self, req, timeout=None):
        url = req.full_url
        self.llamadas.append(url)
        if self.error:
            raise self.error
        if url.startswith(ss.DESCARGA):
            return _Resp(self.csv[url[len(ss.DESCARGA):]])
        cuerpo = req.data
        esperado = hmac.new(SECRETO.encode(), cuerpo, hashlib.sha256).hexdigest()
        if req.get_header("Hmac2") != esperado:
            return _Resp(json.dumps({"error": "invalid HMAC"}))
        pet = json.loads(cuerpo)
        if pet.get("apikey") != KEY:
            return _Resp(json.dumps({"error": "unknown apikey"}))
        metodo = url[len(ss.API):]
        if metodo == "key/info":
            return _Resp(json.dumps({"apikey": "oculta"}))
        if metodo == "reports/list":
            return _Resp(json.dumps(self.informes.get(pet["date"], [])))
        return _Resp(json.dumps({"error": "método desconocido"}))


def _api_normal():
    return ApiFalsa(
        informes={"2026-12-26": [{"id": "abc123def456?x=1", "report": "scan_ssh", "type": "scan_ssh",
                                  "timestamp": "2026-12-25", "file": "x.csv", "url": ""}],
                  "2026-12-25": [{"id": "zzz987yyy654_q", "report": "sinkhole-events", "type": "event4_sinkhole",
                                  "timestamp": "2026-12-25", "file": "y.csv", "url": ""}]},
        csv={"abc123def456?x=1": CSV_SSH, "zzz987yyy654_q": CSV_SINK})


class Firma(unittest.TestCase):
    def test_hmac2_es_del_cuerpo_exacto(self):
        api = ApiFalsa()
        visto = {}

        def abrir(req, timeout=None):
            visto["cuerpo"], visto["hmac"] = req.data, req.get_header("Hmac2")
            return api(req, timeout)
        ss.llamar("key/info", {}, KEY, SECRETO, abrir)
        self.assertEqual(visto["hmac"], hmac.new(SECRETO.encode(), visto["cuerpo"], hashlib.sha256).hexdigest())
        self.assertEqual(json.loads(visto["cuerpo"])["apikey"], KEY)

    def test_probar_valida_e_invalida(self):
        self.assertIs(ss.probar(KEY, SECRETO, ApiFalsa())[0], True)
        self.assertIs(ss.probar(KEY, "otro-secreto", ApiFalsa())[0], False)
        self.assertIs(ss.probar("", SECRETO, ApiFalsa())[0], False)
        err = urllib.error.HTTPError(ss.API, 403, "x", {}, io.BytesIO(b""))
        self.assertIs(ss.probar(KEY, SECRETO, ApiFalsa(error=err))[0], False)
        self.assertIs(ss.probar(KEY, SECRETO, ApiFalsa(error=OSError("sin red")))[0], None)

    def test_descarga_rechaza_id_raro(self):
        with self.assertRaises(ValueError):
            ss.descargar("../../etc/passwd", ApiFalsa())


class Ciclo(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.ruta = os.path.join(self.dir, "shadowserver.json")

    def test_lista_descarga_y_csv(self):
        api = _api_normal()
        fila = ss.actualizar(self.ruta, KEY, SECRETO, AHORA, {}, abrir=api, hoy=HOY)
        self.assertEqual(fila["estado"], "valido")
        self.assertEqual(fila["tipo"], "hallazgos")
        self.assertEqual(fila["auth"], "shadowserver")
        h = ss.cargar(self.ruta)["hallazgos"]
        self.assertIn("scan_ssh|192.0.2.10|22", h)
        self.assertIn("sinkhole-events|192.0.2.20|51234", h)
        self.assertEqual(h["sinkhole-events|192.0.2.20|51234"]["detalle"], "andromeda")
        self.assertFalse(any("no-es-ip" in k for k in h))
        self.assertTrue(any(u == ss.DESCARGA + "abc123def456?x=1" for u in api.llamadas))
        self.assertEqual(fila["count"], 3)

    def test_dedupe_mismo_informe_y_misma_observacion(self):
        ss.actualizar(self.ruta, KEY, SECRETO, AHORA, {}, abrir=_api_normal(), hoy=HOY)
        # el mismo informe otra vez (forzado): ya visto, no se baja ni cuenta dos veces
        api = _api_normal()
        ss.actualizar(self.ruta, KEY, SECRETO, AHORA + 10, {}, forzar=True, abrir=api, hoy=HOY)
        self.assertFalse(any(u.startswith(ss.DESCARGA) for u in api.llamadas))
        datos = ss.cargar(self.ruta)
        self.assertEqual(datos["hallazgos"]["scan_ssh|192.0.2.10|22"]["veces"], 1)
        # misma observación en otro informe del mismo tipo (mismo timestamp): no suma
        ss.unir(datos, ss.filas(CSV_SSH, "scan_ssh", "scan_ssh", AHORA))
        self.assertEqual(datos["hallazgos"]["scan_ssh|192.0.2.10|22"]["veces"], 1)
        # una observación posterior sí: última vez y veces
        ss.unir(datos, ss.filas(CSV_SSH.replace("2026-12-25 10", "2026-12-26 09"), "scan_ssh", "scan_ssh", AHORA))
        x = datos["hallazgos"]["scan_ssh|192.0.2.10|22"]
        self.assertEqual(x["veces"], 2)
        self.assertGreater(x["ultima"], x["primera"])

    def test_retencion_30_dias(self):
        datos = {"informes": {"viejo": AHORA - 31 * 86400, "nuevo": AHORA},
                 "hallazgos": {"a|192.0.2.1|": {"ultima": AHORA - 31 * 86400, "primera": 0},
                               "b|192.0.2.2|": {"ultima": AHORA - 29 * 86400, "primera": 0}}}
        ss.podar(datos, AHORA)
        self.assertEqual(list(datos["hallazgos"]), ["b|192.0.2.2|"])
        self.assertEqual(list(datos["informes"]), ["nuevo"])

    def test_baja_cuando_toca_y_no_antes(self):
        fila = ss.actualizar(self.ruta, KEY, SECRETO, AHORA, {}, abrir=_api_normal(), hoy=HOY)
        api = _api_normal()
        fila2 = ss.actualizar(self.ruta, KEY, SECRETO, AHORA + 15 * 60, fila, abrir=api, hoy=HOY)
        self.assertEqual(api.llamadas, [])                     # a los 15 min, nada
        self.assertEqual(fila2["fetched_valid"], AHORA)
        api = _api_normal()
        ss.actualizar(self.ruta, KEY, SECRETO, AHORA + 15 * 60, fila, forzar=True, abrir=api, hoy=HOY)
        self.assertTrue(api.llamadas)                         # clave nueva: marca forzar
        api = _api_normal()
        ss.actualizar(self.ruta, KEY, SECRETO, AHORA + ss.INTERVALO_S + 1, fila, abrir=api, hoy=HOY)
        self.assertTrue(api.llamadas)                         # al día siguiente, sí

    def test_error_reintenta_a_la_hora(self):
        fila = ss.actualizar(self.ruta, KEY, SECRETO, AHORA, {}, abrir=ApiFalsa(error=OSError("caída")), hoy=HOY)
        self.assertEqual(fila["estado"], "error")
        self.assertEqual(fila["reintento"], AHORA + ss.REINTENTO_S)
        api = _api_normal()
        ss.actualizar(self.ruta, KEY, SECRETO, AHORA + 600, fila, abrir=api, hoy=HOY)
        self.assertEqual(api.llamadas, [])
        ss.actualizar(self.ruta, KEY, SECRETO, AHORA + ss.REINTENTO_S + 1, fila, abrir=api, hoy=HOY)
        self.assertTrue(api.llamadas)

    def test_sin_clave_y_clave_rechazada(self):
        api = _api_normal()
        self.assertEqual(ss.actualizar(self.ruta, "", "", AHORA, {}, abrir=api)["estado"], "sin-clave")
        self.assertEqual(api.llamadas, [])
        fila = ss.actualizar(self.ruta, KEY, "otro", AHORA, {}, abrir=_api_normal(), hoy=HOY)
        self.assertEqual(fila["estado"], "sin-clave")
        err = urllib.error.HTTPError(ss.API, 401, "x", {}, io.BytesIO(b""))
        self.assertEqual(ss.actualizar(self.ruta, KEY, SECRETO, AHORA, {}, abrir=ApiFalsa(error=err))["estado"],
                         "sin-clave")


class Puntos(unittest.TestCase):
    PUB = {"r1": ["192.0.2.0/28"], "r2": ["192.0.2.20"]}

    def test_ip_ajena_fuera_y_punto_asociado(self):
        hs = [{"ip": "192.0.2.10"}, {"ip": "192.0.2.20"}, {"ip": "198.51.100.5"}]
        out = ss.asociar(hs, self.PUB)
        self.assertEqual([(h["ip"], h["pid"]) for h in out], [("192.0.2.10", "r1"), ("192.0.2.20", "r2")])
        solo_r1 = ss.asociar(hs, self.PUB, puede_ver=lambda p: p == "r1")
        self.assertEqual([h["ip"] for h in solo_r1], ["192.0.2.10"])

    def test_nombres_legibles(self):
        self.assertEqual(ss.nombre("scan_ssh"), "Servicio expuesto: SSH")
        self.assertIn("infectado", ss.nombre("sinkhole-events"))
        self.assertIn("honeypot", ss.nombre("honeypot-brute-force-events"))

    def test_aviso_diario_con_enfriamiento(self):
        d = tempfile.mkdtemp()
        datos, aviso = os.path.join(d, "ss.json"), os.path.join(d, "aviso.json")
        enviar = Mock(return_value=True)
        self.assertIsNone(ss.avisar(aviso, datos, self.PUB, enviar, str, "ids", AHORA))   # arranca sin avisar
        ss._guardar(datos, {"informes": {}, "hallazgos": {
            "scan_ssh|192.0.2.10|22": {"informe": "scan_ssh", "ip": "192.0.2.10", "puerto": "22",
                                       "primera": AHORA + 100, "ultima": AHORA + 100, "veces": 1},
            "scan_ssh|198.51.100.5|22": {"informe": "scan_ssh", "ip": "198.51.100.5", "puerto": "22",
                                         "primera": AHORA + 100, "ultima": AHORA + 100, "veces": 1}}})
        texto = ss.avisar(aviso, datos, self.PUB, enviar, str, "ids", AHORA + 200)
        self.assertIn("1 hallazgo nuevo", texto)
        self.assertNotIn("198.51.100.5", texto)
        enviar.reset_mock()
        self.assertIsNone(ss.avisar(aviso, datos, self.PUB, enviar, str, "ids", AHORA + 3600))
        enviar.assert_not_called()                                  # enfriamiento de un día

    def test_aviso_cuenta_desde_la_descarga_no_desde_la_observacion(self):
        # los informes llegan con un día de retraso: lo observado ayer y bajado hoy es nuevo
        d = tempfile.mkdtemp()
        datos, aviso = os.path.join(d, "ss.json"), os.path.join(d, "aviso.json")
        ss._guardar(aviso, {"desde": AHORA, "enviado": 0, "fallido": 0})
        ruta = os.path.join(d, "ss.json")
        ss.actualizar(ruta, KEY, SECRETO, AHORA + 3600, {}, abrir=_api_normal(), hoy=HOY)
        texto = ss.avisar(aviso, datos, self.PUB, Mock(return_value=True), str, "ids", AHORA + 7200)
        self.assertIn("2 hallazgos nuevos", texto)      # 192.0.2.10 y 192.0.2.20; la ajena no

    def test_aviso_fallido_se_reintenta(self):
        d = tempfile.mkdtemp()
        datos, aviso = os.path.join(d, "ss.json"), os.path.join(d, "aviso.json")
        ss._guardar(aviso, {"desde": AHORA, "enviado": 0, "fallido": 0})
        ss._guardar(datos, {"informes": {}, "hallazgos": {"x|192.0.2.10|": {
            "informe": "x", "ip": "192.0.2.10", "puerto": "", "primera": AHORA + 5, "ultima": AHORA + 5, "veces": 1}}})
        mal = Mock(return_value=False)
        self.assertIsNone(ss.avisar(aviso, datos, self.PUB, mal, str, "ids", AHORA + 10))
        self.assertIsNone(ss.avisar(aviso, datos, self.PUB, mal, str, "ids", AHORA + 60))
        self.assertEqual(mal.call_count, 1)
        bien = Mock(return_value=None)                                # sin canal: cuenta como enviado
        self.assertTrue(ss.avisar(aviso, datos, self.PUB, bien, str, "ids", AHORA + 10 + ss.AVISO_REINTENTO_S))


class NoEsBloqueo(unittest.TestCase):
    def test_feeds_update_no_mete_hallazgos_en_listas(self):
        texto = open(os.path.join(LIB, "feeds_update.py"), encoding="utf-8").read()
        self.assertIn('s.get("tipo") == "hallazgos"', texto)
        self.assertIn("shadowserver.actualizar(", texto)

    def test_secretos_cifrados_en_feeds_conf(self):
        texto = open(os.path.join(LIB, "dashboard.py"), encoding="utf-8").read()
        inicio = texto.index("FEEDS_SECRETOS = (")
        bloque = texto[inicio:texto.index(")", inicio)]
        self.assertIn("SHADOWSERVER_API_KEY", bloque)
        self.assertIn("SHADOWSERVER_SECRET", bloque)


class Api(unittest.TestCase):
    def test_hallazgos_red_sin_clave_en_respuesta(self):
        import api_proteccion
        d = SimpleNamespace(TZ_EC=None, hallazgos_red=Mock(return_value={
            "configurada": True, "estado": "valido", "reintento": 0, "actualizado": AHORA,
            "alta": ss.ALTA, "hallazgos": [{"ip": "192.0.2.10", "pid": "r1", "punto": "Punto 1",
                                            "informe": "scan_ssh", "nombre": "Servicio expuesto: SSH",
                                            "puerto": "22", "primera": AHORA, "ultima": AHORA, "veces": 1}]}))
        estado, r = api_proteccion.hallazgos_red(SimpleNamespace(d=d))
        self.assertEqual(estado, 200)
        self.assertEqual(r["hallazgos"][0]["punto"], "Punto 1")
        self.assertNotIn(KEY, json.dumps(r))

    def test_guardar_no_devuelve_la_clave(self):
        import api_ajustes
        d = SimpleNamespace(shadowserver_guardar=Mock(return_value=(True, "Clave guardada y válida")),
                            bitacora=Mock())
        estado, r = api_ajustes.shadowserver(SimpleNamespace(d=d, cuerpo={"clave": KEY, "secreto": SECRETO}))
        self.assertEqual(estado, 200)
        d.shadowserver_guardar.assert_called_once_with(KEY, SECRETO)
        self.assertNotIn(KEY, json.dumps(r))
        self.assertNotIn(KEY, str(d.bitacora.call_args))
        self.assertNotIn(SECRETO, str(d.bitacora.call_args))

    def test_rutas_con_permiso(self):
        import api_ajustes
        import api_proteccion
        rutas = {(r.metodo, r.patron): r.permiso for r in api_ajustes.RUTAS + api_proteccion.RUTAS}
        self.assertEqual(rutas[("GET", "/api/v1/hallazgos-red")], "reputacion.ver")
        self.assertEqual(rutas[("PUT", "/api/v1/ajustes/feeds/shadowserver")], "ajustes.feeds")


if __name__ == "__main__":
    unittest.main()
