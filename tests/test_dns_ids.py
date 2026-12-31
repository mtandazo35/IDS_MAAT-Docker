"""Pruebas del estado, los formatos y la zona RPZ del DNS del IDS."""
import importlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

LIB = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                   "images", "panel", "rootfs", "usr", "local", "lib", "ids-panel")


class DnsIds(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="ids-dnsids-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        env = mock.patch.dict(os.environ, {"IDS_PANEL_DIR": os.path.join(self.tmp, "panel"),
                                          "IDS_DATOS": os.path.join(self.tmp, "datos"),
                                          "IDS_RUN": os.path.join(self.tmp, "run")})
        env.start()
        self.addCleanup(env.stop)
        if LIB not in sys.path:
            sys.path.insert(0, LIB)
        import nodos
        import dns_ids
        self.n = importlib.reload(nodos)
        self.d = importlib.reload(dns_ids)
        os.makedirs(self.n.CONF, exist_ok=True)
        os.makedirs(os.path.join(self.n.FEEDS, "src"), exist_ok=True)
        # ninguna prueba resuelve nombres de verdad: todo nombre es una IP pública de ejemplo,
        # salvo los de self.resuelve
        self.resuelve = {}
        resolver = mock.patch.object(self.d.socket, "getaddrinfo", side_effect=self._getaddrinfo)
        resolver.start()
        self.addCleanup(resolver.stop)

    def _getaddrinfo(self, host, puerto, *a, **k):
        import ipaddress
        import socket
        try:
            ips = [str(ipaddress.ip_address(host.strip("[]")))]
        except ValueError:
            ips = self.resuelve.get(host, ["93.184.215.14"])
        return [(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, puerto))
                for ip in ips]

    def test_direccion_guardada_de_la_lista_de_serie_no_manda(self):
        os.makedirs(os.path.dirname(self.d.ruta()), exist_ok=True)
        with open(self.d.ruta(), "w", encoding="utf-8") as f:
            json.dump({"listas": [dict(self.d._serie(), url="https://example.net/vieja.txt", dominios=7)]}, f)
        lista = self.d.cargar()["listas"][0]
        self.assertEqual((lista["url"], lista["dominios"]), (self.d.URL_CONOCIDOS, 7))

    def escribir(self, ruta, contenido):
        with open(ruta, "w", encoding="utf-8") as f:
            f.write(contenido)

    def test_migracion(self):
        self.escribir(self.d.ruta(), json.dumps({"activo": True, "dns_propio": True,
                                                "token_hash": "anterior", "dominios": {"a.example": {}}}))
        estado = self.d.cargar()
        self.assertTrue(estado["activo"] and estado["dns_propio"])
        self.assertEqual(estado["listas"][0]["id"], "hagezi-tif-medium")
        self.assertTrue(estado["listas"][0]["activa"])
        with open(self.d.ruta(), encoding="utf-8") as f:
            guardado = json.load(f)
        self.assertNotIn("token_hash", guardado)
        self.assertNotIn("dominios", guardado)
        self.assertTrue(guardado["dns_propio"])
        self.d.poner_activo(False)

    def test_formatos_y_entradas_invalidas(self):
        lineas = ["# comentario", "$ORIGIN rpz.example.", "uno.example CNAME .",
                  "*.uno.example CNAME .", "dos.example. 60 IN CNAME .",
                  "0.0.0.0 tres.example cuatro.example # comentario", "::1 cinco.example",
                  "||seis.example^", "SIETE.EXAMPLE", "*.siete.example", "invalido.example.",
                  "||rota.example^$script", "a..example", "x" * 64 + ".example"]
        dominios, invalidos = self.d.interpretar_lista(lineas)
        self.assertEqual(dominios, {"uno.example", "dos.example", "tres.example", "cuatro.example",
                                    "cinco.example", "seis.example", "siete.example"})
        self.assertEqual(invalidos, 4)

    def test_descarga_intervalo_y_error_conserva_copia(self):
        respuesta = io.BytesIO(b"||uno.example^\ninvalido..example\n")
        respuesta.headers = {}
        abrir = mock.Mock(return_value=respuesta)
        self.d.descargar_listas(abrir=abrir)
        fuente = self.d.fuentes()[3]
        self.assertEqual((fuente["estado"], fuente["dominios"], fuente["invalidos"]), ("ok", 1, 1))
        self.d.descargar_listas(abrir=abrir)
        self.assertEqual(abrir.call_count, 1)
        self.d.descargar_listas(forzar=True, abrir=mock.Mock(side_effect=OSError("fallo")))
        self.assertEqual(self.d.fuentes()[3]["estado"], "error")
        self.assertEqual(self.d._leer(self.d._ruta_lista("hagezi-tif-medium")), {"uno.example"})

    def test_zona_fuentes_dedupe_y_tope(self):
        self.escribir(os.path.join(self.n.FEEDS, "domains.lst"), "dos.example\turlhaus\nuno.example\tthreatfox\n")
        self.escribir(self.d._ruta_lista("hagezi-tif-medium"), "uno.example\ntres.example\n")
        zona = os.path.join(self.tmp, "ids.zone")
        self.assertEqual(self.d.regenerar(zona), (True, True))
        with open(zona, encoding="utf-8") as f:
            contenido = f.read()
        self.assertEqual(contenido.count("uno.example CNAME ."), 2)
        self.assertEqual(self.d.cargar()["zona"]["dominios"], 3)

        with mock.patch.object(self.d, "TOPE_PUBLICADOS", 2):
            self.assertEqual(self.d.regenerar(zona), (True, True))
            with open(zona, encoding="utf-8") as f:
                contenido = f.read()
            # primero los feeds: lo que se recorta sale de las listas, nunca de los feeds
            self.assertIn("dos.example CNAME .", contenido)
            self.assertIn("uno.example CNAME .", contenido)
            self.assertNotIn("tres.example CNAME .", contenido)
            self.assertTrue(self.d.cargar()["zona"]["recortada"])
            with mock.patch.object(self.d.os, "replace", wraps=self.d.os.replace) as reemplazar:
                self.assertEqual(self.d.regenerar(zona), (True, False))
                reemplazar.assert_not_called()
        self.d.cambiar_lista("feeds", activa=False)
        self.assertEqual(self.d.regenerar(zona), (True, True))
        self.assertEqual(self.d.cargar()["zona"]["dominios"], 2)

    def test_phishing_nunca_y_migracion(self):
        for dominio in ("google.com", "lgtvsdp.com", "notifications.googleapis.com"):
            with self.assertRaisesRegex(ValueError, "ya está en la lista de serie"):
                self.d.agregar_nunca(dominio, "", "usuario")
        self.escribir(self.d.ruta(), json.dumps({"activo": True}))
        self.assertTrue(self.d.cargar()["phishing_activa"])
        self.assertEqual(self.d.cargar()["nunca"], [])
        self.d.agregar_nunca("Protegido.Ejemplo.Test.", "nota", "usuario")
        self.assertTrue(self.d.excluido("sub.protegido.ejemplo.test"))
        self.assertFalse(self.d.excluido("ejemplo.test"))
        self.assertFalse(self.d.excluido("ejemplo.com"))
        self.assertTrue(self.d.excluido("sub.lgtvsdp.com"))
        self.escribir(os.path.join(self.n.FEEDS, "phishing.lst"),
                      "ejemplo.com\topenphish\nsub.protegido.ejemplo.test\topenphish\n")
        zona = os.path.join(self.tmp, "ids.zone")
        self.d.regenerar(zona)
        with open(zona, encoding="utf-8") as f:
            contenido = f.read()
        self.assertIn("ejemplo.com CNAME .", contenido)
        self.assertNotIn("protegido.ejemplo.test CNAME .", contenido)
        self.d.cambiar_lista("phishing", activa=False)
        self.d.regenerar(zona)
        with open(zona, encoding="utf-8") as f:
            self.assertNotIn("ejemplo.com CNAME .", f.read())
        self.d.borrar_nunca("protegido.ejemplo.test")
        self.assertFalse(self.d.excluido("sub.protegido.ejemplo.test"))

    def test_tope_recorta_listas_no_feeds(self):
        """Corrección: con más dominios de feeds de los que caben en el hueco, las listas ceden
        su sitio aunque vayan antes por orden alfabético."""
        self.escribir(os.path.join(self.n.FEEDS, "domains.lst"), "zz-feed.example\turlhaus\n")
        self.escribir(self.d._ruta_lista("hagezi-tif-medium"), "aa.example\nbb.example\n")
        zona = os.path.join(self.tmp, "ids.zone")
        with mock.patch.object(self.d, "TOPE_PUBLICADOS", 2):
            self.assertEqual(self.d.regenerar(zona)[0], True)
        with open(zona, encoding="utf-8") as f:
            contenido = f.read()
        self.assertIn("zz-feed.example CNAME .", contenido)
        self.assertIn("aa.example CNAME .", contenido)
        self.assertNotIn("bb.example CNAME .", contenido)
        self.assertEqual(self.d.cargar()["zona"], dict(self.d.cargar()["zona"], dominios=2, recortada=True))

    def test_reintento_a_la_hora_tras_error(self):
        """Corrección: si la última descarga quedó en error se reintenta a la hora, no a las 12 h;
        si fue bien, se espera el intervalo."""
        t = [1_000_000]
        with mock.patch.object(self.d.time, "time", side_effect=lambda: t[0]):
            self.d.descargar_listas(abrir=mock.Mock(side_effect=OSError("fallo")))
            self.assertEqual(self.d.fuentes()[3]["estado"], "error")
            abrir = mock.Mock(side_effect=OSError("fallo"))
            t[0] += 1800                                  # media hora: aún no
            self.d.descargar_listas(abrir=abrir)
            self.assertEqual(abrir.call_count, 0)
            t[0] += 1800                                  # a la hora: reintenta
            respuesta = io.BytesIO(b"uno.example\n")
            respuesta.headers = {}
            abrir = mock.Mock(return_value=respuesta)
            self.d.descargar_listas(abrir=abrir)
            self.assertEqual(abrir.call_count, 1)
            self.assertEqual(self.d.fuentes()[3]["estado"], "ok")
            t[0] += 3600                                  # bien: hasta las 12 h no vuelve
            abrir = mock.Mock()
            self.d.descargar_listas(abrir=abrir)
            abrir.assert_not_called()

    def test_redirecciones_solo_http(self):
        """El opener de las listas solo sigue redirecciones a http/https."""
        import urllib.error
        import urllib.request
        manejador = self.d._RedirHttp()
        pet = urllib.request.Request("https://example.com/lista")
        for url in ("ftp://example.com/x", "file:///etc/passwd"):
            with self.assertRaises(urllib.error.HTTPError):
                manejador.redirect_request(pet, None, 302, "Found", {}, url)
        nueva = manejador.redirect_request(pet, None, 302, "Found", {}, "https://example.org/lista")
        self.assertEqual(nueva.full_url, "https://example.org/lista")
        self.assertTrue(callable(self.d._abridor()))

    def test_migracion_sin_poder_escribir_sigue(self):
        """Corrección: si la migración no puede guardar (disco de solo lectura, lleno) se sigue
        con lo leído en vez de un 500."""
        self.escribir(self.d.ruta(), json.dumps({"activo": True, "token_hash": "anterior"}))
        with mock.patch.object(self.d, "guardar", side_effect=OSError("solo lectura")):
            self.assertTrue(self.d.cargar()["activo"])

    def test_nombre_de_la_fuente_feeds(self):
        self.assertEqual(self.d.fuentes()[0]["nombre"], "Feeds de dominios (URLhaus, ThreatFox)")
        with self.assertRaises(ValueError):
            self.d.agregar("Feeds de dominios (URLhaus, ThreatFox)", "https://example.com/l", "ana")

    def test_estado_de_feeds_refleja_error_con_copia_vigente(self):
        self.escribir(os.path.join(self.n.FEEDS, "domains.lst"), "uno.example\turlhaus\n")
        meta = {"generated": 123, "sources": {"urlhaus": {"estado": "error"},
                                              "threatfox": {"estado": "valido"}}}
        self.escribir(os.path.join(self.n.FEEDS, "reputation.meta"), json.dumps(meta))
        fuente = self.d.fuentes()[0]
        self.assertEqual((fuente["estado"], fuente["dominios"], fuente["actualizada"]), ("error", 1, 123))
        self.assertIn("urlhaus", fuente["error"])

    # --- SSRF ------------------------------------------------------------------------------
    def test_agregar_rechaza_redes_internas(self):
        self.resuelve.update({"local.example": ["127.0.0.1"], "privada.example": ["10.1.2.3"],
                              "cgnat.example": ["100.64.5.6"], "mixta.example": ["8.8.8.8", "192.168.1.1"],
                              "v6local.example": ["::1"], "v6enlace.example": ["fe80::1"],
                              "mapeada.example": ["::ffff:10.0.0.1"], "multi.example": ["224.0.0.251"],
                              "cero.example": ["0.0.0.0"]})
        urls = ["http://%s/lista" % h for h in self.resuelve] + [
            "http://169.254.169.254/latest/meta-data", "http://127.0.0.1:8080/x", "https://[::1]/x",
            "http://100.100.100.100/x", "http://172.16.0.1/x", "http://240.0.0.1/x"]
        for url in urls:
            with self.assertRaises(ValueError, msg=url) as ctx:
                self.d.agregar("Lista " + url[-20:], url, "ana")
            self.assertEqual(str(ctx.exception), "La URL apunta a una red interna.", url)
        self.assertEqual(len(self.d.cargar()["listas"]), 1)          # no se guardó ninguna
        self.assertEqual(self.d.agregar("Pública", "https://lista.example/l.txt", "ana")["estado"], "pendiente")

    def test_agregar_host_que_no_resuelve_y_limites(self):
        import socket
        with mock.patch.object(self.d.socket, "getaddrinfo", side_effect=socket.gaierror("no existe")):
            with self.assertRaisesRegex(ValueError, "resolver"):
                self.d.agregar("No existe", "https://no-existe.example/l", "ana")
        with self.assertRaisesRegex(ValueError, "demasiado larga"):
            self.d.agregar("Larga", "https://lista.example/" + "a" * 2048, "ana")
        with self.assertRaisesRegex(ValueError, "nombre es demasiado largo"):
            self.d.agregar("n" * 81, "https://lista.example/l", "ana")
        self.assertEqual(self.d.agregar("n" * 80, "https://lista.example/l", "ana")["nombre"], "n" * 80)

    def test_descarga_revalida_el_host(self):
        """Una lista guardada cuyo host pasa a resolver a una red interna no se descarga."""
        self.d.agregar("Cambiante", "https://cambia.example/l", "ana")
        self.resuelve["cambia.example"] = ["10.0.0.7"]
        abrir = mock.Mock(side_effect=OSError("sin red"))
        self.d.descargar_listas(abrir=abrir)
        fuente = next(f for f in self.d.fuentes() if f["id"] == "cambiante")
        self.assertEqual((fuente["estado"], fuente["error"]), ("error", "La URL apunta a una red interna."))
        self.assertTrue(all("cambia.example" not in c.args[0].full_url for c in abrir.call_args_list))

    def test_redireccion_a_red_interna(self):
        import urllib.error
        import urllib.request
        self.resuelve["interna.example"] = ["100.64.0.1"]
        manejador = self.d._RedirHttp()
        pet = urllib.request.Request("https://example.com/lista")
        for url in ("http://interna.example/x", "http://127.0.0.1/x", "http://[fd00::1]/x"):
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                manejador.redirect_request(pet, None, 302, "Found", {}, url)
            self.assertIn("red interna", ctx.exception.msg)

    def test_conexion_a_la_ip_validada(self):
        """Se conecta a la IP que se validó (no se vuelve a resolver: sin DNS rebinding)."""
        self.resuelve.update({"bien.example": ["93.184.215.14"], "mal.example": ["10.9.9.9"]})
        with mock.patch.object(self.d.socket, "create_connection", return_value="sock") as conectar:
            self.assertEqual(self.d._conectar_seguro(("bien.example", 443), 5), "sock")
            conectar.assert_called_once_with(("93.184.215.14", 443), 5, None)
            with self.assertRaises(self.d.DestinoProhibido):
                self.d._conectar_seguro(("mal.example", 80), 5)
            self.assertEqual(conectar.call_count, 1)
        # el opener entero: la conexión a una IP interna acaba en URLError sin abrir el socket
        import urllib.error
        import urllib.request
        with mock.patch.object(self.d.socket, "create_connection") as conectar:
            with self.assertRaises(urllib.error.URLError) as ctx:
                self.d._abridor()(urllib.request.Request("http://mal.example/l"), timeout=1)
            conectar.assert_not_called()
        self.assertIsInstance(ctx.exception.reason, self.d.DestinoProhibido)

    # --- descarga lenta, solapada o enorme ----------------------------------------------------
    def test_plazo_total_de_la_descarga(self):
        class Goteo:
            headers = {}
            def read1(self, n):
                return b"uno.example\n"
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False
        t = [0.0]
        def reloj():
            t[0] += 30
            return t[0]
        with mock.patch.object(self.d, "_reloj", side_effect=reloj):
            self.d.descargar_listas(abrir=mock.Mock(return_value=Goteo()))
        fuente = self.d.fuentes()[3]
        self.assertEqual((fuente["estado"], fuente["error"]), ("error", "La descarga tardó demasiado."))
        self.assertLessEqual(t[0], (self.d.PLAZO_TOTAL_S + 60))

    def test_descarga_en_curso_no_espera(self):
        abrir = mock.Mock()
        self.assertTrue(self.d._descargas.acquire(blocking=False))
        try:
            self.assertFalse(self.d.descargar_listas(forzar=True, abrir=abrir))
        finally:
            self.d._descargas.release()
        abrir.assert_not_called()

    def test_tope_de_dominios_por_lista(self):
        respuesta = io.BytesIO(b"a.example\nb.example\nc.example\nd.example\n")
        respuesta.headers = {}
        with mock.patch.object(self.d, "TOPE_PUBLICADOS", 2):
            self.d.descargar_listas(abrir=mock.Mock(return_value=respuesta))
        fuente = self.d.fuentes()[3]
        self.assertEqual((fuente["estado"], fuente["dominios"]), ("ok", 2))
        self.assertIn("Recortada", fuente["aviso"])
        self.assertEqual(len(self.d._leer(self.d._ruta_lista("hagezi-tif-medium"))), 2)
        respuesta = io.BytesIO(b"a.example\n")
        respuesta.headers = {}
        self.d.descargar_listas(forzar=True, abrir=mock.Mock(return_value=respuesta))
        self.assertEqual(self.d.fuentes()[3]["aviso"], "")

    def test_regenerar_deja_de_leer_al_llegar_al_tope(self):
        self.escribir(self.d._ruta_lista("hagezi-tif-medium"), "".join("d%d.example\n" % i for i in range(50)))
        leidos = []
        original = self.d._dominios_de

        def contar(ruta):
            for d in original(ruta):
                leidos.append(d)
                yield d
        zona = os.path.join(self.tmp, "ids.zone")
        with mock.patch.object(self.d, "TOPE_PUBLICADOS", 3), mock.patch.object(self.d, "_dominios_de", contar):
            self.assertEqual(self.d.regenerar(zona)[0], True)
        self.assertEqual(self.d.cargar()["zona"]["dominios"], 3)
        self.assertTrue(self.d.cargar()["zona"]["recortada"])
        self.assertEqual(len(leidos), 4)

    def test_no_se_bloquean_sufijos_publicos_ni_plataformas(self):
        for d in ("com", "com.ec", "gob.ec", "co.uk", "github.io", "pages.dev", "google.com",
                  "facebook.com", "amazonaws.com", "lgtvsdp.com"):
            self.assertFalse(self.d.dominio_valido(d), d)
            self.assertIn(d, self.d.NUNCA_BLOQUEAR)
        for d in ("malo.github.io", "phishing.pages.dev", "x.example.com.ec"):
            self.assertTrue(self.d.dominio_valido(d), d)
        dominios, invalidos = self.d.interpretar_lista(["github.io", "0.0.0.0 google.com", "||com.ec^",
                                                        "malo.github.io"])
        self.assertEqual((dominios, invalidos), ({"malo.github.io"}, 3))


if __name__ == "__main__":
    unittest.main()
