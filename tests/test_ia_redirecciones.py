"""Issue #14: las llamadas a las IAs no siguen redirecciones.

Tipo: error (seguridad). Con Ollama/Otro por http a una IP privada, o con cualquier proveedor, un 3xx
podía llevar la petición (con la cabecera Authorization y los datos) a otra máquina, porque urllib
sigue las redirecciones solo. Ahora todo pasa por ia_proveedores.abrir: el 3xx es un fallo de esa IA,
sin pausa, y el reparto pasa a la siguiente.

Servidores HTTP de verdad en 127.0.0.1: «desvio» responde 302/307 hacia «destino», que apunta todo lo
que le llega; «destino» no debe recibir nada. Claves falsas, dominios example.net.
"""
import http.server
import io
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from unittest import mock

AQUI = os.path.dirname(os.path.abspath(__file__))
LIB = os.path.join(os.path.dirname(AQUI), "images", "panel", "rootfs", "usr", "local", "lib", "ids-panel")
for ruta in (AQUI, LIB):
    if ruta not in sys.path:
        sys.path.insert(0, ruta)

import ia_dominios  # noqa: E402
import ia_proveedores  # noqa: E402
from fixtures.panel2._dash_p import PanelP  # noqa: E402

CHAT_OK = {"choices": [{"message": {"content": '{"ok": true}'}}]}


class _Servidor(object):
    """Servidor HTTP local. `modo`: ("desvio", código, url destino) o ("responde", objeto JSON)."""

    def __init__(self, modo):
        self.vistas = []          # (método, ruta, Authorization)
        propio = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _atender(self):
                largo = int(self.headers.get("Content-Length") or 0)
                if largo:
                    self.rfile.read(largo)
                propio.vistas.append((self.command, self.path, self.headers.get("Authorization")))
                if modo[0] == "desvio":
                    self.send_response(modo[1])
                    self.send_header("Location", modo[2] + self.path)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                cuerpo = json.dumps(modo[1]).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(cuerpo)))
                self.end_headers()
                self.wfile.write(cuerpo)

            do_GET = do_POST = _atender

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.base = "http://127.0.0.1:%d" % self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def cerrar(self):
        self.srv.shutdown()
        self.srv.server_close()


class Base(unittest.TestCase):
    def setUp(self):
        self.destino = _Servidor(("responde", CHAT_OK))
        self.addCleanup(self.destino.cerrar)

    def desvio(self, codigo=302):
        s = _Servidor(("desvio", codigo, self.destino.base))
        self.addCleanup(s.cerrar)
        return s


class Abrir(Base):
    """ia_proveedores.abrir: el 3xx sube como HTTPError y el destino no recibe nada."""

    def test_sin_abrir_urllib_si_seguiria(self):
        # control: demuestra que el montaje detecta el problema (urlopen normal sí llega al destino)
        d = self.desvio()
        with urllib.request.urlopen(d.base + "/v1/models", timeout=5) as r:
            self.assertEqual(r.status, 200)
        self.assertEqual(len(self.destino.vistas), 1)

    def test_get_y_post_no_se_siguen(self):
        for codigo in (301, 302, 303, 307, 308):
            d = self.desvio(codigo)
            for datos in (None, b'{"model": "m"}'):
                req = urllib.request.Request(d.base + "/v1/chat/completions", data=datos,
                                             headers={"Authorization": "Bearer clave-falsa"})
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    ia_proveedores.abrir(req, timeout=5, urlopen=urllib.request.urlopen)
                self.assertEqual(ctx.exception.code, codigo)
                self.assertTrue(ia_proveedores.es_redireccion(ctx.exception))
                texto = ia_proveedores.texto_redireccion(ctx.exception, "Ollama (tu red)")
                self.assertIn("redirección (HTTP %d) y no se sigue" % codigo, texto)
                self.assertNotIn("127.0.0.1", texto)
        self.assertEqual(self.destino.vistas, [])

    def test_sin_redireccion_responde_normal(self):
        req = urllib.request.Request(self.destino.base + "/v1/chat/completions", data=b"{}")
        with ia_proveedores.abrir(req, timeout=5) as r:
            self.assertEqual(json.load(r), CHAT_OK)


def _ficha(nombre, prov, chat):
    return {"ranura": nombre, "proveedor": prov, "nombre": ia_proveedores.PROVEEDORES[prov]["nombre"],
            "url": chat, "chat": chat, "modelos_url": chat + "/models", "key": "clave-" + nombre,
            "modelo": "modelo-" + nombre, "cuota": 90, "activa": True, "preferida": False}


class Panel(Base):
    """dashboard: chat, comprobar modelo y lista de modelos; ia_dominios: los lotes."""

    def setUp(self):
        super().setUp()
        self.panel = PanelP()
        self.addCleanup(self.panel.cerrar)
        self.d = self.panel.d
        self.d.ia_dominios._PAUSA.clear()
        self.addCleanup(self.d.ia_dominios._PAUSA.clear)
        self._sin_averias()
        self.addCleanup(self._sin_averias)
        self.bueno = _Servidor(("responde", CHAT_OK))
        self.addCleanup(self.bueno.cerrar)

    def _sin_averias(self):
        """Una redirección saca a esa IA del reparto (avería): cada prueba empieza sin ninguna."""
        for eid in ("groq", "opencode", "openrouter", "ollama", "otro"):
            self.d.ia_dominios.reparar(eid)
        self.d.ia_dominios._AVERIAS.clear()

    def _con(self, *fichas):
        tabla = {x["ranura"]: x for x in fichas}
        return mock.patch.object(self.d, "ia_ranura", side_effect=lambda n: tabla.get(n))

    def test_chat_pasa_a_la_siguiente_sin_pausa(self):
        d = self.desvio(307)
        p = _ficha("groq", "groq", d.base + "/v1")
        r = _ficha("opencode", "opencode", self.bueno.base + "/v1")
        with self._con(p, r):
            txt, usada = self.d._ia_chat({"messages": []})
        self.assertEqual((txt, usada["ranura"]), ('{"ok": true}', "opencode"))
        self.assertEqual(len(d.vistas), 1)
        self.assertEqual(self.destino.vistas, [])          # la clave no salió hacia el destino
        self.assertEqual(self.d.ia_dominios.pausa_restante("groq"), 0)   # no es un 429
        # fallo de configuración: Groq sale del reparto (se reintenta a la hora) con el motivo
        self.assertIn("no se sigue", self.d.ia_dominios.averia("groq")["motivo"])

    def test_comprobar_modelo_y_lista_de_modelos(self):
        d = self.desvio()
        f = _ficha("otro", "otro", d.base + "/v1")
        with self._con(f), mock.patch.object(self.d, "_ia_url_modelos", return_value=(d.base + "/v1/models", "")):
            ok, msg, modelos = self.d.ia_modelos_ranura("otro")
            self.assertEqual((ok, modelos), (None, []))
            self.assertIn("redirección (HTTP 302) y no se sigue", msg)
            res = self.d.ia_probar_modelo_ranura("otro", "modelo-otro")
            self.assertFalse(res["ok"])
            self.assertIn("redirección (HTTP 302) y no se sigue", res["msg"])
        self.assertEqual(self.destino.vistas, [])

    def test_lote_de_dominios_va_a_la_siguiente(self):
        d = self.desvio()
        respuesta_lote = {"choices": [{"message": {"content": json.dumps(
            {"dominios": {"a.example.net": {"veredicto": "dudoso", "motivo": "Sin indicio"}}})}}]}
        bueno = _Servidor(("responde", respuesta_lote))
        self.addCleanup(bueno.cerrar)
        provs = [{"ranura": "groq", "nombre": "Groq", "url": d.base + "/v1", "key": "k1", "modelo": "m1",
                  "reservar": lambda: True},
                 {"ranura": "opencode", "nombre": "OpenCode", "url": bueno.base + "/v1", "key": "k2",
                  "modelo": "m2", "reservar": lambda: True}]
        carpeta = tempfile.TemporaryDirectory()
        self.addCleanup(carpeta.cleanup)
        ruta = os.path.join(carpeta.name, "ia-dominios.json")
        with mock.patch.object(ia_dominios.sys, "stderr", io.StringIO()) as err:
            res = ia_dominios.revisar(["a.example.net"], "prueba", ruta=ruta, timeout=5, proveedores=provs)
        self.assertEqual(res["a.example.net"]["veredicto"], "dudoso")
        self.assertIn("no se sigue", err.getvalue())
        self.assertEqual(self.destino.vistas, [])
        self.assertEqual(ia_dominios.pausa_restante("groq"), 0)


if __name__ == "__main__":
    unittest.main()
