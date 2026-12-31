"""Bloqueo con la IA en el DNS del IDS (el user, 2026-12-26).

Tipo: mejora (el user, 2026-12-26).
- dns_ids: estado «Bloqueados por la IA» (agregar, quitar -> pasa a «nunca bloquear», fuente en la
  tabla, activar/desactivar, entra en la zona RPZ) y `ya_bloqueados` mirando los dominios padre.
- dashboard.ia_bloquear_dns: solo pregunta a la IA por los dominios de firmas de Suricata que no
  estén ya bloqueados ni en «nunca»; los «malicioso» entran en la lista.
- API: el GET de dns-ids trae `bloqueados_ia`; DELETE …/dns-ids/ia/{dominio} (200 y 404).
- html_report: el DNS del IDS (100.64.0.0/10, puerto 53) no sale en «IPs destino (objetivos)».
Datos de ejemplo: example.net/.org/.com, 192.0.2.x, 100.64.x, 10.0.0.x.
"""
import glob
import http.client
import importlib
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock

AQUI = os.path.dirname(os.path.abspath(__file__))
LIB = os.path.join(os.path.dirname(AQUI), "images", "panel", "rootfs", "usr", "local", "lib", "ids-panel")
if AQUI not in sys.path:
    sys.path.insert(0, AQUI)

from fixtures.panel2._dash_p import PanelP  # noqa: E402
from test_hrep_nodos import Entorno, alerta  # noqa: E402


def escribir(ruta, contenido):
    os.makedirs(os.path.dirname(ruta), exist_ok=True)
    with open(ruta, "w", encoding="utf-8", newline="\n") as f:
        f.write(contenido)


class EstadoIa(unittest.TestCase):
    """dns_ids con un árbol temporal (como test_dns_ids)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="ids-dnsia-")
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
        resolver = mock.patch.object(self.d, "_resolver", side_effect=self._resolver)
        resolver.start()
        self.addCleanup(resolver.stop)

    @staticmethod
    def _resolver(host, puerto):
        import socket
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.215.14", puerto))]

    def test_agregar_y_quitar_pasa_a_nunca(self):
        """Tipo: mejora (el user, 2026-12-26). Quitar un dominio de la IA lo deja en «nunca»."""
        self.assertTrue(self.d.agregar_ia("C2.Example.NET.", "motivo " * 60, "F" * 300, "norte", "modelo-x"))
        self.assertFalse(self.d.agregar_ia("c2.example.net", "otra vez", "", "sur", "modelo-x"))
        self.assertFalse(self.d.agregar_ia("no valido", "", "", "", ""))
        lista = self.d.bloqueados_ia()
        self.assertEqual([x["dominio"] for x in lista], ["c2.example.net"])
        self.assertLessEqual(len(lista[0]["motivo"]), 200)
        self.assertEqual(len(lista[0]["firma"]), 120)
        self.assertEqual((lista[0]["punto"], lista[0]["modelo"]), ("norte", "modelo-x"))
        self.assertIsInstance(lista[0]["agregado"], int)
        with open(self.d.ruta(), encoding="utf-8") as f:              # persistido en dns-ids.json
            self.assertEqual(json.load(f)["bloqueados_ia"][0]["dominio"], "c2.example.net")
        self.assertEqual(self.d.quitar_ia("c2.example.net", "ana"), "c2.example.net")
        self.assertEqual(self.d.bloqueados_ia(), [])
        nunca = {x["dominio"]: x for x in self.d.cargar()["nunca"]}
        self.assertEqual((nunca["c2.example.net"]["nota"], nunca["c2.example.net"]["por"]),
                         ("Quitado de Bloqueados por la IA", "ana"))
        self.assertTrue(self.d.excluido("c2.example.net"))
        self.assertFalse(self.d.agregar_ia("c2.example.net", "", "", "", ""))   # la IA no lo vuelve a poner
        with self.assertRaises(KeyError):
            self.d.quitar_ia("c2.example.net", "ana")

    def test_quitar_si_ya_estaba_en_nunca_no_falla(self):
        """Tipo: mejora (el user, 2026-12-26)."""
        self.assertTrue(self.d.agregar_ia("doble.example.net", "", "", "", ""))
        self.d.agregar_nunca("doble.example.net", "puesto a mano", "luis")
        self.d.quitar_ia("doble.example.net", "ana")
        nunca = [x for x in self.d.cargar()["nunca"] if x["dominio"] == "doble.example.net"]
        self.assertEqual([(x["nota"], x["por"]) for x in nunca], [("puesto a mano", "luis")])

    def test_excluido_respetado(self):
        """Tipo: mejora (el user, 2026-12-26). Nada de «nunca bloquear» entra por la IA."""
        self.d.agregar_nunca("protegido.example.net", "", "ana")
        self.assertFalse(self.d.agregar_ia("x.protegido.example.net", "", "", "", ""))
        self.assertFalse(self.d.agregar_ia("lgtvsdp.com", "", "", "", ""))
        self.assertFalse(self.d.agregar_ia("graph.instagram.com", "", "", "", ""))
        self.assertEqual(self.d.bloqueados_ia(), [])

    def test_ya_bloqueados_mira_los_padres(self):
        """Tipo: mejora (el user, 2026-12-26). La zona publica «*.dominio»: un subdominio de algo
        bloqueado ya está bloqueado."""
        escribir(os.path.join(self.n.FEEDS, "domains.lst"), "malo.example.net\turlhaus\n")
        escribir(os.path.join(self.n.FEEDS, "phishing.lst"), "phish.example.org\n")
        escribir(self.d._ruta_lista("hagezi-tif-medium"), "lista.example.com\n")
        self.d.agregar_ia("ia.example.net", "", "", "", "")
        pedidos = ["a.b.malo.example.net", "malo.example.net", "otro.example.net", "phish.example.org",
                   "x.lista.example.com", "sub.ia.example.net", "example.net"]
        self.assertEqual(self.d.ya_bloqueados(pedidos),
                         {"a.b.malo.example.net", "malo.example.net", "phish.example.org",
                          "x.lista.example.com", "sub.ia.example.net"})
        self.d.cambiar_lista("phishing", activa=False)
        self.d.cambiar_lista("hagezi-tif-medium", activa=False)
        self.assertEqual(self.d.ya_bloqueados(["phish.example.org", "x.lista.example.com"]), set())
        self.assertEqual(self.d.ya_bloqueados([]), set())

    def test_regenerar_segun_ia_activa(self):
        """Tipo: mejora (el user, 2026-12-26)."""
        zona = os.path.join(self.tmp, "ids.zone")

        def contenido():
            self.assertTrue(self.d.regenerar(zona)[0])
            with open(zona, encoding="utf-8") as f:
                return f.read()
        self.d.agregar_ia("ia.example.net", "", "", "", "")
        texto = contenido()
        self.assertIn("\nia.example.net CNAME .\n", texto)
        self.assertIn("\n*.ia.example.net CNAME .\n", texto)
        self.assertEqual(self.d.cambiar_lista("ia", activa=False), "Bloqueados por la IA")
        self.assertNotIn("ia.example.net CNAME", contenido())
        self.d.cambiar_lista("ia", activa=True)
        self.assertIn("ia.example.net CNAME", contenido())
        # el tope recorta las listas de terceros, nunca lo de la IA
        escribir(os.path.join(self.n.FEEDS, "domains.lst"), "f1.example.net\turlhaus\nf2.example.net\turlhaus\n")
        escribir(self.d._ruta_lista("hagezi-tif-medium"), "l1.example.com\n")
        with mock.patch.object(self.d, "TOPE_PUBLICADOS", 2):
            texto = contenido()
        self.assertIn("ia.example.net CNAME", texto)
        self.assertNotIn("l1.example.com CNAME", texto)
        self.assertTrue(self.d.cargar()["zona"]["recortada"])
        # si luego pasa a «nunca», sale de la zona aunque siga en la lista
        self.d.agregar_nunca("ia.example.net", "", "ana")
        self.assertNotIn("ia.example.net CNAME", contenido())

    def test_fuentes_y_cambiar_lista(self):
        """Tipo: mejora (el user, 2026-12-26). La fila de la IA va tras la de phishing."""
        fuentes = self.d.fuentes()
        self.assertEqual([f["id"] for f in fuentes[:4]], ["feeds", "phishing", "ia", "hagezi-tif-medium"])
        ia = fuentes[2]
        self.assertEqual((ia["tipo"], ia["nombre"], ia["activa"], ia["dominios"], ia["estado"], ia["actualizada"]),
                         ("ia", "Bloqueados por la IA", True, 0, "vacia", None))
        self.d.agregar_ia("ia.example.net", "", "", "", "")
        ia = self.d.fuentes()[2]
        self.assertEqual((ia["dominios"], ia["estado"]), (1, "ok"))
        self.assertIsInstance(ia["actualizada"], int)
        self.d.cambiar_lista("ia", activa=False)
        self.assertFalse(self.d.cargar()["ia_activa"])
        self.assertFalse(self.d.fuentes()[2]["activa"])
        with self.assertRaisesRegex(ValueError, "no se puede borrar"):
            self.d.cambiar_lista("ia", borrar=True)
        with self.assertRaisesRegex(ValueError, "Ya existe"):
            self.d.agregar("Bloqueados por la IA", "https://lista.example/l", "ana")

    def test_cargar_valida_lo_guardado(self):
        """Tipo: mejora (el user, 2026-12-26). Lo que no cuadra en dns-ids.json se descarta."""
        escribir(self.d.ruta(), json.dumps({"ia_activa": "si", "bloqueados_ia": [
            {"dominio": "bueno.example.net", "motivo": "m", "firma": "f", "punto": "p", "agregado": 5, "modelo": "x"},
            {"dominio": "bueno.example.net", "agregado": 6},
            {"dominio": "Mayus.Example.net", "agregado": 1},
            {"dominio": "sin-fecha.example.net"},
            {"dominio": "fecha-bool.example.net", "agregado": True},
            "texto", {"dominio": "com", "agregado": 1},
            {"dominio": "raro.example.net", "agregado": 2, "motivo": 3}]}))
        st = self.d.cargar()
        self.assertFalse(st["ia_activa"])
        self.assertEqual([x["dominio"] for x in st["bloqueados_ia"]], ["bueno.example.net", "raro.example.net"])
        self.assertEqual(st["bloqueados_ia"][1]["motivo"], "")
        escribir(self.d.ruta(), json.dumps({"activo": True}))
        self.assertTrue(self.d.cargar()["ia_activa"])                  # por defecto, activa
        self.assertEqual(self.d.cargar()["bloqueados_ia"], [])


class PanelIa(unittest.TestCase):
    """ia_bloquear_dns y la API con el panel real."""

    def setUp(self):
        self.panel = PanelP()
        self.addCleanup(self.panel.cerrar)
        self.cookie = self.panel.entrar("ana")
        self.d = self.panel.d

    def pedir(self, ruta, cuerpo, metodo="GET"):
        conexion = http.client.HTTPConnection("127.0.0.1", self.panel.puerto, timeout=30)
        conexion.request(metodo, ruta, json.dumps(cuerpo),
                         {"Content-Type": "application/json", "Cookie": self.cookie})
        respuesta = conexion.getresponse()
        estado, datos = respuesta.status, json.loads(respuesta.read())
        conexion.close()
        return estado, datos

    def informe(self, pid, dominios):
        escribir(os.path.join(self.d.nodos.NODOS, pid, "dominios-malos.json"),
                 json.dumps({"generado": 1, "ventana_min": 60, "dominios": dominios}))

    def test_ia_bloquear_dns(self):
        """Tipo: mejora (el user, 2026-12-26). Solo se pregunta por lo de las firmas que no esté ya
        bloqueado ni en «nunca»; los «malicioso» entran en la lista y se recarga la zona."""
        dns = self.d.dns_ids
        dns.agregar_nunca("protegido.example.net", "", "ana")
        escribir(os.path.join(self.d.nodos.FEEDS, "domains.lst"), "ya.example.net\turlhaus\n")

        def dom(nombre, origen="firma", **extra):
            return dict({"dominio": nombre, "por": "Firma genérica", "consultas": 3, "origen": origen,
                         "sid": "2030001", "por_firma": "ET MALWARE Ejemplo C2", "cpes": 1,
                         "ips": [["10.0.0.5", 3]]}, **extra)
        self.informe("p001", [dom("c2.example.net"), dom("tele.example.net"), dom("raro.example.net"),
                              dom("feed.example.net", "feed"), dom("mixto.example.net", "firma-feed"),
                              dom("protegido.example.net"), dom("sub.ya.example.net"), dom("google.com")])
        self.informe("p002", [dom("c2.example.net", por_firma="otra firma"), "basura"])
        veredictos = {"c2.example.net": {"veredicto": "malicioso", "motivo": "Servidor C2 conocido",
                                         "revisado": 1, "modelo": "modelo-x", "criterio": 2},
                      "tele.example.net": {"veredicto": "legitimo", "motivo": "Telemetría", "revisado": 1,
                                           "criterio": 2},
                      "raro.example.net": {"veredicto": "dudoso", "motivo": "Sin datos", "revisado": 1,
                                           "criterio": 2}}
        with mock.patch.object(self.d, "ia_activa", return_value=True), \
                mock.patch.object(self.d, "ia_revisar_dominios", return_value=veredictos) as revisar, \
                mock.patch.object(self.d, "_dns_ids_recargar_async") as recarga, \
                mock.patch.object(self.d, "bitacora") as bitacora:
            self.assertEqual(self.d.ia_bloquear_dns(["p001", "p002", "p999"]), 1)
            revisar.assert_called_once()
            pedidos, contexto = revisar.call_args.args[:2]
            self.assertEqual(sorted(pedidos), ["c2.example.net", "raro.example.net", "tele.example.net"])
            self.assertEqual(contexto, "Consultas DNS de abonados marcadas por Suricata")
            recarga.assert_called_once_with()
            bitacora.assert_any_call("DNS-IA-BLOQUEO", "c2.example.net (norte): Servidor C2 conocido", quien="panel")
            lista = dns.bloqueados_ia()
            self.assertEqual([(x["dominio"], x["punto"], x["firma"], x["modelo"]) for x in lista],
                             [("c2.example.net", "p001", "ET MALWARE Ejemplo C2", "modelo-x")])
            # ya en la lista: no se vuelve a preguntar por él ni se recarga
            revisar.reset_mock()
            recarga.reset_mock()
            self.assertEqual(self.d.ia_bloquear_dns(["p001"]), 0)
            self.assertNotIn("c2.example.net", revisar.call_args.args[0])
            recarga.assert_not_called()
            # la fuente de la IA desactivada: no se pregunta nada
            dns.cambiar_lista("ia", activa=False)
            revisar.reset_mock()
            self.assertEqual(self.d.ia_bloquear_dns(["p001"]), 0)
            revisar.assert_not_called()
        # sin IA configurada: nada
        dns.cambiar_lista("ia", activa=True)
        with mock.patch.object(self.d, "ia_activa", return_value=False), \
                mock.patch.object(self.d, "ia_revisar_dominios") as revisar:
            self.assertEqual(self.d.ia_bloquear_dns(["p001"]), 0)
            revisar.assert_not_called()
        # un fallo dentro no revienta el hilo
        with mock.patch.object(self.d, "ia_activa", return_value=True), \
                mock.patch.object(self.d, "ia_revisar_dominios", side_effect=OSError("sin red")):
            self.assertEqual(self.d.ia_bloquear_dns(["p001"]), 0)

    def test_criterio_nuevo_revisa_lo_bloqueado(self):
        """Tipo: mejora (el user, 2026-12-26: «aprieta el criterio de la IA»). Lo bloqueado con el
        criterio anterior se vuelve a preguntar: si sigue «malicioso» se queda con el motivo nuevo;
        si no, se retira sin pasar a «nunca». Un «malicioso» del criterio viejo ya no bloquea."""
        dns = self.d.dns_ids
        dns.agregar_ia("c2.example.net", "Terminación .top", "ET DNS .top", "p001", "m")            # criterio 1
        dns.agregar_ia("generico.example.net", "Nombre raro", "ET DNS .su", "p001", "m")           # criterio 1
        self.informe("p001", [{"dominio": "viejo-malo.example.net", "origen": "firma", "por_firma": "f"}])
        # veredicto «malicioso» guardado con el criterio anterior (sin campo): no vale para bloquear
        escribir(self.d.nodos.ruta("estado", "ia-dominios.json"), json.dumps(
            {"viejo-malo.example.net": {"veredicto": "malicioso", "motivo": "TLD", "revisado": int(time.time())}}))
        nuevos = {"c2.example.net": {"veredicto": "malicioso", "motivo": "Botnet Mirai conocida",
                                     "revisado": 1, "modelo": "m2", "criterio": 2},
                  "generico.example.net": {"veredicto": "dudoso", "motivo": "Sin indicio concreto",
                                           "revisado": 1, "modelo": "m2", "criterio": 2},
                  "viejo-malo.example.net": {"veredicto": "dudoso", "motivo": "Sin indicio", "revisado": 1,
                                             "criterio": 2}}
        with mock.patch.object(self.d, "ia_activa", return_value=True), \
                mock.patch.object(self.d, "ia_revisar_dominios",
                                  side_effect=lambda doms, _c, **_k: {d: nuevos[d] for d in doms}) as revisar, \
                mock.patch.object(self.d, "_dns_ids_recargar_async") as recarga, \
                mock.patch.object(self.d, "bitacora") as bitacora:
            self.assertEqual(self.d.ia_bloquear_dns(["p001"]), 0)
            pedidos = sorted(d for llamada in revisar.call_args_list for d in llamada.args[0])
            self.assertEqual(pedidos, ["c2.example.net", "generico.example.net", "viejo-malo.example.net"])
            self.assertTrue(all(llamada.kwargs.get("criterio") == 2 for llamada in revisar.call_args_list))
            recarga.assert_called_once_with()
            bitacora.assert_any_call(
                "DNS-IA-RETIRADO", "generico.example.net: con el criterio nuevo sale «dudoso» (Sin indicio concreto)",
                quien="panel")
        lista = {x["dominio"]: x for x in dns.bloqueados_ia()}
        self.assertEqual(set(lista), {"c2.example.net"})
        self.assertEqual((lista["c2.example.net"]["motivo"], lista["c2.example.net"]["criterio"]),
                         ("Botnet Mirai conocida", 2))
        self.assertFalse(dns.excluido("generico.example.net"))          # retirado, no a «nunca»
        # ya revisados con el criterio nuevo: la vuelta siguiente no vuelve a preguntar por ellos
        with mock.patch.object(self.d, "ia_activa", return_value=True), \
                mock.patch.object(self.d, "ia_revisar_dominios", return_value={}) as revisar:
            self.d.ia_bloquear_dns(["p001"])
            self.assertFalse([d for llamada in revisar.call_args_list for d in llamada.args[0]
                              if d == "c2.example.net"])

    def test_pausa_429_frena_toda_la_ia(self):
        """Tipo: error (el user, 2026-12-26). Con Groq en pausa por 429 no se reserva cuota ni se
        pregunta nada, y Ajustes dice hasta cuándo; un 429 en la ficha también pausa."""
        d, ia = self.d, self.d.ia_dominios
        self.addCleanup(ia._PAUSA.clear)
        self.assertLess(d.IA_CUOTA, 100)                      # bajo el límite diario gratuito de Groq
        ia._PAUSA.clear()
        err = ia.urllib.error.HTTPError("https://example.com", 429, "Too Many", {}, None)
        with mock.patch.object(ia, "espera_429", return_value=600):
            d._ia_http_fallo(err)
        self.assertTrue(590 <= ia.pausa_restante() <= 600)
        antes = d._ia_estado().get("gastadas", 0)
        self.assertFalse(d._ia_reservar_dominio())
        self.assertEqual(d._ia_estado().get("gastadas", 0), antes)
        # reparto entre IAs: Groq (con clave y modelo) es la única del reparto y está en pausa
        with mock.patch.object(d, "groq_key", return_value="gsk_prueba"), \
                mock.patch.object(d, "groq_modelo", return_value="modelo"):
            nivel, frase = d.ia_estado_txt()
        self.assertEqual(nivel, "aviso")
        self.assertIn("Groq pidió esperar", frase)

    def test_api_get_y_delete(self):
        """Tipo: mejora (el user, 2026-12-26)."""
        dns = self.d.dns_ids
        dns.agregar_ia("c2.example.net", "Servidor C2", "ET MALWARE Ejemplo", "norte", "modelo-x")
        with mock.patch.object(self.d, "_dns_ids_estado_real", return_value=True), \
                mock.patch.object(self.d, "_dns_ids_puntos", return_value=[]):
            estado, datos = self.pedir("/api/v1/ajustes/dns-ids", {})
        self.assertEqual(estado, 200)
        self.assertEqual([(x["dominio"], x["motivo"]) for x in datos["bloqueados_ia"]],
                         [("c2.example.net", "Servidor C2")])
        self.assertEqual(datos["fuentes"][2]["id"], "ia")
        ruta = "/api/v1/ajustes/dns-ids/ia/"
        with mock.patch.object(self.d, "_dns_ids_recargar_async") as recarga, \
                mock.patch.object(self.d, "bitacora") as bitacora:
            estado, datos = self.pedir(ruta + "c2.example.net", {}, "DELETE")
            self.assertEqual((estado, datos["ok"]), (200, True))
            bitacora.assert_any_call("CONFIG-DNS-IDS", "IA -c2.example.net (pasa a nunca)")
            recarga.assert_called_once_with()
            estado, datos = self.pedir(ruta + "c2.example.net", {}, "DELETE")
            self.assertEqual((estado, datos["codigo"]), (404, "NO_EXISTE"))
            self.assertEqual(datos["mensaje"], "El dominio no está en Bloqueados por la IA.")
        self.assertEqual(dns.bloqueados_ia(), [])
        self.assertTrue(dns.excluido("c2.example.net"))
        self.assertEqual({x["dominio"]: x["por"] for x in dns.cargar()["nunca"]}["c2.example.net"], "ana")


class ResolverDelIds(Entorno):
    """html_report: el DNS del IDS no es un objetivo."""

    def test_dns_del_ids_no_sale_en_ips_destino(self):
        """Tipo: mejora (el user, 2026-12-26). Las consultas al DNS del IDS (100.64.N.1:53) siguen
        contando para el abonado y el dominio, pero no como «IPs destino (objetivos)»; el mismo
        DNS por otro puerto sí es un destino."""
        dns_sig = "ET MALWARE DNS Query to Known C2 Domain"
        evs = [alerta("10.0.0.5", "100.64.1.1", sig=dns_sig, sid=2030001, dport=53, rrname="malo.example.net",
                      cat="Domain Observed Used for C2 Detected", hace_s=30 + i, flow_id=100 + i)
               for i in range(3)]
        evs.append(alerta("10.0.0.5", "192.0.2.10", hace_s=40, flow_id=200))
        evs.append(alerta("10.0.0.6", "100.64.1.1", dport=443, hace_s=50, flow_id=300))
        self.eventos("p001", "eve.json", evs)
        self.ok("60", "--nodo", "p001")
        jsons = glob.glob(os.path.join(self.panel, "nodos", "p001", "report-*.json"))
        self.assertEqual(len(jsons), 1, jsons)
        with open(jsons[0], encoding="utf-8") as f:
            resumen = json.load(f)["resumen"]
        self.assertEqual(resumen["destinos"], 2)
        destinos = {fila[0][0]: fila[1] for fila in resumen["destinos_top"]}
        self.assertEqual(destinos, {"192.0.2.10": 1, "100.64.1.1": 1})
        # «Atacado por»: sale del mismo recuento, sin punto cuando se mira uno solo
        self.assertEqual(resumen["atacantes_destino"]["192.0.2.10"],
                         {"total": 1, "top": [["10.0.0.5", "", 1]]})
        # la alerta sigue contando para el dominio (y por él, para el abonado)
        dominios = {d["dominio"]: d["ips"] for d in self.salida("p001", "dominios-malos.json")["dominios"]}
        self.assertEqual(dominios.get("malo.example.net"), [["10.0.0.5", 3]])


if __name__ == "__main__":
    unittest.main()
