"""El IDS alimenta tu DNS (fase 1): la ruta pública con token y la tarjeta de Ajustes.

Tipo: capacidad nueva. Se piden de verdad al servidor del panel (fixture PanelP). Decisiones del user
(2026-12-22): con revisión (solo lo aprobado se publica) y solo por firma de Suricata.
Datos: dominios .example, redes RFC 5737.
"""
import importlib.util
import json
import os
import sys
import time
import unittest
from unittest import mock
from urllib.parse import quote

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fixtures.panel2._dash_p import PanelP  # noqa: E402

HAY_CRYPTO = importlib.util.find_spec("cryptography") is not None

RUTA = "/dns/ids-dominios.txt"


@unittest.skipUnless(HAY_CRYPTO, "sin el módulo cryptography (el token se guarda cifrado)")
class DnsIds(unittest.TestCase):
    def setUp(self):
        self.p = PanelP()
        self.addCleanup(self.p.cerrar)
        self.ana = self.p.entrar("ana")        # administrador
        self.luis = self.p.entrar("luis")      # lectura
        self.d = self.p.d
        self.ids = self.d.dns_ids
        if hasattr(self.d._dns_ids_estado_real, "cache"):
            del self.d._dns_ids_estado_real.cache
        self.d._DNS_IDS_PEDIDOS.clear()
        self.d._DNS_IDS_FALLOS.clear()
        self.d.LOGIN_FAILS.clear()
        self.addCleanup(self.d.LOGIN_FAILS.clear)

    def json_punto(self, pid, dominios):
        p = os.path.join(self.p.nodos.NODOS, pid, "dominios-malos.json")
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            json.dump({"generado": int(time.time()), "ventana_min": 1440, "total_dominios": len(dominios),
                       "dominios": [{"dominio": d, "por": "firma: ET MALWARE DNS Query to C2", "origen": o,
                                     "sid": s, "consultas": 4, "cpes": 2, "ips": [["10.0.0.5", 4]],
                                     "resolutores": ["192.0.2.53"]} for d, o, s in dominios]}, f)

    def encender(self):
        r = self.p.pedir("POST", "/dns-ids/activar", {"activo": "1"}, cookie=self.ana)
        self.assertEqual(r.status, 200)
        self.assertTrue(self.ids.activo())
        return self.ids.token_actual()

    def lista(self, token):
        return self.p.pedir("GET", RUTA + "?token=" + quote(token))

    def test_apagado_no_existe(self):
        """Apagado (de serie), la ruta es 404 aunque traiga un token."""
        self.assertFalse(self.ids.activo())
        self.assertEqual(self.lista("loquesea").status, 404)

    def test_flujo_completo_con_revision(self):
        """Encender genera token; lo nuevo queda propuesto y NO sale; aprobado sale; retirado deja de
        salir. Lo de los feeds no se propone. Cada decisión va a la bitácora."""
        bita = []
        real = self.d.bitacora
        self.d.bitacora = lambda tipo, det="", **k: (bita.append((tipo, det)), real(tipo, det, **k))[1]
        self.json_punto("p001", [("c2.example", "firma", "2030001"), ("feed.example", "feed", ""),
                                 ("regla.example", "firma-feed", "9000050")])
        tok = self.encender()
        self.assertGreaterEqual(len(tok), 40)
        self.assertEqual(sorted(self.ids.cargar()["dominios"]), ["c2.example"])
        r = self.lista(tok)
        self.assertEqual((r.status, r.texto), (200, ""))                    # propuesto: no se publica
        self.assertIn("text/plain", r.cab("Content-Type"))
        self.assertEqual(r.cab("Cache-Control"), "no-store")
        r = self.p.pedir("POST", "/dns-ids/decidir", {"dominio": "c2.example", "accion": "aprobar"}, cookie=self.ana)
        self.assertEqual(r.status, 200)
        self.assertEqual(self.lista(tok).texto, "c2.example\n")
        self.p.pedir("POST", "/dns-ids/decidir", {"dominio": "c2.example", "accion": "rechazar"}, cookie=self.ana)
        self.assertEqual(self.lista(tok).texto, "")
        tipos = [t for t, _d in bita]
        self.assertIn("CONFIG-DNS-IDS", tipos)
        self.assertIn(("DNS-IDS-APROBAR", "c2.example"), bita)
        self.assertIn(("DNS-IDS-RECHAZAR", "c2.example"), bita)

    def test_token_malo_y_bloqueo(self):
        """Sin token o con uno malo, 403 y cuenta como intento fallido; al llegar al tope la IP queda
        bloqueada (429) aunque luego traiga el bueno."""
        tok = self.encender()
        self.assertEqual(self.p.pedir("GET", RUTA).status, 403)
        for _ in range(self.d.LOGIN_MAX - 1):
            self.assertEqual(self.lista("malo").status, 403)
        r = self.lista(tok)
        self.assertEqual(r.status, 429)
        self.assertIn("demasiados intentos", r.texto)

    def test_query_enorme_cuenta_como_fallo_y_no_registra_el_token(self):
        """Revisión: más de 8 campos en la query no es un error del panel (500 con el token en el
        registro), es un token malo; y si algo revienta, el registro lleva la ruta sin la query."""
        import io
        from unittest import mock
        tok = self.encender()
        r = self.p.pedir("GET", RUTA + "?token=" + quote(tok) + "".join("&x%d=1" % i for i in range(10)))
        self.assertEqual(r.status, 403)
        err = io.StringIO()
        with mock.patch.object(self.ids, "publicada", side_effect=RuntimeError("fallo")), \
                mock.patch("sys.stderr", err):
            self.assertEqual(self.lista(tok).status, 500)
        self.assertIn("ERROR en GET " + RUTA, err.getvalue())
        self.assertNotIn(tok, err.getvalue())

    def test_regenerar_invalida_el_anterior(self):
        t1 = self.encender()
        self.p.pedir("POST", "/dns-ids/token", {}, cookie=self.ana)
        t2 = self.ids.token_actual()
        self.assertNotEqual(t1, t2)
        self.assertEqual(self.lista(t1).status, 403)
        self.assertEqual(self.lista(t2).status, 200)

    def test_sin_ip_de_confianza_solo_esta_ruta(self):
        """La ruta del DNS no pasa por las IPs de confianza (el DNS no está en la lista); el resto del
        panel sigue cerrado para esa IP."""
        tok = self.encender()
        self.d.guardar_confianza(["192.0.2.0/24"])                         # 127.0.0.1 fuera
        self.assertEqual(self.lista(tok).status, 200)
        r = self.p.pedir("GET", "/ajustes", cookie=self.ana)
        self.assertEqual(r.status, 403)
        self.assertIn("Acceso restringido", r.texto)

    def test_sin_permiso(self):
        """Lectura no tiene el permiso: los POST son 403 y no cambian nada; la tarjeta no sale."""
        for ruta, form in (("/dns-ids/activar", {"activo": "1"}), ("/dns-ids/token", {}),
                           ("/dns-ids/propio", {"activo": "1"}),
                           ("/dns-ids/decidir", {"dominio": "c2.example", "accion": "aprobar"})):
            self.assertEqual(self.p.pedir("POST", ruta, form, cookie=self.luis).status, 403)
        self.assertFalse(self.ids.activo())
        self.assertNotIn("m-dnsids", self.p.pedir("GET", "/ajustes", cookie=self.luis).texto)

    def test_dns_propio_y_recarga(self):
        cliente = mock.Mock()
        estado = {"activo": False}
        def pedir(orden, params, **kwargs):
            if orden == "sistema.estado":
                return {"ok": True, "datos": {"dns": estado.copy()}}
            return {"ok": True, "codigo": "ACEPTADA", "datos": {}}
        cliente.pedir.side_effect = pedir
        with mock.patch.object(self.d.puntos_web, "cliente", return_value=cliente), \
                mock.patch.object(self.ids, "escribir_zona", return_value=True) as escribir:
            self.p.pedir("POST", "/dns-ids/propio", {"activo": "1"}, cookie=self.ana)
            self.assertTrue(self.ids.cargar()["dns_propio"])
            self.assertEqual(cliente.pedir.call_args.args, ("sistema.dns", {"activo": True}))
            tarjeta = self.d._card_dns_ids()
            self.assertIn("Estado: <b>apagado</b>", tarjeta)
            self.assertIn("Cambio en curso", tarjeta)
            cliente.pedir.assert_any_call("sistema.estado", {})
            self.assertFalse(self.d._dns_ids_recargar())
            estado["activo"] = True
            del self.d._dns_ids_estado_real.cache
            self.json_punto("p001", [("c2.example.net", "firma", "2030001")])
            self.ids.actualizar(["p001"])
            escribir.reset_mock()
            self.p.pedir("POST", "/dns-ids/decidir", {"dominio": "c2.example.net", "accion": "aprobar"}, cookie=self.ana)
            escribir.assert_called_once_with()
            cliente.pedir.assert_called_with("dns.recargar", {})
            self.p.pedir("POST", "/dns-ids/propio", {"activo": "0"}, cookie=self.ana)
            self.assertFalse(self.ids.cargar()["dns_propio"])
            self.assertEqual(cliente.pedir.call_args.args, ("sistema.dns", {"activo": False}))

    def test_encender_un_solo_punto(self):
        puntos = [{"pid": "p001", "nombre": "norte", "sensor": "100.64.1.1"},
                  {"pid": "p002", "nombre": "sur", "sensor": "100.64.2.1"},
                  {"pid": "p003", "nombre": "directo", "modo": "directo", "sensor": "192.0.2.9"}]
        op = {"estado": "en_curso"}
        dns = {"activo": True, "puntos": ["p002"]}
        cliente = mock.Mock()

        def pedir(orden, params, **kwargs):
            datos = {"sistema.estado": {"dns": dict(dns)}, "op.estado": dict(op)}.get(orden, {})
            return {"ok": True, "datos": datos}
        cliente.pedir.side_effect = pedir

        def ordenes():
            return [c for c in cliente.pedir.call_args_list if c.args[0] == "sistema.dns"]

        def fila():
            return {p["pid"]: (p["dns"], p["cambio"], p["fallo"]) for p in self.d._dns_ids_puntos()}

        with mock.patch.object(self.d.puntos_web, "cliente", return_value=cliente), \
                mock.patch.object(self.d.nodos, "puntos", return_value=puntos), \
                mock.patch.object(self.ids, "escribir_zona", return_value=True):
            self.assertEqual(fila(), {"p001": (False, "", ""), "p002": (True, "", "")})
            self.p.pedir("POST", "/dns-ids/propio", {"activo": "1", "pid": "p001"}, cookie=self.ana)
            self.assertEqual([c.args[1] for c in ordenes()], [{"activo": True, "pid": "p001"}])
            self.assertFalse(self.ids.cargar()["dns_propio"])       # no es el interruptor de todos
            self.assertEqual(fila()["p001"], (False, "encender", ""))
            self.p.pedir("POST", "/dns-ids/propio", {"activo": "0", "pid": "p001"}, cookie=self.ana)
            self.p.pedir("POST", "/dns-ids/propio", {"activo": "1", "pid": "p003"}, cookie=self.ana)
            self.assertEqual(len(ordenes()), 1)                     # en marcha, y directo: no se piden
            op.update(estado="terminada", codigo="OK")
            dns["puntos"] = ["p001", "p002"]
            self.assertEqual(fila()["p001"], (True, "", ""))
            op.update(estado="terminada", codigo="FALLO", mensaje="sin imagen")
            self.p.pedir("POST", "/dns-ids/propio", {"activo": "0", "pid": "p001"}, cookie=self.ana)
            self.assertEqual(fila()["p001"], (True, "", "sin imagen"))

    def test_decidir_varios(self):
        self.json_punto("p001", [(d, "firma", "2030001") for d in ("a.example", "b.example", "c.example")])
        tok = self.encender()
        r = self.p.pedir("POST", "/dns-ids/decidir",
                         {"dominio": ["a.example", "b.example", "nada.example"], "accion": "aprobar"}, cookie=self.ana)
        self.assertEqual(r.status, 200)
        self.assertIn("Aprobados: 2", r.texto)
        self.assertEqual(self.lista(tok).texto, "a.example\nb.example\n")

    def test_estado_real_cache_y_orquestador_caido(self):
        cliente = mock.Mock()
        cliente.pedir.return_value = {"ok": True, "datos": {"dns": {"activo": True}}}
        with mock.patch.object(self.d.puntos_web, "cliente", return_value=cliente):
            self.assertTrue(self.d._dns_ids_estado_real())
            self.assertTrue(self.d._dns_ids_estado_real())
            cliente.pedir.assert_called_once_with("sistema.estado", {})
            del self.d._dns_ids_estado_real.cache
            cliente.pedir.return_value = {"ok": False, "codigo": "SIN_SERVICIO", "datos": {}}
            tarjeta = self.d._card_dns_ids()
            self.assertIn("Estado: <b>desconocido</b>", tarjeta)
            self.assertFalse(self.d._dns_ids_recargar())

    def test_tabla_solo_tuneles(self):
        puntos = [{"pid": "p001", "nombre": "Punto uno", "sensor": "100.64.1.1"},
                  {"pid": "p002", "nombre": "Punto dos", "modo": "directo", "sensor": "100.64.2.1"}]
        with mock.patch.object(self.d.nodos, "puntos", return_value=puntos):
            tarjeta = self.d._card_dns_ids()
        self.assertIn("100.64.1.1", tarjeta)
        self.assertNotIn("100.64.2.1", tarjeta)
        self.assertNotIn("confirm(", tarjeta)

    def test_tarjeta_en_ajustes(self):
        """El administrador ve la tarjeta: estado, token oculto, la línea para el sources.conf y los
        propuestos con Aprobar/Rechazar, escapados."""
        self.json_punto("p001", [("c2.example", "firma", "2030001")])
        tok = self.encender()
        h = self.p.pedir("GET", "/ajustes", cookie=self.ana).texto
        self.assertIn("id=m-dnsids", h)
        self.assertIn("Dominios para tu DNS", h)
        self.assertIn("id=dnsidstok type=password", h)
        self.assertIn(tok, h)                                             # en el input oculto, para copiarlo
        self.assertIn("ids-dominios.txt?token=__IDS_TOKEN__|plain-list|ids-maat|nxdomain|live,wildcard", h)
        self.assertIn("c2.example", h)
        self.assertIn("value='aprobar'", h)

    def test_aprobar_lo_que_no_existe(self):
        self.encender()
        r = self.p.pedir("POST", "/dns-ids/decidir", {"dominio": "nada.example", "accion": "aprobar"},
                         cookie=self.ana)
        self.assertIn("No se pudo", r.texto)


if __name__ == "__main__":
    unittest.main()
