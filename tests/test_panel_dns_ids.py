"""Integración del panel heredado con listas DNS."""
import threading
import time
import unittest
from unittest import mock

from fixtures.panel2._dash_p import PanelP


class PanelDnsIds(unittest.TestCase):
    def setUp(self):
        self.p = PanelP()
        self.addCleanup(self.p.cerrar)
        self.ana = self.p.entrar("ana")
        self.d = self.p.d
        if hasattr(self.d._dns_ids_estado_real, "cache"):
            del self.d._dns_ids_estado_real.cache
        self.d._DNS_IDS_PEDIDOS.clear()
        self.d._DNS_IDS_FALLOS.clear()
        self.d._DNS_IDS_RECARGA_PENDIENTE = False

    def test_tabla_y_acciones(self):
        with mock.patch.object(self.d, "_dns_ids_recargar", return_value=True), \
                mock.patch.object(self.d, "_dns_ids_recargar_async", return_value=True) as recargar, \
                mock.patch.object(self.d, "_dns_ids_descargar_async"), \
                mock.patch.object(self.d, "bitacora") as bitacora:
            r = self.p.pedir("POST", "/dns-ids/agregar", {"nombre": "Lista ejemplo", "url": "https://example.com/lista"}, cookie=self.ana)
            self.assertEqual(r.status, 200)
            tarjeta = self.d._card_dns_ids()
            self.assertIn("Lista ejemplo", tarjeta)
            self.assertIn("HaGeZi", tarjeta)
            self.assertNotIn("sources.conf", tarjeta)
            self.p.pedir("POST", "/dns-ids/lista", {"id": "lista-ejemplo", "activa": "0"}, cookie=self.ana)
            self.p.pedir("POST", "/dns-ids/quitar", {"id": "lista-ejemplo"}, cookie=self.ana)
            self.assertEqual(len([x for x in bitacora.call_args_list if x.args[0] == "CONFIG-DNS-IDS"]), 3)
            self.assertEqual(recargar.call_count, 3)      # la recarga del DNS no se espera en la petición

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
                mock.patch.object(self.d, "_dns_ids_recargar", return_value=True):
            self.assertEqual(fila(), {"p001": (False, "", ""), "p002": (True, "", "")})
            self.p.pedir("POST", "/dns-ids/propio", {"activo": "1", "pid": "p001"}, cookie=self.ana)
            self.assertEqual([c.args[1] for c in ordenes()], [{"activo": True, "pid": "p001"}])
            self.assertFalse(self.d.dns_ids.cargar()["dns_propio"])       # no es el interruptor de todos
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

    def test_recarga_solo_si_cambia(self):
        with mock.patch.object(self.d.dns_ids, "regenerar", return_value=(True, False)), \
                mock.patch.object(self.d.puntos_web, "cliente") as cliente:
            self.assertTrue(self.d._dns_ids_recargar())
            cliente.assert_not_called()
        with mock.patch.object(self.d.dns_ids, "regenerar", return_value=(True, True)), \
                mock.patch.object(self.d, "_dns_ids_estado_real", return_value=True), \
                mock.patch.object(self.d.puntos_web, "cliente") as cliente:
            cliente.return_value.pedir.return_value = {"ok": True}
            self.assertTrue(self.d._dns_ids_recargar())
            cliente.return_value.pedir.assert_called_once_with("dns.recargar", {})

    def test_reintenta_recarga_fallida(self):
        with mock.patch.object(self.d.dns_ids, "regenerar", side_effect=[(True, True), (True, False)]), \
                mock.patch.object(self.d, "_dns_ids_estado_real", return_value=True), \
                mock.patch.object(self.d.puntos_web, "cliente") as cliente:
            cliente.return_value.pedir.side_effect = [{"ok": False}, {"ok": True}]
            self.assertFalse(self.d._dns_ids_recargar())
            self.assertTrue(self.d._dns_ids_recargar())
            self.assertEqual(cliente.return_value.pedir.call_count, 2)

    def test_zona_escrita_basta_para_encender(self):
        """Corrección: al encender un punto basta con que la zona se escriba; si la recarga de los
        OTROS puntos falla, queda pendiente y en la bitácora, pero no impide encender."""
        with mock.patch.object(self.d.dns_ids, "regenerar", return_value=(True, True)), \
                mock.patch.object(self.d, "_dns_ids_estado_real", return_value=True), \
                mock.patch.object(self.d.puntos_web, "cliente") as cliente, \
                mock.patch.object(self.d, "bitacora"):
            cliente.return_value.pedir.return_value = {"ok": False, "codigo": "TIEMPO"}
            self.assertTrue(self.d._dns_ids_recargar(zona_basta=True))
            self.assertFalse(self.d._dns_ids_recargar())
            self.assertTrue(self.d._DNS_IDS_RECARGA_PENDIENTE)
        with mock.patch.object(self.d.dns_ids, "regenerar", return_value=(False, False)), \
                mock.patch.object(self.d, "bitacora"):
            self.assertFalse(self.d._dns_ids_recargar(zona_basta=True))

    def test_aviso_de_limite_solo_al_pasar_a_recortada(self):
        """La bitácora «La zona alcanzó el límite» solo cuando recortada pasa de False a True."""
        tras = iter([True, True, False, True])          # recortada después de cada regeneración
        zona = {"recortada": False}

        def regenerar():
            zona["recortada"] = next(tras)
            return True, False

        def cargar():
            return {"zona": dict(zona)}
        with mock.patch.object(self.d.dns_ids, "regenerar", side_effect=regenerar), \
                mock.patch.object(self.d.dns_ids, "cargar", side_effect=cargar), \
                mock.patch.object(self.d, "bitacora") as bitacora:
            for _ in range(4):
                self.d._dns_ids_recargar()
        limite = [c for c in bitacora.call_args_list if "límite" in c.args[1]]
        self.assertEqual(len(limite), 2)

    def test_al_terminar_feeds_regenera_y_descarga(self):
        proceso = mock.Mock()
        proceso.poll.return_value = 0
        self.d._FEEDS_PROC["p"] = None
        def iniciar(*args, **kwargs):
            kwargs["target"]()
            return mock.Mock()
        with mock.patch.object(self.d.subprocess, "Popen", return_value=proceso), \
                mock.patch.object(self.d.threading, "Thread", side_effect=iniciar), \
                mock.patch.object(self.d, "_dns_ids_alguno_encendido", return_value=True), \
                mock.patch.object(self.d, "_dns_ids_recargar") as recargar, \
                mock.patch.object(self.d, "_dns_ids_descargar_async") as descargar:
            self.assertTrue(self.d.actualizar_feeds_async())
            proceso.wait.assert_called_once_with()
            recargar.assert_called_once_with()
            descargar.assert_called_once_with()

    def test_sin_dns_encendido_no_descarga_ni_escribe_zona(self):
        proceso = mock.Mock()
        self.d._FEEDS_PROC["p"] = None

        def iniciar(*args, **kwargs):
            kwargs["target"]()
            return mock.Mock()
        with mock.patch.object(self.d.subprocess, "Popen", return_value=proceso), \
                mock.patch.object(self.d.threading, "Thread", side_effect=iniciar), \
                mock.patch.object(self.d, "_dns_ids_encendidos", return_value=frozenset()), \
                mock.patch.object(self.d.dns_ids, "regenerar") as regenerar, \
                mock.patch.object(self.d, "_dns_ids_descargar_async") as descargar:
            self.assertTrue(self.d.actualizar_feeds_async())
            regenerar.assert_not_called()
            descargar.assert_not_called()

    def test_encender_un_punto_descarga_las_listas(self):
        puntos = [{"pid": "p001", "nombre": "norte", "sensor": "100.64.1.1"}]
        cliente = mock.Mock()
        cliente.pedir.return_value = {"ok": True, "datos": {"dns": {"activo": False, "puntos": []}}}
        with mock.patch.object(self.d.puntos_web, "cliente", return_value=cliente), \
                mock.patch.object(self.d.nodos, "puntos", return_value=puntos), \
                mock.patch.object(self.d, "_dns_ids_recargar", return_value=True) as recargar, \
                mock.patch.object(self.d, "_dns_ids_descargar_async") as descargar:
            self.p.pedir("POST", "/dns-ids/propio", {"activo": "1", "pid": "p001"}, cookie=self.ana)
            recargar.assert_called_once_with(zona_basta=True)
            descargar.assert_called_once_with()
            self.p.pedir("POST", "/dns-ids/propio", {"activo": "0"}, cookie=self.ana)
            descargar.assert_called_once_with()             # apagar no descarga

    def test_recarga_en_hilo_sin_hacer_esperar(self):
        """La acción escribe la zona ya y la recarga del DNS va en otro hilo; si falla, a la bitácora."""
        suelta, pedida, hecha = threading.Event(), threading.Event(), threading.Event()

        def pedir(orden, params, **k):
            pedida.set()
            suelta.wait(10)
            hecha.set()
            return {"ok": False, "mensaje": "tiempo agotado"}
        with mock.patch.object(self.d.dns_ids, "regenerar", return_value=(True, True)) as regenerar, \
                mock.patch.object(self.d, "_dns_ids_estado_real", return_value=True), \
                mock.patch.object(self.d.puntos_web, "cliente") as cliente, \
                mock.patch.object(self.d, "bitacora") as bitacora:
            cliente.return_value.pedir.side_effect = pedir
            inicio = time.monotonic()
            self.assertTrue(self.d._dns_ids_recargar_async())
            self.assertLess(time.monotonic() - inicio, 5)
            regenerar.assert_called_once_with()
            self.assertTrue(pedida.wait(5))
            self.assertFalse(hecha.is_set())                 # aún esperando al orquestador
            suelta.set()
            self.assertTrue(hecha.wait(5))
            for _ in range(100):
                if any(c.args[0] == "DNS-IDS-FALLO" for c in bitacora.call_args_list):
                    break
                time.sleep(0.05)
            self.assertTrue(any(c.args[0] == "DNS-IDS-FALLO" and "recargar" in c.args[1]
                                for c in bitacora.call_args_list))
        with mock.patch.object(self.d.dns_ids, "regenerar", return_value=(False, False)), \
                mock.patch.object(self.d, "bitacora"), \
                mock.patch.object(self.d.puntos_web, "cliente") as cliente:
            self.assertFalse(self.d._dns_ids_recargar_async())
            cliente.assert_not_called()

    def test_descargas_no_acumulan_hilos(self):
        descargar = self.d._dns_ids_descargar_async_real
        suelta = threading.Event()
        llamadas = []

        def bajar(forzar=False):
            llamadas.append(forzar)
            suelta.wait(10)
            return True
        with mock.patch.object(self.d.dns_ids, "descargar_listas", side_effect=bajar), \
                mock.patch.object(self.d, "_dns_ids_recargar", return_value=True):
            self.assertTrue(descargar())
            self.assertFalse(descargar(forzar=True))
            self.assertFalse(descargar())
            vivos = [t for t in threading.enumerate() if t.name == "dns-ids-listas"]
            self.assertEqual(len(vivos), 1)
            suelta.set()
            vivos[0].join(10)
            self.assertFalse(vivos[0].is_alive())
        self.assertEqual(llamadas, [False, True])            # una vuelta más, con lo forzado
        self.assertIsNone(self.d._DNS_IDS_DESCARGA["hilo"])

    def test_resolutores_notas_no_guardadas(self):
        import tempfile as _tempfile
        real = _tempfile.mkstemp

        def mkstemp(*a, **k):
            if str(k.get("prefix", "")).startswith(".resolutores-meta-"):
                raise OSError(28, "No queda espacio")
            return real(*a, **k)
        with mock.patch.object(_tempfile, "mkstemp", side_effect=mkstemp), \
                mock.patch.object(self.d, "bitacora"):
            r = self.p.pedir("POST", "/dns", {"resolutores": "192.0.2.53"}, cookie=self.ana)
        self.assertEqual(r.status, 200)
        self.assertIn("pero no sus notas", r.texto)

    def test_publicacion_eliminada_y_permiso(self):
        self.assertEqual(self.p.pedir("GET", "/dns/ids-dominios.txt", cookie=self.ana).status, 404)
        lectura = self.p.entrar("luis")
        self.assertEqual(self.p.pedir("POST", "/dns-ids/actualizar", {}, cookie=lectura).status, 403)


if __name__ == "__main__":
    unittest.main()
