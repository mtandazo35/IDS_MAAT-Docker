"""Contrato del DNS del orquestador con sistema simulado."""

import json
import unittest
from unittest.mock import patch

import _ayuda_orq as A
from test_orq_render import COMPOSE_CONTRATO, punto3


class DNS(unittest.TestCase):
    def setUp(self):
        self.entorno = A.Entorno()
        self.addCleanup(self.entorno.cerrar)
        self.mod = A.cargar_orq()
        self.imgs = {"vpn": "ghcr.io/mtandazo35/ids-maat-vpn@sha256:<digest>",
                     "suricata": "ghcr.io/mtandazo35/ids-maat-suricata@sha256:<digest>",
                     "dns": "dns:prueba"}

    def test_render_y_directo(self):
        p = punto3(self.mod)
        apagado = self.mod.render_compose(p, self.imgs, "0.1.0", 4, dns_activo=False)
        self.assertEqual(apagado, COMPOSE_CONTRATO)
        activo = self.mod.render_compose(p, self.imgs, "0.1.0", 4, dns_activo=True)
        inicio, fin = activo.index("  dns:\n"), activo.index("\nnetworks:")
        self.assertIn("network_mode: \"service:vpn\"", activo[inicio:fin])
        self.assertEqual(activo[:inicio] + activo[fin + 1:], apagado)
        directo = dict(p, modo="directo", mk_ip="192.0.2.1")
        self.assertEqual(self.mod.render_compose(directo, self.imgs, "0.1.0", 4, dns_activo=True),
                         self.mod.render_compose(directo, self.imgs, "0.1.0", 4, dns_activo=False))

    def test_validacion(self):
        self.assertEqual(self.mod.validar_params("sistema.dns", {"activo": True}, None), {"activo": True})
        self.assertEqual(self.mod.validar_params("dns.recargar", {}, None), {})
        for valor in (1, "true", None):
            with self.assertRaises(self.mod.ErrorOrden):
                self.mod.validar_params("sistema.dns", {"activo": valor}, None)
        with self.assertRaises(self.mod.ErrorOrden):
            self.mod.validar_params("dns.recargar", {"activo": True}, None)

    def test_cli_y_memoria(self):
        parser = self.mod.construir_parser()
        for accion, esperado in (("activar", ("sistema.dns", {"activo": True})),
                                 ("desactivar", ("sistema.dns", {"activo": False})),
                                 ("recargar", ("dns.recargar", {})),
                                 ("estado", ("sistema.estado", {}))):
            self.assertEqual(self.mod.orden_desde_args(parser.parse_args(["dns", accion])), esperado)
        sin_dns = self.mod.memoria_comprometida([("reducido", 1, False)])
        self.assertEqual(self.mod.memoria_comprometida([("reducido", 1, True)]), sin_dns + 48)

    def test_estado_zona_y_referencia_ausente(self):
        orq = object.__new__(self.mod.Orquestador)
        orq.puntos = lambda: []
        with patch.object(self.mod, "imagenes", return_value={"dns": None}):
            with self.assertRaises(self.mod.ErrorOrden):
                orq.o_dns(None, {"activo": True})
        self.assertFalse(self.entorno.ruta("/srv/ids/dns").exists())
        with patch.object(self.mod, "imagenes", return_value=self.imgs):
            orq.o_dns(None, {"activo": True})
        self.assertTrue(self.mod.estado_dns())
        self.assertEqual(json.loads(self.entorno.ruta("/srv/ids/estado/dns.json").read_text()),
                         {"v": 1, "activo": True})
        zona = self.entorno.ruta("/srv/ids/dns/ids.zone")
        self.assertIn("@ NS localhost.", zona.read_text(encoding="utf-8"))
        self.assertEqual(zona.stat().st_mode & 0o777, 0o644)

    def test_imagen_dns_por_digest(self):
        archivo = self.entorno.ruta("/etc/ids-maat/imagenes.json")
        datos = json.loads(archivo.read_text(encoding="utf-8"))
        datos["imagenes"]["dns"] = "ghcr.io/mtandazo35/ids-maat-dns@sha256:" + "c" * 64
        archivo.write_text(json.dumps(datos), encoding="utf-8")
        self.assertEqual(self.mod.imagenes()["dns"], datos["imagenes"]["dns"])

    def test_activar_y_desactivar_preserva_servicios_y_puntos_detenidos(self):
        orq = object.__new__(self.mod.Orquestador)
        puntos = [dict(punto3(self.mod), deseado="activo"),
                  dict(punto3(self.mod), pid="p004", deseado="parado")]
        orq.puntos = lambda: puntos
        originales = {}
        for p in puntos:
            path = self.entorno.ruta("/srv/ids/puntos/%s/compose.yml" % p["pid"])
            path.parent.mkdir(parents=True)
            originales[p["pid"]] = self.mod.render_compose(p, self.imgs, "0.1.0", 4, dns_activo=False)
            path.write_text(originales[p["pid"]], encoding="utf-8")
        llamadas = []
        with patch.object(self.mod, "imagenes", return_value=self.imgs), \
             patch.object(self.mod, "ejecutar_ok", side_effect=lambda args, timeout: llamadas.append(args)):
            orq.o_dns(None, {"activo": True})
            for p in puntos:
                texto = self.entorno.ruta("/srv/ids/puntos/%s/compose.yml" % p["pid"]).read_text(encoding="utf-8")
                inicio, fin = texto.index("  dns:\n"), texto.index("\nnetworks:")
                self.assertEqual(texto[:inicio] + texto[fin + 1:], originales[p["pid"]])
            orq.o_dns(None, {"activo": False})
        self.assertEqual(len(llamadas), 2)
        self.assertTrue(all("ids-p003" in cmd and "--remove-orphans" in cmd for cmd in llamadas))
        for p in puntos:
            self.assertEqual(self.entorno.ruta("/srv/ids/puntos/%s/compose.yml" % p["pid"]).read_text(encoding="utf-8"),
                             originales[p["pid"]])

    def test_recarga_continua_tras_error(self):
        orq = object.__new__(self.mod.Orquestador)
        orq.puntos = lambda: [{"pid": "p001"}, {"pid": "p002"}, {"pid": "p003"}]
        info = {"ids-p001-dns": {"estado": "running"}, "ids-p002-dns": {"estado": "running"}}
        llamadas = []

        def docker(args, entrada=None, timeout=600):
            llamadas.append((args, timeout))
            return self.mod.Resultado(1, err="fallo") if "ids-p001-dns" in args else self.mod.Resultado(0)

        with patch.object(self.mod, "docker_inspect", return_value=info), patch.object(self.mod, "ejecutar", docker):
            resultado = orq.recargar_dns()
        self.assertEqual(resultado, {"ok": False, "puntos": {"p001": "fallo", "p002": "ok"}})
        self.assertEqual([x[1] for x in llamadas], [5, 5])
        self.assertEqual(llamadas[1][0][3:], ["unbound-control", "auth_zone_reload", "rpz-ids.local"])
