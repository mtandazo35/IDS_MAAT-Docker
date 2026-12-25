"""Compose y órdenes del servicio web, con el orquestador simulado."""

import json
import unittest
from unittest import mock

import _ayuda_orq as A
import yaml


class Web(unittest.TestCase):
    def setUp(self):
        self.mod, self.e, self.s, self.orq = A.preparar()
        self.addCleanup(A.cerrar, self.orq, self.e)
        self.cfg = self.mod.config()
        self.imagen = "ids-maat-web:prueba"

    def test_compose_sin_web_igual_al_anterior(self):
        texto = self.mod.render_core(self.cfg, A.IMG_PANEL, "0.1.0")
        redes = self.mod.disposicion(self.cfg.pool)   # ids.conf de prueba: el /16 heredado
        valores = {"IMAGEN_PANEL": A.IMG_PANEL, "VERSION": "0.1.0", "RAIZ": "",
                   "PUERTO_PANEL": self.cfg.puerto_panel, "PUERTO_CONTENEDOR": self.mod.PANEL_PUERTO,
                   "UID": self.mod.UID_PANEL, "GID": self.mod.GID_PANEL,
                   "MEM_PANEL": "%dm" % self.mod.RESERVA_PANEL_MB, "PANEL_IP": redes["panel_ip"],
                   "PANEL_RED": redes["panel_red"], "PANEL_PUERTA": redes["panel_puerta"],
                   "CONTENEDOR": self.mod.PANEL_CONTENEDOR, "PROYECTO": self.mod.CORE_PROYECTO}
        entorno = "\n".join('      %s: "%s"' % kv for kv in self.mod.entorno_panel(self.cfg).items())
        anterior = self.mod.renderizar(self.mod.leer_plantilla("core.yml.tmpl"), valores,
                                      {"LINEAS_ENTORNO": entorno})
        self.assertEqual(texto, anterior)

    def test_compose_con_web_y_proxy(self):
        texto = self.mod.render_core(self.cfg, A.IMG_PANEL, "0.1.0", imagen_web=self.imagen)
        servicios = yaml.safe_load(texto)["services"]
        panel, web = servicios["panel"], servicios["web"]
        self.assertNotIn("ports", panel)
        self.assertEqual(panel["environment"]["IDS_PROXY"], self.mod.disposicion(self.cfg.pool)["web_ip"])
        self.assertEqual(web["ports"], ["%s:8080/tcp" % self.cfg.puerto_panel])
        self.assertEqual(web["networks"]["core"]["ipv4_address"], "10.210.255.3")
        self.assertEqual(web["environment"]["IDS_WEB_UPSTREAM"], "http://10.210.255.2:5637")
        self.assertEqual(web["healthcheck"]["test"], ["CMD", "/usr/local/bin/salud-web"])
        self.assertEqual(web["user"], "10510:10510")
        self.assertEqual(web["volumes"], ["/srv/ids/tls:/tls:ro"])
        self.assertTrue(web["read_only"])
        self.assertEqual(web["cap_drop"], ["ALL"])
        self.assertEqual(web["mem_limit"], "128m")

    def test_imagen_web_opcional(self):
        ruta = self.e.ruta("/etc/ids-maat/imagenes.json")
        datos = json.loads(ruta.read_text(encoding="utf-8"))
        datos["imagenes"]["web"] = self.imagen
        datos["dev"] = True
        ruta.write_text(json.dumps(datos), encoding="utf-8")
        self.assertEqual(self.mod.imagenes()["web"], self.imagen)

    def test_ordenes_recrean_solo_su_servicio(self):
        imgs = {"panel": A.IMG_PANEL, "web": self.imagen}
        with mock.patch.object(self.mod, "imagenes_con_panel", return_value=imgs), \
             mock.patch.object(self.mod, "dirs_panel"), \
             mock.patch.object(self.mod, "asegurar_dir"), \
             mock.patch.object(self.mod, "asegurar_master_key"), \
             mock.patch.object(self.mod, "escribir_atomico"), \
             mock.patch.object(self.mod, "ejecutar_ok") as ejecutar, \
             mock.patch.object(self.mod, "docker_inspect", return_value={"ids-core-web": {"estado": "running"}}), \
             mock.patch.object(self.mod, "esperar_salud") as salud:
            self.assertEqual(self.mod.main(["panel", "aplicar"]), 0)
            self.assertEqual(ejecutar.call_args.args[0][-2:], ["--no-deps", "panel"])
            self.assertEqual(self.mod.main(["web", "aplicar"]), 0)
            self.assertEqual(ejecutar.call_args.args[0][-2:], ["--no-deps", "web"])
            self.assertEqual(salud.call_args.args[0], ["ids-core-web"])
