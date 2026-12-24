"""SSL propio del panel: dominio en ids.conf, compose de la web, firewall y órdenes `ids-orq tls`."""

import os
import unittest
from unittest import mock

import _ayuda_orq as A
import yaml

DOMINIO = "ids.example.net"


class Base(unittest.TestCase):
    def setUp(self):
        self.mod, self.e, self.s, self.orq = A.preparar()
        self.addCleanup(A.cerrar, self.orq, self.e)
        self.conf = self.e.ruta("/etc/ids-maat/ids.conf")

    def con_dominio(self, extra=""):
        self.conf.write_text(self.conf.read_text(encoding="utf-8") + "DOMINIO_PANEL=%s\n%s" % (DOMINIO, extra),
                             encoding="utf-8")
        return self.mod.config()

    def certificado_le(self):
        vivo = self.e.ruta("/etc/letsencrypt/live/%s" % DOMINIO)
        vivo.mkdir(parents=True)
        (vivo / "fullchain.pem").write_text("CADENA\n", encoding="utf-8")
        (vivo / "privkey.pem").write_text("CLAVE\n", encoding="utf-8")


class Config(Base):
    def test_sin_dominio_por_defecto(self):
        cfg = self.mod.config()
        self.assertEqual((cfg.dominio, cfg.correo_acme), ("", ""))

    def test_dominio_y_correo(self):
        cfg = self.con_dominio("CORREO_ACME=noc@example.net\n")
        self.assertEqual((cfg.dominio, cfg.correo_acme), (DOMINIO, "noc@example.net"))

    def test_valores_invalidos(self):
        base = self.conf.read_text(encoding="utf-8")
        for linea in ("DOMINIO_PANEL=sin-punto", "DOMINIO_PANEL=a..example.net", "DOMINIO_PANEL=a.example.net;x",
                      "DOMINIO_PANEL=-a.example.net", "DOMINIO_PANEL=a_b.example.net", "CORREO_ACME=no-es-correo"):
            self.conf.write_text(base + linea + "\n", encoding="utf-8")
            with self.assertRaises(self.mod.ErrorOrden, msg=linea):
                self.mod.config()


class Compose(Base):
    def test_sin_dominio_igual_que_antes(self):
        web = yaml.safe_load(self.mod.render_core(self.mod.config(), A.IMG_PANEL, "0.1.0",
                                                  imagen_web="w:1"))["services"]["web"]
        self.assertEqual(web["ports"], ["5637:8080/tcp"])
        self.assertEqual(web["volumes"], ["/srv/ids/tls:/tls:ro"])
        self.assertNotIn("IDS_WEB_DOMINIO", web["environment"])

    def test_con_dominio_publica_443_y_80(self):
        cfg = self.con_dominio()
        web = yaml.safe_load(self.mod.render_core(cfg, A.IMG_PANEL, "0.1.0", imagen_web="w:1"))["services"]["web"]
        self.assertEqual(web["ports"], ["5637:8080/tcp", "443:8080/tcp", "80:8081/tcp"])
        self.assertEqual(web["volumes"], ["/srv/ids/tls:/tls:ro", "/srv/ids/acme:/acme:ro"])
        self.assertEqual(web["environment"]["IDS_WEB_DOMINIO"], DOMINIO)

    def test_dominio_sin_web_no_cambia_el_panel(self):
        cfg = self.con_dominio()
        self.assertEqual(self.mod.render_core(cfg, A.IMG_PANEL, "0.1.0"),
                         self.mod.render_core(self.mod.Config(dict(self.mod.leer_kv(self.conf), DOMINIO_PANEL="")),
                                              A.IMG_PANEL, "0.1.0"))


class Firewall(Base):
    def test_sin_dominio_solo_el_puerto_del_panel(self):
        nft = self.mod.render_nft(self.mod.config(), [1194], [])
        self.assertIn("ct original proto-dst 5637 ip saddr != @proxy", nft)
        self.assertIn("ct original proto-dst != 5637 counter drop", nft)
        self.assertNotIn(" 443", nft)

    def test_con_dominio_443_como_el_panel_y_80_abierto(self):
        nft = self.mod.render_nft(self.con_dominio(), [1194], [])
        self.assertIn("ct original proto-dst { 5637, 443 } ip saddr != @proxy counter drop", nft)
        self.assertIn("ct original proto-dst != { 5637, 443, 80 } counter drop", nft)
        self.assertNotRegex(nft, r"@@[A-Z_]+@@")


class IdsConf(Base):
    def test_cambia_anade_y_quita_sin_tocar_lo_demas(self):
        antes = self.conf.read_text(encoding="utf-8")
        devuelto = self.mod.ids_conf_cambiar({"DOMINIO_PANEL": DOMINIO, "CORREO_ACME": None})
        self.assertEqual(devuelto, antes)
        self.assertEqual(self.conf.read_text(encoding="utf-8"), antes + "DOMINIO_PANEL=%s\n" % DOMINIO)
        self.mod.ids_conf_cambiar({"DOMINIO_PANEL": "otro.example.net"})
        self.assertIn("DOMINIO_PANEL=otro.example.net\n", self.conf.read_text(encoding="utf-8"))
        self.mod.ids_conf_cambiar({"DOMINIO_PANEL": None})
        self.assertEqual(self.conf.read_text(encoding="utf-8"), antes)


class Emitir(Base):
    def test_sin_dominio(self):
        with self.assertRaises(self.mod.ErrorOrden):
            self.mod.tls_emitir()

    def test_dominio_que_apunta_a_otro_sitio_no_llama_a_certbot(self):
        self.con_dominio()
        with mock.patch.object(self.mod, "ips_de", side_effect=lambda n: ["198.51.100.9"] if n == DOMINIO else ["192.0.2.10"]):
            with self.assertRaises(self.mod.ErrorOrden) as c:
                self.mod.tls_emitir()
        self.assertIn("198.51.100.9", c.exception.mensaje)
        self.assertEqual(self.s.ordenes("certbot"), [])

    def test_emite_e_instala(self):
        self.con_dominio("CORREO_ACME=noc@example.net\n")
        self.s._certbot = lambda a: (self.certificado_le() or 0, "", "")
        with mock.patch.object(self.mod, "ips_de", return_value=["192.0.2.10"]), \
             mock.patch.object(self.mod, "docker_inspect", return_value={}):
            self.mod.tls_emitir()
        orden = self.s.ordenes("certbot")[0]
        for x in ("certonly", "--webroot", "--non-interactive", "--keep-until-expiring", "--agree-tos"):
            self.assertIn(x, orden)
        self.assertEqual(orden[orden.index("-d") + 1], DOMINIO)
        self.assertEqual(orden[orden.index("-m") + 1], "noc@example.net")
        self.assertTrue(orden[orden.index("-w") + 1].endswith("/srv/ids/acme"))
        tls = self.e.ruta("/srv/ids/tls")
        self.assertEqual((tls / "cert.pem").read_text(encoding="utf-8"), "CADENA\n")
        self.assertEqual((tls / "key.pem").read_text(encoding="utf-8"), "CLAVE\n")
        if os.name == "posix":
            self.assertEqual(os.stat(tls / "key.pem").st_mode & 0o777, 0o640)

    def test_fallo_de_certbot_se_explica(self):
        self.con_dominio()
        self.s._certbot = lambda a: (1, "", "Challenge failed for domain " + DOMINIO)
        with mock.patch.object(self.mod, "ips_de", return_value=["192.0.2.10"]):
            with self.assertRaises(self.mod.ErrorOrden) as c:
                self.mod.tls_emitir(forzar=True)
        self.assertIn("Challenge failed", c.exception.mensaje)


class Instalar(Base):
    def test_primera_vez_reinicia_luego_recarga(self):
        self.con_dominio()
        self.certificado_le()
        corriendo = {"ids-core-web": {"estado": "running"}}
        with mock.patch.object(self.mod, "docker_inspect", return_value=corriendo), \
             mock.patch.object(self.mod, "ejecutar_ok") as ej, \
             mock.patch.object(self.mod, "esperar_salud"):
            self.mod.tls_instalar()
            self.assertEqual(ej.call_args.args[0], ["docker", "restart", "ids-core-web"])
            self.mod.tls_instalar()
            self.assertEqual(ej.call_args.args[0], ["docker", "kill", "-s", "HUP", "ids-core-web"])

    def test_sin_certificado(self):
        self.con_dominio()
        with self.assertRaises(self.mod.ErrorOrden):
            self.mod.tls_instalar()


class Activar(Base):
    def setUp(self):
        super().setUp()
        p = mock.patch.object(self.mod, "imagenes_con_panel", return_value={"panel": A.IMG_PANEL, "web": "w:1"})
        p.start()
        self.addCleanup(p.stop)

    def test_dominio_invalido(self):
        with self.assertRaises(self.mod.ErrorOrden):
            self.mod.tls_activar("no valido")

    def test_puerto_80_ocupado_no_cambia_nada(self):
        antes = self.conf.read_text(encoding="utf-8")
        self.s.puertos_ocupados.add(80)
        with self.assertRaises(self.mod.ErrorOrden) as c:
            self.mod.tls_activar(DOMINIO)
        self.assertIn("80", c.exception.mensaje)
        self.assertEqual(self.conf.read_text(encoding="utf-8"), antes)

    def test_activa_en_orden(self):
        pasos = []
        with mock.patch.object(self.mod, "fw_render", side_effect=lambda aplicar: pasos.append("fw")), \
             mock.patch.object(self.mod, "web_aplicar", side_effect=lambda: pasos.append("web")), \
             mock.patch.object(self.mod, "tls_emitir", side_effect=lambda forzar=False: pasos.append("emitir")), \
             mock.patch.object(self.mod.shutil, "which", return_value="/usr/bin/certbot"):
            self.mod.tls_activar(DOMINIO.upper().replace("IDS", "ids"), correo="noc@example.net")
        self.assertEqual(pasos, ["fw", "web", "emitir"])
        cfg = self.mod.config()
        self.assertEqual((cfg.dominio, cfg.correo_acme), (DOMINIO, "noc@example.net"))
        gancho = self.e.ruta(self.mod.GANCHO_RENOVACION)
        self.assertIn("exec /usr/local/bin/ids-orq tls instalar", gancho.read_text(encoding="utf-8"))

    def test_si_la_web_no_queda_sana_vuelve_atras(self):
        antes = self.conf.read_text(encoding="utf-8")
        vistas = []

        def web():
            vistas.append(self.mod.config().dominio)
            if len(vistas) == 1:
                raise self.mod.ErrorOrden("FALLO", "la web no quedó sana")
        with mock.patch.object(self.mod, "fw_render"), \
             mock.patch.object(self.mod, "web_aplicar", side_effect=web), \
             mock.patch.object(self.mod, "tls_emitir") as emitir, \
             mock.patch.object(self.mod.shutil, "which", return_value="/usr/bin/certbot"):
            with self.assertRaises(self.mod.ErrorOrden):
                self.mod.tls_activar(DOMINIO)
        self.assertEqual(self.conf.read_text(encoding="utf-8"), antes)
        self.assertEqual(vistas, [DOMINIO, ""])     # la segunda, ya con el ids.conf de antes
        emitir.assert_not_called()


class Desactivar(Base):
    def test_aparta_el_certificado_y_quita_el_dominio(self):
        self.con_dominio("CORREO_ACME=noc@example.net\n")
        tls = self.e.ruta("/srv/ids/tls")
        tls.mkdir(parents=True)
        (tls / "cert.pem").write_text("C", encoding="utf-8")
        (tls / "key.pem").write_text("K", encoding="utf-8")
        with mock.patch.object(self.mod, "fw_render"), mock.patch.object(self.mod, "web_aplicar"):
            self.mod.tls_desactivar()
        self.assertEqual(self.mod.config().dominio, "")
        self.assertNotIn("CORREO_ACME", self.conf.read_text(encoding="utf-8"))
        self.assertFalse((tls / "cert.pem").exists())
        apartados = [d for d in tls.iterdir() if d.name.startswith("retirado-")]
        self.assertEqual(len(apartados), 1)
        self.assertEqual((apartados[0] / "key.pem").read_text(encoding="utf-8"), "K")


class Estado(Base):
    def test_sin_dominio_ni_certificado(self):
        texto = self.mod.tls_estado()
        self.assertIn("dominio ninguno", texto)
        self.assertIn("certificado ninguno", texto)

    def test_cli(self):
        self.assertEqual(self.mod.main(["tls", "estado"]), 0)
        self.assertEqual(self.mod.main(["tls", "instalar"]), 2)     # sin dominio: INVALIDO


if __name__ == "__main__":
    unittest.main()
