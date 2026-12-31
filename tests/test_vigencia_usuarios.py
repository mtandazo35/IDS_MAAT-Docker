"""Vigencia de los usuarios del panel: una cuenta vencida no entra y sus sesiones dejan de valer.

El ultimo dia cuenta entero en hora de Ecuador; sin `vence` no caduca; siempre queda un
administrador sin caducidad. Fixture del panel (sin red).
"""
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fixtures.panel2._dash_p import CLAVE, PanelP  # noqa: E402


class Vigencia(unittest.TestCase):
    def setUp(self):
        self.p = PanelP()
        self.addCleanup(self.p.cerrar)
        self.d = self.p.d
        self.ana = self.p.entrar("ana")
        self.hoy = self.d.hoy_ecuador()

    def usuario(self, nombre):
        return self.d.buscar_usuario(nombre)

    def poner(self, nombre, dias_desde_hoy):
        us = self.d.cargar_usuarios()
        for r in us:
            if r["user"] == nombre:
                r["vence"] = (self.hoy + timedelta(days=dias_desde_hoy)).isoformat()
        self.d.guardar_usuarios(us)

    def post(self, cookie=None, **form):
        return self.p.pedir("POST", "/perfil", form, cookie=cookie or self.ana).texto

    def editar(self, nombre, cookie=None, **form):
        r = self.usuario(nombre)
        return self.post(cookie=cookie, accion="edit_user", user=nombre, role=r["role"], **form)

    def test_dias_cuentan_desde_hoy_y_se_quitan(self):
        self.editar("olga", vigencia_dias="1")
        self.assertEqual(self.usuario("olga")["vence"], self.hoy.isoformat())
        self.editar("olga", vigencia_dias="30")
        fin = (self.hoy + timedelta(days=29)).isoformat()
        self.assertEqual(self.usuario("olga")["vence"], fin)
        self.editar("olga", nombre="Olga")                       # sin tocar la vigencia
        self.assertEqual(self.usuario("olga")["vence"], fin)
        self.editar("olga", vigencia_quitar="1")
        self.assertNotIn("vence", self.usuario("olga"))

    def test_alta_con_y_sin_vigencia(self):
        self.post(accion="add_user", nuser="eva", npass=CLAVE, nrole="lectura", vigencia_dias="5")
        self.post(accion="add_user", nuser="ivo", npass=CLAVE, nrole="lectura")
        self.assertEqual(self.usuario("eva")["vence"], (self.hoy + timedelta(days=4)).isoformat())
        self.assertNotIn("vence", self.usuario("ivo"))

    def test_dias_no_validos(self):
        for malo in ("0", "-3", "abc", "3651", "1.5"):
            self.editar("olga", vigencia_dias=malo)
            self.assertNotIn("vence", self.usuario("olga"), malo)

    def test_el_ultimo_dia_entra_y_al_siguiente_no(self):
        self.poner("olga", 0)
        self.assertEqual(self.d.verificar_login("olga", CLAVE), "operador")
        self.poner("olga", -1)
        self.assertIsNone(self.d.verificar_login("olga", CLAVE))

    def test_hora_de_ecuador(self):
        class Reloj(datetime):
            @classmethod
            def now(cls, tz=None):
                return datetime(2030, 1, 2, 4, 59, tzinfo=timezone.utc).astimezone(tz)
        with patch.object(self.d, "datetime", Reloj):
            self.assertEqual(self.d.hoy_ecuador().isoformat(), "2030-01-01")

    def test_la_sesion_abierta_deja_de_valer(self):
        olga = self.p.entrar("olga")
        token = olga.split("sid=", 1)[1].split(";", 1)[0]
        self.assertIsNotNone(self.d.sesion_de(token))
        self.poner("olga", -1)
        self.assertIsNone(self.d.sesion_de(token))
        self.poner("olga", 10)                                   # renovar no revive la sesion vieja
        self.assertIsNone(self.d.sesion_de(token))
        self.assertEqual(self.d.verificar_login("olga", CLAVE), "operador")

    def test_fecha_mal_formada_cuenta_como_vencida(self):
        self.assertTrue(self.d.usuario_vencido({"vence": "pronto"}))
        self.assertFalse(self.d.usuario_vencido({}))

    def test_nadie_se_pone_caducidad(self):
        self.editar("ana", vigencia_dias="10")
        self.assertNotIn("vence", self.usuario("ana"))

    def test_siempre_queda_un_administrador_sin_caducidad(self):
        self.post(accion="add_user", nuser="temporal", npass=CLAVE, nrole="admin", vigencia_dias="10")
        temporal = self.p.entrar("temporal")
        self.editar("ana", cookie=temporal, vigencia_dias="10")
        self.assertNotIn("vence", self.usuario("ana"))
        self.post(cookie=temporal, accion="del_user", user="ana")
        self.assertIsNotNone(self.usuario("ana"))
        self.post(cookie=temporal, accion="toggle_user", user="ana")
        self.assertTrue(self.usuario("ana")["activo"])
        self.post(accion="del_user", user="temporal")            # el temporal si se puede borrar
        self.assertIsNone(self.usuario("temporal"))

    def test_quien_caduca_no_crea_cuentas_mas_largas(self):
        self.post(accion="add_user", nuser="temporal", npass=CLAVE, nrole="admin", vigencia_dias="10")
        temporal = self.p.entrar("temporal")
        mio = self.usuario("temporal")["vence"]
        self.post(cookie=temporal, accion="add_user", nuser="eva", npass=CLAVE, nrole="lectura")
        self.assertEqual(self.usuario("eva")["vence"], mio)
        self.editar("eva", cookie=temporal, vigencia_quitar="1")
        self.assertEqual(self.usuario("eva")["vence"], mio)


if __name__ == "__main__":
    unittest.main()
