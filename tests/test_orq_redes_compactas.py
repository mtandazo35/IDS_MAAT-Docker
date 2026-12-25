"""Reparto compacto y validaciones previas de la migración de redes."""

import contextlib
import ipaddress
import json
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import _ayuda_orq as A


class RedesCompactas(unittest.TestCase):
    def setUp(self):
        self.entorno = A.Entorno()
        self.addCleanup(self.entorno.cerrar)
        self.mod = A.cargar_orq()
        self.cfg = self.mod.config()
        self.cfg.pool = ipaddress.IPv4Network("10.254.0.0/24")

    def test_disposiciones_y_derivar(self):
        compacto = self.mod.disposicion(self.cfg.pool)
        self.assertEqual((compacto["panel_red"], compacto["panel_puerta"], compacto["panel_ip"],
                          compacto["web_ip"], compacto["n_max"]),
                         ("10.254.0.0/29", "10.254.0.1", "10.254.0.2", "10.254.0.3", 28))
        self.assertEqual(compacto["subred"](1), "10.254.0.32/29")
        self.assertEqual(compacto["subred"](28), "10.254.0.248/29")
        with self.assertRaises(self.mod.ErrorOrden):
            compacto["subred"](29)
        heredado = self.mod.disposicion("10.210.0.0/16")
        self.assertEqual((heredado["panel_red"], heredado["n_max"]), ("10.210.255.0/24", 250))
        self.assertEqual([heredado["subred"](n) for n in (1, 28, 29)],
                         ["10.210.0.16/28", "10.210.1.192/28", "10.210.1.208/28"])
        self.assertEqual(self.mod.derivar(1, "100.64")["subred"], "10.254.0.32/29")
        with self.assertRaises(self.mod.ErrorOrden):
            self.mod.disposicion("10.254.0.0/25")

    def test_render_core(self):
        texto = self.mod.render_core(self.cfg, "panel:prueba", "1", imagen_web="web:prueba")
        for valor in ("10.254.0.2", "10.254.0.3", "10.254.0.0/29"):
            self.assertIn(valor, texto)

    def test_redes_por_defecto_excluyen_solo_el_pool(self):
        redes = [ipaddress.IPv4Network(r) for r in self.mod.redes_por_defecto(self.cfg)]
        self.assertFalse(any(ipaddress.IPv4Address("10.254.0.2") in r for r in redes))
        self.assertTrue(any(ipaddress.IPv4Address("10.253.0.1") in r for r in redes))
        self.assertTrue(any(ipaddress.IPv4Address("10.254.1.1") in r for r in redes))

    def test_migracion_idempotente(self):
        orq = object.__new__(self.mod.Orquestador)
        orq.puntos = lambda: [{"pid": "p001", "n": 1, "subred": "10.254.0.32/29"}]
        ctx = SimpleNamespace(mensaje="")
        respuesta = self.mod.Resultado(0, json.dumps([{"IPAM": {"Config": [{"Subnet": "10.254.0.0/29"}]}}]))
        with patch.object(self.mod, "config", return_value=self.cfg), \
             patch.object(self.mod, "ejecutar", return_value=respuesta):
            self.assertEqual(orq.o_redes_migrar(ctx, {}), {"migrados": []})
        self.assertEqual(ctx.mensaje, "nada que migrar")

    def test_migracion_rechaza_punto_fuera_de_rango(self):
        orq = object.__new__(self.mod.Orquestador)
        orq.puntos = lambda: [{"pid": "p029", "n": 29}]
        with patch.object(self.mod, "config", return_value=self.cfg), \
             patch.object(self.mod, "ejecutar") as ejecutar, \
             self.assertRaises(self.mod.ErrorOrden) as error:
            orq.o_redes_migrar(SimpleNamespace(), {})
        self.assertEqual(error.exception.codigo, "CONFLICTO")
        self.assertIn("p029", error.exception.mensaje)
        ejecutar.assert_not_called()

    def test_migracion_rechaza_pool_heredado(self):
        self.cfg.pool = ipaddress.IPv4Network("10.210.0.0/16")
        orq = object.__new__(self.mod.Orquestador)
        with patch.object(self.mod, "config", return_value=self.cfg), \
             self.assertRaises(self.mod.ErrorOrden) as error:
            orq.o_redes_migrar(SimpleNamespace(), {})
        self.assertEqual(error.exception.codigo, "INVALIDO")

    def test_migracion_recrea_activos_y_deja_parados(self):
        tmp = Path(tempfile.mkdtemp())
        rutas = lambda x: tmp / x.lstrip("/")
        for pid in ("p001", "p002"):
            rutas("/srv/ids/puntos/%s/compose.yml" % pid).parent.mkdir(parents=True)
            rutas("/srv/ids/puntos/%s/compose.yml" % pid).write_text("viejo\n", encoding="utf-8")
        rutas("/srv/ids/estado").mkdir(parents=True)
        orq = object.__new__(self.mod.Orquestador)
        orq.puntos = lambda: [
            {"pid": "p001", "n": 1, "subred": "10.210.0.16/28", "deseado": "activo"},
            {"pid": "p002", "n": 2, "subred": "10.210.0.32/28", "deseado": "parado"}]
        orq.db = sqlite3.connect(":memory:")
        orq._db_lock = threading.Lock()
        actualizados, escritos, ordenes = [], [], []
        orq.x = lambda sql, args: actualizados.append(args)
        orq.escribir_compose = lambda p, imgs, version: escritos.append((p["pid"], p["subred"]))
        ctx = SimpleNamespace(mensaje="", total=0, registrar=lambda m: None,
                              paso=lambda nombre: contextlib.nullcontext())
        red_core = self.mod.Resultado(0, json.dumps([{"IPAM": {"Config": [{"Subnet": "10.254.0.0/29"}]}}]))
        with patch.object(self.mod, "config", return_value=self.cfg), \
             patch.object(self.mod, "ruta", side_effect=rutas), \
             patch.object(self.mod, "imagenes", return_value={"vpn": "v", "suricata": "s", "panel": "p"}), \
             patch.object(self.mod, "ejecutar", return_value=red_core), \
             patch.object(self.mod, "ejecutar_ok", side_effect=lambda args, timeout=None: ordenes.append(args)):
            r = orq.o_redes_migrar(ctx, {})
        self.assertEqual(r, {"migrados": ["p001", "p002"]})
        self.assertEqual(escritos, [("p001", "10.254.0.32/29"), ("p002", "10.254.0.40/29")])
        self.assertIn(("10.254.0.40/29", "p002"), actualizados)
        ups = [a for a in ordenes if "up" in a]
        self.assertEqual(len(ups), 1, "solo se levanta el punto activo")
        self.assertIn("p001", " ".join(map(str, ups[0])))
        self.assertTrue(rutas("/srv/ids/puntos/p002/compose.yml.antes-redes").exists())
