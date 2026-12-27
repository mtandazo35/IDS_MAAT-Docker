"""% de descarte real de la captura, frescura del stats y antigüedad de las reglas (issue #12).

Tipo: corrección de defecto. El panel daba el descarte como kernel_drops / kernel_packets ACUMULADOS
desde que arrancó el Suricata: un pico viejo seguía pesando y uno nuevo se diluía; y entre dos medidas
del panel un reinicio salía como 0 %. Ahora se compara cada «stats» con el anterior de la misma
instancia, con N/D cuando no se puede calcular, y solo avisa un descarte sostenido toda la ventana.
Muestras sintéticas: normal, reinicio, sin denominador, 2 % y 6 % sostenidos.
"""
import json
import os
import sys
import time
import unittest
from datetime import datetime, timezone
from unittest import mock

AQUI = os.path.dirname(os.path.abspath(__file__))
LIB = os.path.join(os.path.dirname(AQUI), "images", "panel", "rootfs", "usr", "local", "lib", "ids-panel")
for ruta in (AQUI, LIB, os.path.join(AQUI, "fixtures", "panel2")):
    if ruta not in sys.path:
        sys.path.insert(0, ruta)

import descarte_sensor as D  # noqa: E402

T0 = 1_800_000_000


def serie(pct, n=12, paso=30, kp_paso=100_000, t0=T0, up0=1000, kp0=5_000_000, kd0=0):
    """n muestras cada `paso` s con `pct` % de cada intervalo descartado."""
    out, kp, kd = [], kp0, kd0
    for i in range(n):
        out.append({"t": t0 + i * paso, "up": up0 + i * paso, "kp": kp, "kd": kd})
        kp += kp_paso
        kd += int(kp_paso * pct / 100)
    return out


class Calculo(unittest.TestCase):
    """descarte_sensor: funciones puras."""

    def test_normal_sin_descarte(self):
        h = serie(0)
        r = D.evaluar(h, h[-1]["t"] + 5, aviso=1, critico=5, ventana=300)
        self.assertEqual((r["pct"], r["pct_ventana"], r["nivel"]), (0.0, 0.0, "ok"))
        self.assertGreaterEqual(r["cubierto_s"], 300)

    def test_dos_por_ciento_sostenido_es_aviso(self):
        h = serie(2)
        r = D.evaluar(h, h[-1]["t"], aviso=1, critico=5, ventana=300)
        self.assertEqual((r["pct"], r["pct_ventana"], r["nivel"]), (2.0, 2.0, "aviso"))

    def test_seis_por_ciento_sostenido_es_critico(self):
        h = serie(6)
        r = D.evaluar(h, h[-1]["t"], aviso=1, critico=5, ventana=300)
        self.assertEqual((r["pct"], r["nivel"]), (6.0, "critico"))

    def test_un_intervalo_malo_suelto_no_avisa(self):
        h = serie(0)
        h[-1] = dict(h[-1], kd=h[-2]["kd"] + 10_000)      # 10 % solo en el último intervalo
        r = D.evaluar(h, h[-1]["t"], aviso=1, critico=5, ventana=300)
        self.assertEqual((r["pct"], r["nivel"]), (10.0, "ok"))

    def test_sin_ventana_cubierta_no_avisa(self):
        h = serie(6, n=4)                                 # 90 s de datos
        r = D.evaluar(h, h[-1]["t"], aviso=1, critico=5, ventana=300)
        self.assertEqual((r["pct"], r["pct_ventana"], r["nivel"]), (6.0, None, "ok"))

    def test_reinicio_da_nd_nunca_cero_ni_negativo(self):
        viejo = serie(6, n=6)
        nuevo = serie(0, n=2, t0=viejo[-1]["t"] + 30, up0=5, kp0=1000)   # uptime y contadores bajan
        r = D.evaluar(viejo + nuevo[:1], nuevo[0]["t"], aviso=1, critico=5, ventana=300)
        self.assertIsNone(r["pct"])
        self.assertEqual(r["nivel"], "nd")
        # en la siguiente muestra ya hay intervalo de la instancia nueva, pero no ventana
        r = D.evaluar(viejo + nuevo, nuevo[-1]["t"], aviso=1, critico=5, ventana=300)
        self.assertEqual((r["pct"], r["nivel"], r["cubierto_s"]), (0.0, "ok", 30))

    def test_contador_que_baja_sin_uptime_da_nd(self):
        a = {"t": T0, "up": None, "kp": 1000, "kd": 5}
        self.assertIsNone(D.delta_pct(a, {"t": T0 + 30, "up": None, "kp": 900, "kd": 5}))
        self.assertIsNone(D.delta_pct(a, {"t": T0 + 30, "up": None, "kp": 2000, "kd": 4}))

    def test_sin_denominador_o_ausente_da_nd(self):
        a = {"t": T0, "up": 10, "kp": 1000, "kd": 0}
        self.assertIsNone(D.delta_pct(a, {"t": T0 + 30, "up": 40, "kp": 1000, "kd": 0}))   # 0 paquetes
        self.assertIsNone(D.delta_pct(a, {"t": T0 + 30, "up": 40, "kp": None, "kd": 0}))
        self.assertIsNone(D.delta_pct(a, a))                                                # misma marca
        self.assertIsNone(D.muestra({}, T0))
        self.assertEqual(D.muestra({"uptime": 9, "capture": {"kernel_packets": -1}}, T0),
                         {"t": T0, "up": 9, "kp": None, "kd": None})
        r = D.evaluar([{"t": T0, "up": 1, "kp": None, "kd": None},
                       {"t": T0 + 30, "up": 31, "kp": None, "kd": None}], T0 + 30)
        self.assertEqual(r["nivel"], "nd")

    def test_muestra_vieja_da_nd(self):
        h = serie(6)
        self.assertEqual(D.evaluar(h, h[-1]["t"] + 301, aviso=1, critico=5, ventana=300)["nivel"], "nd")

    def test_agregar_no_duplica_y_poda(self):
        h = serie(0, n=3)
        h2 = D.agregar(h, dict(h[-1]), h[-1]["t"])
        self.assertEqual(len(h2), 3)
        self.assertEqual(len(D.agregar(h, None, h[-1]["t"] + 1800 - 15)), 1)

    def test_umbrales_configurables_y_saneados(self):
        with mock.patch.dict(os.environ, {"IDS_DESCARTE_AVISO": "0.5", "IDS_DESCARTE_CRITICO": "3",
                                          "IDS_DESCARTE_VENTANA": "600"}):
            self.assertEqual(D.umbrales(), (0.5, 3.0, 600))
        with mock.patch.dict(os.environ, {"IDS_DESCARTE_AVISO": "9", "IDS_DESCARTE_CRITICO": "2",
                                          "IDS_DESCARTE_VENTANA": "x"}):
            self.assertEqual(D.umbrales(), (1.0, 5.0, 300))     # crítico < aviso o ilegible: los de serie

    def test_epoch_de_la_marca_de_suricata(self):
        self.assertEqual(D.epoch_suricata("2027-01-15T08:00:00.123456+0000"),
                         int(datetime(2027, 1, 15, 8, 0, tzinfo=timezone.utc).timestamp()))
        self.assertIsNone(D.epoch_suricata(""))


def marca(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+0000")


class EnElPanel(unittest.TestCase):
    """medir_sensor guarda el historial en sensor.json y salud_punto usa el descarte real."""

    def setUp(self):
        from _dash_p import PanelP
        self.p = PanelP()
        self.addCleanup(self.p.cerrar)
        self.d = self.p.d
        self.stats = os.path.join(self.d.nodos.dir_eventos("p001"), "stats.json")
        os.makedirs(os.path.dirname(self.stats), exist_ok=True)
        self.addCleanup(mock.patch.stopall)
        mock.patch.object(self.d, "enviar_telegram", return_value=None).start()
        mock.patch.object(self.d, "enviar_telegram_punto", return_value=None).start()

    def medir(self, muestras):
        for m in muestras:
            with open(self.stats, "w", encoding="utf-8") as f:
                f.write(json.dumps({"timestamp": marca(m["t"]), "event_type": "stats",
                                    "stats": {"uptime": m["up"], "capture": {
                                        "kernel_packets": m["kp"], "kernel_drops": m["kd"]}}}) + "\n")
            o = self.d.medir_sensor("p001")
        return o

    def test_seis_por_ciento_sostenido(self):
        ahora = int(time.time())
        o = self.medir(serie(6, t0=ahora - 11 * 30))
        self.assertEqual(o["descarte"]["nivel"], "critico", o["descarte"])
        self.assertAlmostEqual(o["drop_ratio"], 0.06)
        self.assertLessEqual(o["stats_edad"], 5)
        self.assertGreaterEqual(len(o["descarte_hist"]), 11)
        guardado = self.d.estado_sensor("p001")
        self.assertEqual(guardado["descarte"]["nivel"], "critico")
        et = self.d.salud_punto("p001")["etapas_por_id"]["suricata"]
        self.assertEqual((et["descarte_nivel"], et["estado"]), ("critico", "fallo"))

    def test_reinicio_no_es_cero(self):
        ahora = int(time.time())
        viejo = serie(0, n=4, t0=ahora - 4 * 30)
        nuevo = serie(0, n=1, t0=ahora, up0=3, kp0=10)
        o = self.medir(viejo + nuevo)
        self.assertIsNone(o["drop_ratio"])
        self.assertEqual(o["descarte"]["nivel"], "nd")

    def test_stats_callado_con_suricata_viva(self):
        o = self.medir(serie(0, n=1, t0=int(time.time()) - 900))
        self.assertGreaterEqual(o["stats_edad"], 900)
        self.assertEqual(o["descarte"]["nivel"], "nd")


if __name__ == "__main__":
    unittest.main()
