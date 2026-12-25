"""Cambio de ventana del Resumen: se genera ya, no tras el freno de un minuto ni tras 5 min.

Tipo: correccion de defecto (visto en local, 2026-10-12). Generar el resumen tardaba 3 s, pero:
  - un segundo cambio de ventana dentro del mismo minuto esperaba a REGEN_MIN_SECS (54 s medidos);
  - tras reiniciar el panel la marca FORCE_REGEN (en memoria) se perdia y el aviso «generando…»
    seguia hasta el ciclo de 5 min.
Una vuelta del refrescador sobre el arbol de pruebas, con el generador sustituido (apunta la
ventana con la que se le llama).
"""
import os
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "panel2"))
import _dash  # noqa: E402

CLAVES = ("ult_poda", "ult_sensor", "ult_fast", "ult_dur", "ult_fin", "ult_aidb", "ult_pub", "ult_diag",
          "ult_feeds", "ult_forzado", "ult_cond", "ult_hist", "ult_bajas")


class VentanaInmediata(unittest.TestCase):
    def setUp(self):
        self.raiz = tempfile.mkdtemp(prefix="ventana-")
        self.addCleanup(shutil.rmtree, self.raiz, True)
        self.arbol = _dash.Arbol(self.raiz)
        self.d = _dash.cargar(self.arbol)
        self.addCleanup(_dash.restaurar)
        self.llamadas = []
        self.d.generar_reporte = lambda nodo, vmin: self.llamadas.append((nodo, vmin)) or 0.1
        ahora = time.time()
        # todo lo periodico recien hecho, y una regeneracion forzada hace 5 s (el freno de 60 s activo)
        self.estado = {k: ahora for k in CLAVES}
        self.estado.update(ult_dur=0.1, ult_fin=ahora - 5, ult_forzado=ahora - 5)
        self.generado(1440)
        self.d.FORCE_REGEN = False

    def generado(self, vmin):
        """El resumen que se esta mostrando (el de «Todos») se genero con esa ventana, y los
        informes de cada punto son recientes (si no, el ciclo de 5 min regeneraria igual)."""
        self.arbol.salida(self.d.nodos.TODOS, "cuarentena.json", {"ventana_min": vmin, "candidatos": []})
        for n in ("p001", "p002", self.d.nodos.TODOS):
            d = os.path.join(self.arbol.panel, "nodos", n)
            os.makedirs(d, exist_ok=True)
            with open(os.path.join(d, "report-20261012-2300.html"), "w", encoding="utf-8") as f:
                f.write("<html></html>")

    def vuelta(self, vmin_elegida):
        self.d.CFG["VENTANA_MIN"] = str(vmin_elegida)
        self.llamadas.clear()
        self.d._vuelta_refrescador(self.estado)
        return sorted({v for _n, v in self.llamadas})

    def test_ventana_nueva_se_genera_ya_aunque_haya_freno_y_sin_marca(self):
        """Sin FORCE_REGEN (reinicio) y con una forzada hace 5 s, la ventana elegida se genera en
        esta misma vuelta, para todos los puntos y para «Todos»."""
        self.assertEqual(self.vuelta(30), [30])
        self.assertEqual({n for n, _v in self.llamadas}, {"p001", "p002", self.d.nodos.TODOS})

    def test_otra_ventana_seguida_tambien_es_inmediata(self):
        """Dos cambios seguidos (30 y luego 60) se atienden los dos al momento."""
        self.assertEqual(self.vuelta(30), [30])
        self.assertEqual(self.vuelta(60), [60])

    def test_la_misma_pendiente_no_se_relanza_cada_10_s(self):
        """Si el generador no llega a escribir la ventana nueva (falla), la MISMA no se vuelve a
        lanzar en cada vuelta: espera REGEN_MIN_SECS."""
        self.assertEqual(self.vuelta(30), [30])
        self.assertEqual(self.vuelta(30), [])
        v, _t = self.estado["vpend"]
        self.estado["vpend"] = (v, time.time() - self.d.REGEN_MIN_SECS - 1)
        self.assertEqual(self.vuelta(30), [30])

    def test_sin_puntos_tambien_se_genera_todos(self):
        """Correccion de defecto (el user, 2026-10-15): en un VPS sin puntos «Todos» no se
        generaba nunca y En vivo decia «aparecerá aquí en unos minutos» para siempre. Sin
        resumen previo se genera en la primera vuelta, y un cambio de ventana tambien."""
        raiz = tempfile.mkdtemp(prefix="vacio-")
        self.addCleanup(shutil.rmtree, raiz, True)
        d = _dash.cargar(_dash.Arbol(raiz, puntos={}))
        self.assertEqual(d.pids_activos(), [])
        llamadas = []
        d.generar_reporte = lambda nodo, vmin: llamadas.append((nodo, vmin)) or 0.1
        d.CFG["VENTANA_MIN"] = "30"
        d._vuelta_refrescador({k: time.time() for k in CLAVES} | {"ult_dur": 0.0, "ult_fin": 0.0})
        self.assertEqual(llamadas, [(d.nodos.TODOS, 30)])

    def test_el_freno_no_retiene_la_ventana_elegida(self):
        """Correccion de defecto: tras una corrida lenta (558 s medidos en local) el freno dejaba
        la ventana elegida en «generando…» otro tanto (el user, 2026-10-13). La elegida pasa."""
        self.estado.update(ult_dur=self.d.REFRESH_SECS + 300, ult_fin=time.time() - 10)
        self.assertEqual(self.vuelta(30), [30])

    def test_el_freno_sigue_frenando_el_ciclo_normal(self):
        """Lo que el freno protege sigue igual: sin ventana pendiente, una regeneracion vencida
        espera lo que tardo la anterior (no se encadenan corridas de 9 min)."""
        self.estado.update(ult_dur=self.d.REFRESH_SECS + 300, ult_fin=time.time() - 10)
        self.d.FORCE_REGEN = True
        self.estado["ult_forzado"] = 0
        self.assertEqual(self.vuelta(1440), [])

    def test_cambio_de_ventana_corta_la_vuelta_en_curso(self):
        """Tipo: mejora (el user, 2026-12-24: «se demora demasiado»). Si se elige otra ventana
        mientras se generan los puntos, los que faltan no se hacen con la vieja: la vuelta se deja y
        la siguiente empieza ya con la nueva, por el punto que mira quien la cambio."""
        def generar(nodo, vmin):
            self.llamadas.append((nodo, vmin))
            if nodo == "p001" and vmin == 30:
                self.d.accion_ventana(60, primero="p002")   # el operador cambia a media vuelta
            return 0.1
        self.d.generar_reporte = generar
        self.d.set_ventana = lambda m: self.d.CFG.__setitem__("VENTANA_MIN", str(m))
        self.d.bitacora = lambda *a, **k: None
        self.d.accion_ventana(30)
        self.d._DESPERTAR.clear()
        self.llamadas.clear()
        self.d._vuelta_refrescador(self.estado)
        self.assertEqual(self.llamadas, [("p001", 30)])          # p002 y «Todos» no, con la vieja
        self.llamadas.clear()
        self.d._vuelta_refrescador(self.estado)
        self.assertEqual(self.llamadas, [("p002", 60), ("p001", 60), (self.d.nodos.TODOS, 60)])

    def test_volver_a_la_ventana_anterior_tambien_regenera(self):
        """30 -> 60 -> 30 en segundos: aunque «Todos» siga siendo de 30, se regenera (algun punto
        pudo quedar hecho con 60 antes del corte)."""
        self.d.set_ventana = lambda m: self.d.CFG.__setitem__("VENTANA_MIN", str(m))
        self.d.bitacora = lambda *a, **k: None
        self.d.accion_ventana(60)
        self.d.accion_ventana(1440)
        self.assertEqual(self.vuelta(1440), [1440])

    def test_corte_del_generador_real(self):
        """El generador como subproceso se para al cambiar la ventana (no se espera a que acabe)."""
        self.d._GEN_CANCELAR.clear()
        threading_ = __import__("threading")
        threading_.Timer(0.3, self.d._GEN_CANCELAR.set).start()
        t0 = time.time()
        rc, _err, cortado = self.d._esperar_generador([sys.executable, "-c", "import time; time.sleep(30)"])
        self.d._GEN_CANCELAR.clear()
        self.assertTrue(cortado)
        self.assertLess(time.time() - t0, 8)

    def test_sin_cambio_no_genera(self):
        """Con la ventana elegida ya generada y nada vencido, la vuelta no genera nada."""
        self.assertEqual(self.vuelta(1440), [])


if __name__ == "__main__":
    unittest.main()
