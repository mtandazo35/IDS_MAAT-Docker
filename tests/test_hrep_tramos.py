"""Comparación del generador completo con las dos fuentes de eventos."""
import glob
import json
import os
import shutil

from test_hrep_nodos import Entorno, alerta


class InformePorTramos(Entorno):
    def instantanea(self, nodo):
        carpeta = os.path.join(self.panel, "nodos", nodo)
        nombres = ("cuarentena.json", "dominios-malos.json", "destinos-malos.json",
                   "entrantes.json", "metricas.json")
        datos = {nombre: self.salida(nodo, nombre) for nombre in nombres
                 if os.path.isfile(os.path.join(carpeta, nombre))}
        informes = glob.glob(os.path.join(carpeta, "report-*.json"))
        self.assertEqual(len(informes), 1)
        with open(informes[0], encoding="utf-8") as archivo:
            datos["informe"] = json.load(archivo)
        return datos

    def normalizar(self, valor):
        if isinstance(valor, dict):
            return {k: self.normalizar(v) for k, v in valor.items()
                    if k not in ("generado", "cobertura")}
        if isinstance(valor, list):
            return [self.normalizar(v) for v in valor]
        return valor

    def comparar_fuentes(self, nodo, *opciones):
        self.ok("60", *opciones, env_extra={"IDS_TRAMOS": "0"})
        anterior = self.instantanea(nodo)
        shutil.rmtree(os.path.join(self.panel, "nodos", nodo))
        self.ok("60", *opciones, env_extra={"IDS_TRAMOS": "1"})
        actual = self.instantanea(nodo)
        self.assertEqual(self.normalizar(anterior), self.normalizar(actual))
        return actual

    def test_mismos_resultados(self):
        self.tres_cnc("p001", src="10.0.0.5")
        self.comparar_fuentes("p001", "--nodo", "p001")
        self.assertTrue(os.path.isfile(os.path.join(self.panel, "nodos", "p001", "tramos.db")))

    def test_segunda_corrida_anade_solo_eventos_nuevos(self):
        self.eventos("p001", "eve.json", [alerta("10.0.0.5", "192.0.2.10", hace_s=120)])
        self.ok("60", "--nodo", "p001", env_extra={"IDS_TRAMOS": "1"})
        primera = self.instantanea("p001")
        self.ok("60", "--nodo", "p001", env_extra={"IDS_TRAMOS": "1"})
        repetida = self.instantanea("p001")
        self.assertEqual(primera["metricas.json"]["dias"], repetida["metricas.json"]["dias"])
        self.eventos("p001", "eve.json", [alerta("10.0.0.6", "192.0.2.11", hace_s=30)])
        self.ok("60", "--nodo", "p001", env_extra={"IDS_TRAMOS": "1"})
        segunda = self.instantanea("p001")
        self.assertNotEqual(primera["metricas.json"]["dias"], segunda["metricas.json"]["dias"])
        self.assertIn("10.0.0.5", json.dumps(segunda["informe"]))
        self.assertIn("10.0.0.6", json.dumps(segunda["informe"]))

    def test_todos_lee_ambas_bases(self):
        self.tres_cnc("p001", src="10.0.0.5")
        self.tres_cnc("p002", src="10.0.0.6")
        for pid in ("p001", "p002"):
            self.ok("60", "--nodo", pid, env_extra={"IDS_TRAMOS": "1"})
            self.assertTrue(os.path.isfile(os.path.join(self.panel, "nodos", pid, "tramos.db")))
        bases = {pid: os.stat(os.path.join(self.panel, "nodos", pid, "tramos.db")).st_mtime_ns
                 for pid in ("p001", "p002")}
        self.ok("60", "--todos", env_extra={"IDS_TRAMOS": "1"})
        datos = self.instantanea("_todos")
        for pid, marca in bases.items():
            self.assertEqual(os.stat(os.path.join(self.panel, "nodos", pid, "tramos.db")).st_mtime_ns, marca)
        candidatos = self.cpes(datos["cuarentena.json"])
        self.assertIn(("p001", "10.0.0.5"), candidatos)
        self.assertIn(("p002", "10.0.0.6"), candidatos)

    def test_base_inaccesible_usa_registros(self):
        self.tres_cnc("p001", src="10.0.0.5")
        self.ok("60", "--nodo", "p001", env_extra={"IDS_TRAMOS": "0"})
        anterior = self.instantanea("p001")
        shutil.rmtree(os.path.join(self.panel, "nodos", "p001"))
        os.makedirs(os.path.join(self.panel, "nodos", "p001", "tramos.db"))
        resultado = self.ok("60", "--nodo", "p001", env_extra={"IDS_TRAMOS": "1"})
        self.assertIn("fallo de tramos", resultado.stderr)
        self.assertEqual(self.normalizar(anterior), self.normalizar(self.instantanea("p001")))
