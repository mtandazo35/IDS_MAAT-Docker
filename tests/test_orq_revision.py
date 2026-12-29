"""Orquestador: los reinicios a propósito no son caídas, recuperar rehace las carpetas y la recarga espera."""
import shutil
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _ayuda_orq as A  # noqa: E402


class Revision(unittest.TestCase):
    def setUp(self):
        self.mod, self.e, self.s, self.orq = A.preparar()
        self.addCleanup(A.cerrar, self.orq, self.e)
        A.crear(self, self.orq, {"nombre": "uno", "redes_abonados": []})

    def _muere(self, orden, pid=None):
        self.orq._en_curso = {"orden": orden, "pid": pid} if orden else None
        self.orq.evento({"Action": "die", "Actor": {"Attributes": {
            "ids-maat.punto": "p001", "ids-maat.parte": "suricata"}}})
        self.orq._en_curso = None
        return self.orq.q1("SELECT COUNT(*) FROM reinicio")[0]

    def test_actualizar_reglas_no_cuenta_como_caida(self):
        for _ in range(4):
            self.assertEqual(self._muere("reglas.actualizar"), 0)
        self.assertEqual(self._muere("redes.migrar"), 0)
        self.assertEqual(self.orq.punto("p001")["estado"], "activo")
        self.assertEqual(self._muere(None), 1)

    def test_reconciliar_rehace_las_carpetas_que_no_trae_el_respaldo(self):
        carpetas = [self.e.ruta("/srv/ids/%s/p001" % c) for c in ("datos", "run", "ctl")]
        for c in carpetas:
            shutil.rmtree(c, ignore_errors=True)
        r = A.ejecutar_orden(self.orq, "sistema.reconciliar", {})
        self.assertEqual(r.get("codigo"), "OK", A.explicar(r))
        self.assertEqual([c.is_dir() for c in carpetas], [True] * 3)

    def test_recargar_reglas_espera_mas_que_las_demas_ordenes(self):
        plazos = []

        def cae(_ruta, timeout=10):
            plazos.append(timeout)
            raise OSError("sin socket")
        self.mod._unix = cae
        for orden, k in (("reopen-log-files", {}), ("reload-rules", {"timeout": self.mod.RECARGA_REGLAS_S})):
            with self.assertRaises(OSError):
                self.mod.suricata_comando("p001", orden, **k)
        self.assertEqual(plazos[0], 10)
        self.assertGreaterEqual(plazos[1], 120)


if __name__ == "__main__":
    unittest.main()
