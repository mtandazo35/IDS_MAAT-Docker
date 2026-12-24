"""tzsp-decap en Go (images/vpn/tzsp) = el de Python, datagrama a datagrama.

El binario se compila aparte (CI, job tzsp-go; o a mano con `go build`) y se pasa en TZSP_GO_BIN.
Su modo --vectores no abre sockets: lee «t origen datagrama-hex» y dice qué inyectaría y con qué
estado acaba. Aquí se le da el mismo tráfico aleatorio que a `Receptor.procesar` de Python
(el generador de test_vpn_tzsp) y se exige lo mismo: tramas, contadores, ventana, flujos y origen."""
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _ayuda_vpn as ay  # noqa: E402
import test_vpn_tzsp as tz  # noqa: E402

td = tz.td
MK = tz.MK
BIN = os.environ.get("TZSP_GO_BIN", "")


@unittest.skipUnless(BIN and os.path.isfile(BIN), "sin binario de Go: TZSP_GO_BIN=<ruta>")
class GoIgualQuePython(unittest.TestCase):
    gen = tz.BucleIgualQueProcesar("datagramas")

    def comparar(self, cola, recorte, paso=0.01, allow=MK + "/32", falla_mas_de=0):
        t0 = 1000.0
        # Python: procesar + latido, como BucleIgualQueProcesar.comparar
        r = tz.receptor(recorte, allow=allow, ahora=t0)
        enviadas = []

        def enviar(f):
            if falla_mas_de and len(f) > falla_mas_de:
                raise OSError(90, "Message too long")
            enviadas.append(bytes(f).hex())
        r.escribir_estado(t0)
        t, lineas = t0, []
        for d, peer in cola:
            t += paso
            r.procesar(d, peer[0], t, enviar)
            if t - r.ultima_escritura >= td.LATIDO_S:
                r.escribir_estado(t)
            lineas.append("%r %s %s" % (t, peer[0], d.hex()))
        # Go
        env = dict(os.environ, TZSP_ALLOW=allow, TZSP_BYTES=str(recorte), PUNTO="p003",
                   TZSP_T0=repr(t0), TZSP_FALLA_MAS_DE=str(falla_mas_de))
        p = subprocess.run([BIN, "--vectores"], input="\n".join(lineas) + "\n", capture_output=True,
                           text=True, env=env, timeout=120)
        self.assertEqual(p.returncode, 0, p.stderr)
        salida = p.stdout.splitlines()
        go_enviadas = [x[2:] for x in salida if x.startswith("E ")]
        resto = {x.split(" ", 1)[0]: x.split(" ", 1)[1] for x in salida if not x.startswith("E ")}
        self.assertEqual(len(go_enviadas), len(enviadas))
        self.assertEqual(go_enviadas, enviadas)
        self.assertEqual(json.loads(resto["ESTADO"]), r.estado(t))
        self.assertEqual(int(resto["FLUJOS"]), len(r.flujos))
        self.assertEqual(resto["ORIGEN"], r.ultimo_origen)
        return r

    def test_mezcla_de_trafico(self):
        for semilla in range(6):
            for recorte in (0, 1, 1000, 10000):
                with self.subTest(semilla=semilla, recorte=recorte):
                    r = self.comparar(self.gen.datagramas(1500, semilla), recorte)
                    self.assertTrue(r.tx and r.descartados and r.rechazados)

    def test_con_flujos_que_caducan(self):
        self.assertTrue(self.comparar(self.gen.datagramas(1500, 7), 1000, paso=1.7).recortados)

    def test_error_de_envio(self):
        self.assertTrue(self.comparar(self.gen.datagramas(800, 8), 10000, falla_mas_de=900).muy_grandes)

    def test_punto_directo_con_cualquier_origen(self):
        self.assertEqual(self.comparar(self.gen.datagramas(800, 9), 1000, allow="0.0.0.0/0").rechazados, 0)

    def test_truncados_en_cada_byte(self):
        cola = []
        for vlan in (None, 10):
            for proto, l4 in ((6, ay.tcp(1000, 443, b"x" * 20)), (17, ay.udp(1000, 53, b"x" * 20))):
                d = ay.tzsp(ay.ethernet(ay.ipv4("10.0.0.5", "192.0.2.80", proto, l4), vlan=vlan))
                for n in range(len(d) + 1):
                    cola += [(d, (MK, 1)), (d[:n], (MK, 1))]
        self.comparar(cola, 1)

    def test_muchos_origenes(self):
        cola = [(ay.tzsp(ay.trama_tcp()), ("10.%d.%d.%d" % (i >> 16, i >> 8 & 255, i & 255), 1))
                for i in range(td.ORIGENES_MAX + 50)]
        self.comparar(cola, 0, paso=0.0001, allow="0.0.0.0/0")

    def test_config_fail_closed(self):
        for allow in ("", "/32", "100.64.3.2/32,basura"):
            p = subprocess.run([BIN, "--vectores"], input="", capture_output=True, text=True,
                               env=dict(os.environ, TZSP_ALLOW=allow), timeout=30)
            self.assertEqual(p.returncode, 2, allow)
            self.assertIn("tzsp-decap: TZSP_ALLOW", p.stderr)


if __name__ == "__main__":
    unittest.main()
