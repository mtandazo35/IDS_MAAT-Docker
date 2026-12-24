"""dns_ids.py: los dominios que el IDS propone para el DNS de la empresa (fase 1).

Tipo: capacidad nueva (el IDS no publicaba nada para el DNS). Decisiones del user (2026-12-22):
con revisión (solo se publica lo aprobado) y solo por firma de Suricata (nada de feeds).
Datos de prueba: dominios .example y redes 10.x / RFC 5737.
"""
import importlib
import importlib.util
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

LIB = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                   "images", "panel", "rootfs", "usr", "local", "lib", "ids-panel")
T0 = 1791700000
CLAVE_MAESTRA = "11" * 32

HAY_CRYPTO = importlib.util.find_spec("cryptography") is not None


def dom(d, origen="firma", sid="2030001", cpes=2, consultas=2, por="firma: ET MALWARE DNS Query to C2"):
    return {"dominio": d, "por": por, "origen": origen, "sid": sid, "consultas": consultas, "cpes": cpes,
            "ips": [["10.0.0.5", consultas]], "resolutores": ["192.0.2.53"]}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="ids-dnsids-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        r = self.tmp
        for d in ("run", "datos", "panel/conf", "panel/nodos/p001", "panel/nodos/p002"):
            os.makedirs(os.path.join(r, d))
        with open(os.path.join(r, "run", "estado.json"), "w", encoding="utf-8") as f:
            json.dump({"puntos": {"p001": {"nombre": "norte"}, "p002": {"nombre": "sur"}}}, f)
        with open(os.path.join(r, "master_key"), "w", encoding="ascii") as f:
            f.write(CLAVE_MAESTRA + "\n")
        claves = ("IDS_PANEL_DIR", "IDS_DATOS", "IDS_RUN", "IDS_MASTER_KEY")
        viejo = {k: os.environ.get(k) for k in claves}
        self.addCleanup(lambda: [os.environ.pop(k, None) if v is None else os.environ.__setitem__(k, v)
                                 for k, v in viejo.items()])
        os.environ.update({"IDS_PANEL_DIR": os.path.join(r, "panel"), "IDS_DATOS": os.path.join(r, "datos"),
                           "IDS_RUN": os.path.join(r, "run"), "IDS_MASTER_KEY": os.path.join(r, "master_key")})
        if LIB not in sys.path:
            sys.path.insert(0, LIB)
        import nodos
        import secretos
        importlib.reload(nodos)
        importlib.reload(secretos)
        import dns_ids
        self.d = importlib.reload(dns_ids)

    def json_punto(self, pid, dominios, generado=T0):
        p = os.path.join(self.tmp, "panel", "nodos", pid, "dominios-malos.json")
        with open(p, "w", encoding="utf-8") as f:
            json.dump({"generado": generado, "ventana_min": 1440, "total_dominios": len(dominios),
                       "dominios": dominios}, f)

    def estado(self, d):
        return self.d.cargar()["dominios"].get(d, {}).get("estado")


class ZonaPropia(Base):
    def test_estado_y_formato(self):
        self.assertFalse(self.d.cargar()["dns_propio"])
        self.d.poner_propio(True)
        self.assertTrue(self.d.cargar()["dns_propio"])
        st = self.d.cargar()
        st["dominios"] = {"z.example.net": {"estado": "aprobado"}, "a.example.net": {"estado": "aprobado"},
                          "propuesto.example.net": {"estado": "propuesto"},
                          "malo\n.example.net": {"estado": "aprobado"}}
        self.d.guardar(st)
        cabecera = ("$ORIGIN rpz-ids.local.\n$TTL 60\n"
                    "@ SOA localhost. root.localhost. ( 123 3600 1200 604800 60 )\n@ NS localhost.\n")
        self.assertEqual(self.d.zona_texto(123), cabecera + "a.example.net CNAME .\n*.a.example.net CNAME .\n"
                         "z.example.net CNAME .\n*.z.example.net CNAME .\n")
        st["dominios"] = {}
        self.d.guardar(st)
        self.assertEqual(self.d.zona_texto(123), cabecera)

    def test_escritura_atomica(self):
        destino = os.path.join(self.tmp, "ids.zone")
        with mock.patch.object(self.d.os, "replace", wraps=self.d.os.replace) as reemplazar:
            self.assertTrue(self.d.escribir_zona(destino))
        origen, final = reemplazar.call_args.args
        self.assertEqual(final, destino)
        self.assertEqual(os.path.dirname(origen), self.tmp)
        self.assertFalse(os.path.exists(origen))
        self.assertEqual(os.stat(destino).st_mode & 0o777, 0o644)
        with open(destino, encoding="utf-8") as f:
            anterior = f.read()
        with mock.patch.object(self.d.os, "replace", side_effect=OSError("fallo")):
            self.assertFalse(self.d.escribir_zona(destino))
        with open(destino, encoding="utf-8") as f:
            self.assertEqual(f.read(), anterior)
        self.assertFalse(self.d.escribir_zona(os.path.join(self.tmp, "ausente", "ids.zone")))


class Filtros(Base):
    def test_solo_firma_de_suricata(self):
        """Decisión 2: lo de los feeds (Camino B y la regla SID 9000050) no se propone nunca."""
        self.json_punto("p001", [dom("c2.example"), dom("feed.example", origen="feed", sid=""),
                                 dom("regla.example", origen="firma-feed", sid="9000050")])
        self.d.actualizar(["p001"], ahora=T0)
        self.assertEqual(sorted(self.d.cargar()["dominios"]), ["c2.example"])

    def test_evidencia_minima(self):
        """2 abonados distintos, o 3 consultas; con menos no se propone. Los abonados de dos puntos
        se suman."""
        self.json_punto("p001", [dom("dos.example", cpes=2, consultas=2), dom("tres.example", cpes=1, consultas=3),
                                 dom("poco.example", cpes=1, consultas=2), dom("suma.example", cpes=1, consultas=1)])
        self.json_punto("p002", [dom("suma.example", cpes=1, consultas=1)])
        self.d.actualizar(["p001", "p002"], ahora=T0)
        doms = self.d.cargar()["dominios"]
        self.assertEqual(sorted(doms), ["dos.example", "suma.example", "tres.example"])
        self.assertEqual(doms["suma.example"]["puntos"], ["p001", "p002"])

    def test_sid_excluido(self):
        """Las exclusiones del IDS por SID quitan sus dominios (las decide quien llama, por punto)."""
        self.json_punto("p001", [dom("a.example", sid="2030001"), dom("b.example", sid="2030002")])
        self.d.actualizar(["p001"], sid_excluido=lambda pid, sid: (pid, sid) == ("p001", "2030002"), ahora=T0)
        self.assertEqual(sorted(self.d.cargar()["dominios"]), ["a.example"])

    def test_nombres_no_validos(self):
        """Una IP, una etiqueta de más de 63, un comodín o una sola etiqueta no entran en la zona."""
        malos = ["192.0.2.7", "a" * 64 + ".example", "*.example", "localhost", "-a.example",
                 "com\n.x.example", "a\n.example", "a.example\n", "a\t.example",
                 "a..example", "x" * 250 + ".example", "con espacio.example"]
        self.json_punto("p001", [dom(m) for m in malos] + [dom("Bueno.Example.")])
        self.d.actualizar(["p001"], ahora=T0)
        self.assertEqual(sorted(self.d.cargar()["dominios"]), ["bueno.example"])

    def test_solo_cuenta_lo_que_vio_la_firma(self):
        """Revisión: si el dominio también estaba en un feed, solo cuentan las consultas y abonados que
        vio la firma, y su «por» es el de la firma."""
        x = dom("mixto.example", cpes=3, consultas=5, por="feed: urlhaus")
        x.update(consultas_firma=1, cpes_firma=1, por_firma="firma: ET MALWARE DNS Query to C2")
        y = dom("fuerte.example", cpes=1, consultas=1, por="feed: urlhaus")
        y.update(consultas_firma=3, cpes_firma=1, por_firma="firma: ET MALWARE DNS Query to C2")
        self.json_punto("p001", [x, y])
        self.d.actualizar(["p001"], ahora=T0)
        doms = self.d.cargar()["dominios"]
        self.assertEqual(sorted(doms), ["fuerte.example"])
        self.assertEqual((doms["fuerte.example"]["por"], doms["fuerte.example"]["consultas"]),
                         ("firma: ET MALWARE DNS Query to C2", 3))

    def test_estado_manipulado_no_se_publica(self):
        """Lo guardado se vuelve a validar: una clave con salto de línea o mayúsculas no sale en la lista."""
        with open(self.d.ruta(), "w", encoding="utf-8") as f:
            json.dump({"activo": True, "dominios": {
                "com\n.x.example": {"estado": "aprobado"}, "MAYUS.example": {"estado": "aprobado"},
                "bien.example": {"estado": "aprobado"}}}, f)
        self.assertEqual(self.d.publicada(), "bien.example\n")

    def test_json_viejo_no_cuenta(self):
        """El generador no reescribe el JSON si en su pasada no hay dominios: uno de hace más de
        FRESCO no puede pasar por visto ahora."""
        self.json_punto("p001", [dom("viejo.example")], generado=T0 - self.d.FRESCO - 1)
        self.json_punto("p002", [dom("nuevo.example")], generado=T0 - 60)
        self.d.actualizar(["p001", "p002"], ahora=T0)
        self.assertEqual(sorted(self.d.cargar()["dominios"]), ["nuevo.example"])

    def test_punto_raro_o_json_roto(self):
        """Un pid que no es de formato válido no se lee; un JSON roto no rompe el resto."""
        with open(os.path.join(self.tmp, "panel", "nodos", "p002", "dominios-malos.json"), "w") as f:
            f.write("{roto")
        self.json_punto("p001", [dom("c2.example")])
        self.d.actualizar(["../conf", "p002", "p001"], ahora=T0)
        self.assertEqual(sorted(self.d.cargar()["dominios"]), ["c2.example"])


class Revision(Base):
    def test_propuesto_aprobado_publicado(self):
        """Decisión 1: lo nuevo queda propuesto y no se publica; solo lo aprobado sale en la lista."""
        self.json_punto("p001", [dom("c2.example"), dom("otro.example")])
        self.d.actualizar(["p001"], ahora=T0)
        self.assertEqual(self.estado("c2.example"), "propuesto")
        self.assertEqual(self.d.publicada(), "")
        self.assertEqual(self.d.decidir("c2.example", "aprobar", "ana", ahora=T0), "")
        self.assertEqual(self.d.publicada(), "c2.example\n")
        v = self.d.cargar()["dominios"]["c2.example"]
        self.assertEqual((v["quien"], v["cuando"]), ("ana", T0))

    def test_rechazado_no_vuelve(self):
        """Un rechazado (o un aprobado retirado) sigue rechazado aunque se vuelva a ver."""
        self.json_punto("p001", [dom("a.example"), dom("b.example")])
        self.d.actualizar(["p001"], ahora=T0)
        self.d.decidir("a.example", "rechazar", "ana", ahora=T0)
        self.d.decidir("b.example", "aprobar", "ana", ahora=T0)
        self.d.decidir("b.example", "rechazar", "ana", ahora=T0)     # retirar
        self.json_punto("p001", [dom("a.example"), dom("b.example")], generado=T0 + 300)
        self.d.actualizar(["p001"], ahora=T0 + 300)
        self.assertEqual((self.estado("a.example"), self.estado("b.example")), ("rechazado", "rechazado"))
        self.assertEqual(self.d.publicada(), "")

    def test_decisiones_no_validas(self):
        self.json_punto("p001", [dom("a.example")])
        self.d.actualizar(["p001"], ahora=T0)
        self.assertIn("ya no está", self.d.decidir("nada.example", "aprobar", "ana"))
        self.assertIn("desconocida", self.d.decidir("a.example", "borrar", "ana"))
        self.d.decidir("a.example", "rechazar", "ana")
        self.assertIn("solo se aprueba", self.d.decidir("a.example", "aprobar", "ana"))

    def test_caduca_sin_verse(self):
        """Propuestos y aprobados que no se ven en 7 días salen; los rechazados se recuerdan."""
        self.json_punto("p001", [dom("p.example"), dom("a.example"), dom("r.example")])
        self.d.actualizar(["p001"], ahora=T0)
        self.d.decidir("a.example", "aprobar", "ana")
        self.d.decidir("r.example", "rechazar", "ana")
        self.d.actualizar(["p001"], ahora=T0 + self.d.CADUCA - 10)      # JSON viejo: nada visto
        self.assertEqual(len(self.d.cargar()["dominios"]), 3)
        self.d.actualizar(["p001"], ahora=T0 + self.d.CADUCA + 10)
        self.assertEqual(sorted(self.d.cargar()["dominios"]), ["r.example"])

    def test_tope_de_publicados(self):
        self.json_punto("p001", [dom("a.example"), dom("b.example")])
        self.d.actualizar(["p001"], ahora=T0)
        with mock.patch.object(self.d, "TOPE_PUBLICADOS", 1):
            self.assertEqual(self.d.decidir("a.example", "aprobar", "ana"), "")
            self.assertIn("máximo", self.d.decidir("b.example", "aprobar", "ana"))
        self.assertEqual(self.estado("b.example"), "propuesto")

    def test_escritura_fallida_deja_lo_de_antes(self):
        """Si no se puede escribir, el estado de disco no cambia y no quedan temporales."""
        self.json_punto("p001", [dom("a.example")])
        self.d.actualizar(["p001"], ahora=T0)
        antes = open(self.d.ruta(), encoding="utf-8").read()
        with mock.patch("json.dump", side_effect=OSError("disco lleno")):
            with self.assertRaises(OSError):
                self.d.decidir("a.example", "aprobar", "ana")
        self.assertEqual(open(self.d.ruta(), encoding="utf-8").read(), antes)
        conf = os.path.join(self.tmp, "panel", "conf")
        self.assertEqual([n for n in os.listdir(conf) if n.endswith(".tmp")], [])

    @unittest.skipUnless(os.name == "posix", "permisos POSIX")
    def test_archivo_0600(self):
        self.d.poner_activo(True)
        self.assertEqual(os.stat(self.d.ruta()).st_mode & 0o777, 0o600)


class ListaDeAmenazas(Base):
    """Orden del user (2026-12-23): lo que una lista de amenazas ya da por malo se aprueba solo."""

    def lista(self, *dominios, t=T0):
        p = self.d.ruta_conocidos()
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            f.write("\n".join(dominios) + "\n")
        os.utime(p, (t, t))

    def test_aprueba_el_dominio_y_los_que_cuelgan_de_el(self):
        self.lista("malo.example", "c2.otro.example", "ejemplo.example")
        self.json_punto("p001", [dom("malo.example"), dom("cdn.malo.example"), dom("otro.example"),
                                 dom("noejemplo.example")])
        antes = self.d.cargar()
        despues = self.d.actualizar(["p001"], ahora=T0)
        self.assertEqual(self.d.publicada(), "cdn.malo.example\nmalo.example\n")
        self.assertEqual((self.estado("otro.example"), self.estado("noejemplo.example")), ("propuesto",) * 2)
        v = self.d.cargar()["dominios"]["cdn.malo.example"]
        self.assertEqual((v["quien"], v["cuando"], v["lista"]), (self.d.AUTOR_LISTA, T0, "malo.example"))
        self.assertEqual(self.d.aprobados_por_lista(antes, despues), ["cdn.malo.example", "malo.example"])
        self.assertEqual(self.d.aprobados_por_lista(despues, despues), [])

    def test_lo_retirado_por_una_persona_manda(self):
        self.lista("malo.example")
        self.json_punto("p001", [dom("malo.example")])
        self.d.actualizar(["p001"], ahora=T0)
        self.assertEqual(self.d.decidir("malo.example", "rechazar", "ana", ahora=T0), "")
        self.d.actualizar(["p001"], ahora=T0 + 300)
        self.assertEqual(self.estado("malo.example"), "rechazado")

    def test_sin_lista_o_vieja_no_aprueba(self):
        self.json_punto("p001", [dom("malo.example")])
        self.d.actualizar(["p001"], ahora=T0)
        self.lista("malo.example", t=T0 - self.d.CONOCIDOS_VIGENTE - 1)
        self.d.actualizar(["p001"], ahora=T0)
        self.assertEqual(self.estado("malo.example"), "propuesto")

    def test_respeta_el_tope(self):
        self.lista("a.example", "b.example")
        self.json_punto("p001", [dom("a.example"), dom("b.example")])
        with mock.patch.object(self.d, "TOPE_PUBLICADOS", 1):
            self.d.actualizar(["p001"], ahora=T0)
        self.assertEqual((self.estado("a.example"), self.estado("b.example")), ("aprobado", "propuesto"))

    def bajar(self, cuerpo, ahora, largo=None):
        class Respuesta(io.BytesIO):
            headers = {"Content-Length": str(len(cuerpo) if largo is None else largo)}
        abrir = mock.Mock(side_effect=lambda pet, timeout: Respuesta(cuerpo))
        with mock.patch("sys.stderr", io.StringIO()):
            return self.d.bajar_conocidos(ahora=ahora, abrir=abrir), abrir.call_count

    def test_descarga(self):
        bueno = b"# cabecera\n" + b"".join(b"d%d.example\n" % i for i in range(5)) + b"no valido!\n"
        with mock.patch.object(self.d, "CONOCIDOS_MIN", 5):
            self.assertEqual(self.bajar(bueno, T0), (True, 1))
            with open(self.d.ruta_conocidos(), encoding="utf-8") as f:
                self.assertEqual(f.read().split(), ["d%d.example" % i for i in range(5)])
            self.assertEqual(self.bajar(bueno, T0 + 60), (False, 0))              # aún vigente: ni pregunta
            tarde = T0 + self.d.CONOCIDOS_CADA + 1
            self.assertEqual(self.bajar(b"d1.example\n", tarde), (False, 1))      # corta: se queda la de antes
            self.assertEqual(self.bajar(bueno, tarde + 60), (False, 0))           # no insiste antes de 1 h
            tarde += self.d.CONOCIDOS_REINTENTO + 1
            self.assertEqual(self.bajar(bueno, tarde, largo=len(bueno) + 9), (False, 1))   # cortada
        with open(self.d.ruta_conocidos(), encoding="utf-8") as f:
            self.assertEqual(len(f.read().split()), 5)
        carpeta = os.path.dirname(self.d.ruta_conocidos())
        self.assertEqual([n for n in os.listdir(carpeta) if n.endswith(".tmp")], [])


class DecidirVarios(Base):
    def test_uno_que_falla_no_frena_a_los_demas(self):
        self.json_punto("p001", [dom("a.example"), dom("b.example"), dom("c.example")])
        self.d.actualizar(["p001"], ahora=T0)
        hechos, fallos = self.d.decidir_varios(["a.example", "nada.example", "B.example.", "a.example"],
                                               "aprobar", "ana", ahora=T0)
        self.assertEqual(hechos, ["a.example", "b.example"])
        self.assertEqual(list(fallos), ["nada.example"])
        self.assertEqual(self.d.publicada(), "a.example\nb.example\n")
        hechos, fallos = self.d.decidir_varios(["a.example", "c.example"], "rechazar", "ana")
        self.assertEqual((hechos, fallos), (["a.example", "c.example"], {}))
        self.assertEqual(self.d.publicada(), "b.example\n")

    def test_accion_desconocida_no_escribe(self):
        hechos, fallos = self.d.decidir_varios(["a.example", "b.example"], "borrar", "ana")
        self.assertEqual((hechos, sorted(fallos)), ([], ["a.example", "b.example"]))
        self.assertFalse(os.path.exists(self.d.ruta()))


@unittest.skipUnless(HAY_CRYPTO, "sin el módulo cryptography")
class Token(Base):
    def test_token_valido_y_regenerado(self):
        t1 = self.d.token_nuevo()
        self.assertGreaterEqual(len(t1), 40)
        self.assertTrue(self.d.token_ok(t1))
        self.assertEqual(self.d.token_actual(), t1)
        crudo = open(self.d.ruta(), encoding="utf-8").read()
        self.assertNotIn(t1, crudo)                                   # en disco: hash y cifrado
        t2 = self.d.token_nuevo()
        self.assertFalse(self.d.token_ok(t1))                         # el viejo deja de valer
        self.assertTrue(self.d.token_ok(t2))

    def test_token_malo(self):
        self.assertFalse(self.d.token_ok("x"))                        # sin token configurado
        self.d.token_nuevo()
        for malo in ("", None, "x", "a" * 500, 123):
            self.assertFalse(self.d.token_ok(malo))

    def test_sin_clave_maestra_no_se_guarda_en_claro(self):
        os.environ["IDS_MASTER_KEY"] = os.path.join(self.tmp, "no-existe")
        import secretos
        importlib.reload(secretos)
        self.d = importlib.reload(self.d)
        with self.assertRaises(secretos.SecretoNoDisponible):
            self.d.token_nuevo()
        self.assertFalse(os.path.exists(self.d.ruta()))


if __name__ == "__main__":
    unittest.main()
