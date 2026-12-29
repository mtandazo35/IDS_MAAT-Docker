"""Código fuente correspondiente de cada versión (issue #24), con un archivo de Debian falso: sin red."""
import hashlib
import importlib.util
import io
import json
import re
import shutil
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("fuentes_gpl", REPO / "scripts" / "fuentes_gpl.py")
F = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(F)

STATUS = """Package: programa
Status: install ok installed
Architecture: amd64
Version: 1:2.0-1+b1
Source: programa-src (1:2.0-1)
Description: ejemplo
 Package: esto-no-es-un-campo
Static-Built-Using: rust-pieza (= 0.1-1), rustc (= 1.85-1)

Package: borrado
Status: deinstall ok config-files
Version: 9

Package: libcosa
Status: install ok installed
Architecture: amd64
Version: 3.1-2
"""


class Archivo:
    """snapshot.debian.org de mentira: un .dsc y un .orig por paquete fuente."""

    def __init__(self, *paquetes):
        self.por_sha, self.indice, self.pedidas = {}, {}, []
        for nombre, version in paquetes:
            corta = version.split(":")[-1]
            orig = ("código de %s %s" % (nombre, version)).encode()
            n_orig = "%s_%s.orig.tar.xz" % (nombre, corta)
            dsc = ("Format: 3.0\nChecksums-Sha256:\n %s %d %s\nFiles:\n x 1 %s\n" % (
                hashlib.sha256(orig).hexdigest(), len(orig), n_orig, n_orig)).encode()
            info = {}
            for n, b in ((n_orig, orig), ("%s_%s.dsc" % (nombre, corta), dsc)):
                sha = hashlib.sha1(b).hexdigest()
                self.por_sha[sha] = b
                info[sha] = [{"name": n, "size": len(b)}]
            self.indice[(nombre, version)] = info

    def __call__(self, req, timeout=None):
        url = req.full_url
        self.pedidas.append(url)
        m = re.search(r"/mr/package/([^/]+)/([^/]+)/srcfiles", url)
        if m:
            clave = (m.group(1), m.group(2).replace("%3A", ":").replace("%2B", "+"))
            if clave in self.indice:
                return io.BytesIO(json.dumps({"fileinfo": self.indice[clave]}).encode())
        m = re.search(r"/file/([0-9a-f]{40})$", url)
        if m and m.group(1) in self.por_sha:
            return io.BytesIO(self.por_sha[m.group(1)])
        raise urllib.error.HTTPError(url, 404, "no", {}, None)


class Fuentes(unittest.TestCase):
    PAQUETES = (("programa-src", "1:2.0-1"), ("rust-pieza", "0.1-1"), ("libcosa", "3.1-2"))

    def setUp(self):
        self.d = Path(tempfile.mkdtemp(prefix="fuentes-"))
        self.addCleanup(shutil.rmtree, self.d, True)
        p = mock.patch.object(F, "ESPERA_S", 0)
        p.start()
        self.addCleanup(p.stop)
        self.imagenes = []
        for i, nombre in enumerate(F.IMAGENES):
            c = self.d / nombre
            for paquete in ("programa", "libcosa"):
                (c / "doc" / paquete).mkdir(parents=True)
                (c / "doc" / paquete / "copyright").write_text("Files: *\nLicense: GPL-2\n texto\n", encoding="utf-8")
            (c / "status").write_text(STATUS, encoding="utf-8")
            self.imagenes.append((nombre, "ghcr.io/ejemplo/ids-maat-%s@sha256:%064d" % (nombre, i), str(c)))
        self.salida = self.d / "salida"

    def preparar(self, abrir=None, **k):
        return F.preparar("1.2.3", self.salida, self.imagenes, abrir=abrir or Archivo(*self.PAQUETES), **k)

    def test_lee_dpkg(self):
        ps = F.paquetes(STATUS)
        self.assertEqual([p["paquete"] for p in ps], ["libcosa", "programa"])
        self.assertEqual((ps[0]["fuente"], ps[0]["version_fuente"]), ("libcosa", "3.1-2"))
        self.assertEqual((ps[1]["fuente"], ps[1]["version_fuente"]), ("programa-src", "1:2.0-1"))   # no la +b1
        self.assertEqual(ps[1]["incluye"], ["rust-pieza=0.1-1", "rustc=1.85-1"])
        with self.assertRaises(F.Fallo):
            F.paquetes("")

    def test_completo_y_reproducible(self):
        d = self.preparar()
        self.assertEqual(F.problemas(self.salida), [])
        self.assertEqual({(f["fuente"], f["version"]) for f in d["fuentes"]}, set(self.PAQUETES))
        self.assertEqual(list(d["sin_fuente"]), ["rustc"])
        self.assertEqual(d["imagenes"]["vpn"]["paquetes"][1]["licencias"], ["GPL-2"])
        antes = d["partes"]
        shutil.rmtree(self.salida)
        self.assertEqual(self.preparar()["partes"], antes)

    def test_se_parte_en_varios_tar(self):
        d = self.preparar(parte_max=1)
        self.assertEqual(len(d["partes"]), 3)
        self.assertEqual(F.problemas(self.salida), [])

    def test_fuente_ausente_para_todo(self):
        with self.assertRaises(F.Fallo):
            self.preparar(Archivo(*self.PAQUETES[:2]))
        self.assertFalse((self.salida / "fuentes.json").exists())

    def test_descarga_corrupta(self):
        a = Archivo(*self.PAQUETES)
        a.por_sha = {k: v + b"x" for k, v in a.por_sha.items()}
        with self.assertRaises(F.Fallo):
            self.preparar(a)

    def test_dsc_que_no_cuadra(self):
        a = Archivo(*self.PAQUETES)
        info = a.indice[("libcosa", "3.1-2")]
        viejo = next(k for k, v in info.items() if v[0]["name"].endswith(".orig.tar.xz"))
        otro = b"otro contenido"
        sha = hashlib.sha1(otro).hexdigest()
        info[sha] = info.pop(viejo)
        a.por_sha[sha] = otro
        with self.assertRaisesRegex(F.Fallo, "no coincide con el .dsc"):
            self.preparar(a)

    def test_reintenta_un_corte(self):
        a, cortes = Archivo(*self.PAQUETES), []

        def abrir(req, timeout=None):
            if len(cortes) < 3:
                cortes.append(1)
                raise urllib.error.URLError("corte")
            return a(req)
        self.preparar(abrir)
        self.assertEqual(F.problemas(self.salida), [])

    def _cambiar(self, f):
        ruta = self.salida / "fuentes.json"
        d = json.loads(ruta.read_text(encoding="utf-8"))
        f(d)
        ruta.write_text(json.dumps(d), encoding="utf-8")
        return "\n".join(F.problemas(self.salida))

    def test_control_negativo(self):
        self.preparar()
        original = (self.salida / "fuentes.json").read_text(encoding="utf-8")
        for cambio, texto in (
                (lambda d: d["imagenes"]["vpn"]["paquetes"][0].update(licencias=[]), "vpn/libcosa: licencia desconocida"),
                (lambda d: d["imagenes"].pop("dns"), "dns: sin inventario"),
                (lambda d: d["fuentes"].pop(0), "falta la fuente"),
                (lambda d: d.update(partes=[]), "no hay ningún archivo de fuentes"),
                (lambda d: d.pop("fuentes"), "no se puede usar")):
            self.assertIn(texto, self._cambiar(cambio))
            (self.salida / "fuentes.json").write_text(original, encoding="utf-8")
        tar = next(self.salida.glob("*.tar"))
        tar.write_bytes(tar.read_bytes() + b"x")
        self.assertIn("falta o está alterado", "\n".join(F.problemas(self.salida)))

    def test_tienen_que_ser_las_imagenes_de_la_release(self):
        self.preparar()
        r = self.d / "release.json"
        datos = {"version": "1.2.3", "imagenes": {n: ref for n, ref, _c in self.imagenes}}
        r.write_text(json.dumps(datos), encoding="utf-8")
        self.assertEqual(F.problemas(self.salida, release=r), [])
        datos["imagenes"]["vpn"] = datos["imagenes"]["vpn"][:-1] + "9"
        r.write_text(json.dumps(dict(datos, version="1.2.4")), encoding="utf-8")
        self.assertEqual(len(F.problemas(self.salida, release=r)), 2)

    def test_referencia_sin_digest(self):
        n, _r, c = self.imagenes[0]
        for ref in ("ghcr.io/ejemplo/ids-maat-%s:1.2.3" % n, self.imagenes[1][1]):
            with self.assertRaises(F.Fallo):
                F.inventariar([(n, ref, c)])


class Flujos(unittest.TestCase):
    def test_la_release_comercial_espera_a_las_fuentes(self):
        wf = REPO / ".github" / "workflows"
        r, f = ((wf / n).read_text(encoding="utf-8") for n in ("release.yml", "fuentes.yml"))
        self.assertIn("uses: ./.github/workflows/fuentes.yml", r)
        self.assertIn('if [ "$EDICION" = comercial ]; then borrador=(--draft); fi', r)
        self.assertRegex(r, r"publicar-comercial:\n    needs: fuentes\n    if: vars\.IDS_EDICION == 'comercial'")
        self.assertLess(f.index("fuentes_gpl.py comprobar"), f.index("gh release upload"))


if __name__ == "__main__":
    unittest.main()
