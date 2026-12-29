"""CI y release: scripts de apoyo ejecutados de verdad (release.json, render de .nft, build.sh y la lista
de lint) y reglas de los workflows (acciones por SHA, matriz vpn/suricata, cosign coherente con
install.sh)."""

import hashlib
import importlib.util
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
WF = REPO / ".github" / "workflows"
SCRIPTS = REPO / ".github" / "scripts"


def cargar(nombre):
    spec = importlib.util.spec_from_file_location("ci_" + nombre, SCRIPTS / (nombre + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def bash():
    for c in ("bash",):
        p = shutil.which(c)
        if p and "system32" not in p.lower():
            return p
    return None


class ReleaseJson(unittest.TestCase):
    def setUp(self):
        self.mod = cargar("release_json")
        self.d = Path(tempfile.mkdtemp(prefix="rel-"))
        self.tar = self.d / "ids-maat-host-0.1.0.tar.gz"
        self.tar.write_bytes(b"contenido del tar")

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    VPN = "ghcr.io/mtandazo35/ids-maat-vpn@sha256:" + "1" * 64
    SUR = "ghcr.io/mtandazo35/ids-maat-suricata@sha256:" + "2" * 64
    PANEL = "ghcr.io/mtandazo35/ids-maat-panel@sha256:" + "3" * 64
    DNS = "ghcr.io/mtandazo35/ids-maat-dns@sha256:" + "4" * 64
    WEB = "ghcr.io/mtandazo35/ids-maat-web@sha256:" + "5" * 64

    def test_web_opcional_y_validada(self):
        args = ("0.1.0", self.VPN, self.SUR, self.PANEL, self.DNS, self.tar)
        self.assertNotIn("web", self.mod.construir(*args)["imagenes"])
        self.assertEqual(self.mod.construir(*args, web=self.WEB)["imagenes"]["web"], self.WEB)
        with self.assertRaises(ValueError):
            self.mod.construir(*args, web="web:latest")

    def test_formato_del_contrato_con_panel(self):
        d = self.mod.construir("0.1.0", self.VPN, self.SUR, self.PANEL, self.DNS, self.tar)
        self.assertEqual(d, {"v": 1, "version": "0.1.0",
                             "imagenes": {"vpn": self.VPN, "suricata": self.SUR, "panel": self.PANEL, "dns": self.DNS},
                             "host_tar": {"nombre": "ids-maat-host-0.1.0.tar.gz",
                                          "sha256": hashlib.sha256(b"contenido del tar").hexdigest()},
                             "min_orq": "0.1.0", "migraciones": []})

    def test_version_exacta_de_suricata(self):
        d = self.mod.construir("0.1.0", self.VPN, self.SUR, self.PANEL, self.DNS, self.tar, suricata_version="7.0.10")
        self.assertEqual(d["suricata_version"], "7.0.10")
        import io
        import contextlib
        import json
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = self.mod.main(["--version", "0.1.0", "--vpn", self.VPN, "--suricata", self.SUR, "--panel", self.PANEL,
                                "--dns", self.DNS, "--tar", str(self.tar), "--suricata-version", "7.0.10"])
        self.assertEqual(rc, 0)
        d = json.loads(out.getvalue())
        self.assertEqual(d["suricata_version"], "7.0.10")
        self.assertEqual(d["imagenes"]["panel"], self.PANEL)
        for mala in ("7.0", "", "7.0.10\n", "7.0.x"):
            with self.assertRaises(ValueError, msg=repr(mala)):
                self.mod.construir("0.1.0", self.VPN, self.SUR, self.PANEL, self.DNS, self.tar, suricata_version=mala)

    def test_sin_panel_no_hay_release(self):
        import io
        import contextlib
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.mod.main(["--version", "0.1.0", "--vpn", self.VPN, "--suricata", self.SUR,
                           "--dns", self.DNS, "--tar", str(self.tar)])

    def test_sin_dns_no_hay_release(self):
        import io
        import contextlib
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.mod.main(["--version", "0.1.0", "--vpn", self.VPN, "--suricata", self.SUR,
                           "--panel", self.PANEL, "--tar", str(self.tar)])

    def test_rechaza_referencias_malas(self):
        buena, sur, panel = self.VPN, self.SUR, self.PANEL
        for vpn, s, pn, ver in ((buena.replace("vpn@", "suricata@"), sur, panel, "0.1.0"),
                                ("ghcr.io/otro/ids-maat-vpn@sha256:" + "1" * 64, sur, panel, "0.1.0"),
                                ("ghcr.io/mtandazo35/ids-maat-vpn:latest", sur, panel, "0.1.0"),
                                (buena, sur, panel, "v0.1.0"),
                                (buena, sur, "ghcr.io/mtandazo35/ids-maat-panel:0.1.0", "0.1.0"),
                                (buena, sur, panel.replace("panel@", "vpn@"), "0.1.0"),
                                (buena, sur, "", "0.1.0")):
            with self.assertRaises(ValueError, msg=(vpn, s, pn, ver)):
                self.mod.construir(ver, vpn, s, pn, self.DNS, self.tar)
        with self.assertRaises(ValueError):
            self.mod.construir("0.1.0", buena, sur, panel, panel, self.tar)


class GhcrPublico(unittest.TestCase):
    """ghcr_publico.py con un registro falso: anónimo obtiene token; el manifiesto da 200 si el
    paquete es público y 401/403 si es privado."""

    def setUp(self):
        self.mod = cargar("ghcr_publico")
        self.publicos = {"vpn", "suricata"}
        self.pedidas = []

    def abrir(self, req, timeout=None):
        import io
        import json
        import urllib.error
        url = req.full_url
        self.pedidas.append((req.get_method(), url, dict(req.header_items())))
        if "/token?" in url:
            cuerpo = io.BytesIO(json.dumps({"token": "anonimo"}).encode())
            cuerpo.status = 200
            return cuerpo
        nombre = re.search(r"/ids-maat-([a-z]+)/manifests/", url).group(1)
        if nombre in self.publicos:
            r = io.BytesIO(b"")
            r.status = 200
            return r
        raise urllib.error.HTTPError(url, 401, "unauthorized", {}, None)

    def correr(self, *args):
        import io
        out = io.StringIO()
        self.resumen = Path(tempfile.mkdtemp(prefix="ghcr-")) / "resumen.md"
        antes = os.environ.get("GITHUB_STEP_SUMMARY")
        os.environ["GITHUB_STEP_SUMMARY"] = str(self.resumen)
        try:
            rc = self.mod.main(list(args), abrir=self.abrir, salida=out)
        finally:
            if antes is None:
                os.environ.pop("GITHUB_STEP_SUMMARY", None)
            else:
                os.environ["GITHUB_STEP_SUMMARY"] = antes
        return rc, out.getvalue()

    def test_privado_avisa_con_el_enlace_y_falla_en_estricto(self):
        rc, out = self.correr("--estricto", "0.2.0", "panel", "vpn", "suricata")
        self.assertEqual(rc, 1)
        self.assertIn("::warning title=GHCR privado::ids-maat-panel es privado", out)
        self.assertIn("https://github.com/users/mtandazo35/packages/container/ids-maat-panel/settings", out)
        self.assertIn("ids-maat-vpn:0.2.0 es público", out)
        self.assertNotIn("ids-maat-vpn es privado", out)
        self.assertIn("ids-maat-panel", self.resumen.read_text(encoding="utf-8"))
        # sin credenciales: solo el token anónimo y el manifiesto por etiqueta
        for metodo, url, cab in self.pedidas:
            self.assertTrue(url.startswith("https://ghcr.io/"), url)
            if "/manifests/" in url:
                self.assertEqual(metodo, "HEAD")
                self.assertEqual(cab.get("Authorization"), "Bearer anonimo")
                self.assertTrue(url.endswith("/manifests/0.2.0"), url)

    def test_todo_publico(self):
        self.publicos = {"panel", "vpn", "suricata"}
        rc, out = self.correr("--estricto", "0.2.0", "panel", "vpn", "suricata")
        self.assertEqual(rc, 0)
        self.assertNotIn("::warning", out)
        self.assertFalse(self.resumen.exists())

    def test_sin_estricto_solo_avisa(self):
        rc, out = self.correr("0.2.0", "panel")
        self.assertEqual(rc, 0)
        self.assertIn("::warning", out)


class RenderNft(unittest.TestCase):
    def test_renderiza(self):
        d = Path(tempfile.mkdtemp(prefix="nft-"))
        try:
            antes = os.environ.get("IDS_RAIZ")
            import io
            import contextlib
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(cargar("render_nft").main([str(d)]), 0)
            self.assertIn("ids_host-vacio.nft", out.getvalue())
            self.assertEqual(os.environ.get("IDS_RAIZ"), antes)
            vacio = (d / "ids_host-vacio.nft").read_text(encoding="utf-8")
            puntos = (d / "ids_host-puntos.nft").read_text(encoding="utf-8")
            self.assertIn("set puertos_vpn { type inet_service; }", vacio)
            self.assertIn("elements = { 1194, 1196 }", puntos)
            self.assertIn('comment "origen fijo p003"', puntos)
            self.assertNotRegex(vacio + puntos, r"@@[A-Z_]+@@")
        finally:
            shutil.rmtree(d, ignore_errors=True)


class Lint(unittest.TestCase):
    @unittest.skipUnless(shutil.which("git"), "sin git")
    # lint.py lista con `git ls-files`: en una copia sin repositorio (tar de los ficheros) no hay qué
    # listar y fallaba como error de entorno, tapando los de verdad (QA T-02, 2026-11-14). Así queda
    # como OMITIDA con su motivo; en un clon (como corre la suite en la VPS) se ejecuta.
    @unittest.skipUnless((REPO / ".git").exists(), "sin .git: copia sin repositorio (en un clon sí corre)")
    def test_listas(self):
        mod = cargar("lint")
        import io
        import contextlib
        for tipo, esperados in (("python", ["orquestador/ids_orq.py", ".github/scripts/lint.py"]),
                                ("shell", ["install.sh", "images/build.sh", "tests/run.sh"])):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(mod.main([tipo]), 0)
            lista = out.getvalue().split()
            for e in esperados:
                self.assertIn(e, lista)
        self.assertEqual(mod.main(["otro"]), 2)


@unittest.skipUnless(bash(), "sin bash")
class BuildSh(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp(prefix="build-"))
        self.reg = self.d / "args"
        falso = self.d / "docker"
        falso.write_text('#!/bin/sh\nfor a in "$@"; do echo "$a"; done > "%s"\n' % self.reg.as_posix(),
                         encoding="utf-8", newline="\n")
        falso.chmod(0o755)
        self.docker = falso.as_posix()

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def correr(self, *args):
        env = dict(os.environ, DOCKER=self.docker)
        env.pop("VERSION", None)
        return subprocess.run([bash(), "images/build.sh"] + list(args), cwd=REPO, env=env, capture_output=True,
                              text=True)

    @unittest.skipUnless((REPO / "images" / "vpn" / "Dockerfile").exists(), "falta images/vpn/Dockerfile (A)")
    def test_build_con_base_fijada(self):
        r = self.correr("vpn", "ci")
        self.assertEqual(r.returncode, 0, r.stderr)
        args = self.reg.read_text(encoding="utf-8").split("\n")
        base = (REPO / "images" / "base.env").read_text(encoding="utf-8").strip()
        self.assertRegex(base, r"^BASE_IMAGE=debian:trixie-slim@sha256:[0-9a-f]{64}$")
        self.assertEqual(args[:8], ["build", "--build-arg", base, "--build-arg", "VERSION=dev", "-t",
                                    "ids-maat-vpn:ci", "vpn"])
        r = self.correr("vpn")
        self.assertIn("ids-maat-vpn:dev", self.reg.read_text(encoding="utf-8"))

    @unittest.skipUnless((REPO / "images" / "suricata" / "Dockerfile").exists(), "falta images/suricata/Dockerfile (B)")
    def test_suricata_pasa_la_serie(self):
        r = self.correr("suricata", "ci")
        self.assertEqual(r.returncode, 0, r.stderr)
        args = self.reg.read_text(encoding="utf-8").split("\n")
        serie = re.search(r"^ARG SURICATA_VERSION=(\S+)$",
                          (REPO / "images" / "suricata" / "Dockerfile").read_text(encoding="utf-8"), re.M).group(1)
        self.assertRegex(serie, r"^\d+\.\d+$")
        i = args.index("SURICATA_VERSION=%s" % serie)
        self.assertEqual(args[i - 1], "--build-arg")
        self.assertEqual([x for x in args if x][-3:], ["-t", "ids-maat-suricata:ci", "suricata"])
        self.correr("vpn", "ci")
        self.assertNotIn("SURICATA_VERSION", self.reg.read_text(encoding="utf-8"))

    @unittest.skipUnless((REPO / "images" / "panel" / "Dockerfile").exists(), "falta images/panel/Dockerfile (P)")
    def test_panel_con_base_fijada(self):
        r = self.correr("panel", "ci")
        self.assertEqual(r.returncode, 0, r.stderr)
        args = self.reg.read_text(encoding="utf-8").split("\n")
        base = (REPO / "images" / "base.env").read_text(encoding="utf-8").strip()
        self.assertEqual(args[:8], ["build", "--build-arg", base, "--build-arg", "VERSION=dev", "-t",
                                    "ids-maat-panel:ci", "panel"])
        self.assertNotIn("SURICATA_VERSION", "\n".join(args))

    def test_dns_con_base_fijada(self):
        r = self.correr("dns", "ci")
        self.assertEqual(r.returncode, 0, r.stderr)
        args = self.reg.read_text(encoding="utf-8").split("\n")
        base = (REPO / "images" / "base.env").read_text(encoding="utf-8").strip()
        self.assertEqual(args[:8], ["build", "--build-arg", base, "--build-arg", "VERSION=dev", "-t",
                                    "ids-maat-dns:ci", "dns"])

    @unittest.skipUnless((REPO / "images" / "web" / "Dockerfile").exists(), "falta images/web/Dockerfile")
    def test_web_contexto_raiz(self):
        r = self.correr("web", "ci")
        self.assertEqual(r.returncode, 0, r.stderr)
        args = self.reg.read_text(encoding="utf-8").splitlines()
        self.assertEqual(args[-5:], ["-t", "ids-maat-web:ci", "-f", "web/Dockerfile", ".."])

    def test_argumentos_malos(self):
        self.assertEqual(self.correr("otro").returncode, 2)
        self.assertEqual(self.correr("panel;x").returncode, 2)
        self.assertEqual(self.correr().returncode, 2)
        self.assertEqual(self.correr("vpn", "x;rm").returncode, 2)


class Workflows(unittest.TestCase):
    def leer(self, nombre):
        return (WF / nombre).read_text(encoding="utf-8")

    def test_acciones_fijadas_por_sha(self):
        for nombre in ("ci.yml", "release.yml"):
            for uso in re.findall(r"^\s*-?\s*uses:\s*(\S+)", self.leer(nombre), re.M):
                if uso.startswith("./"):
                    continue
                self.assertRegex(uso, r"^[\w.-]+/[\w.-]+@[0-9a-f]{40}$", "%s: %s" % (nombre, uso))

    def test_dependabot_sube_las_acciones(self):
        """Capacidad nueva (QA T-16, 2026-11-14): las acciones van fijadas por SHA y ci.yml dice que
        Dependabot las sube, pero no había configuración: nadie las subía. Ahora sí, cada semana."""
        txt = (REPO / ".github" / "dependabot.yml").read_text(encoding="utf-8")
        self.assertRegex(txt, r"(?m)^version: 2$")
        self.assertRegex(txt, r"(?m)^\s*-\s*package-ecosystem:\s*github-actions$")
        self.assertRegex(txt, r"(?m)^\s*directory:\s*/$")
        self.assertRegex(txt, r"(?m)^\s*interval:\s*weekly$")
        try:
            import yaml
        except ImportError:
            return                                   # la sintaxis completa, donde haya PyYAML (el CI)
        d = yaml.safe_load(txt)
        self.assertEqual(d["version"], 2)
        self.assertIn("github-actions", [u["package-ecosystem"] for u in d["updates"]])

    def test_ci_solo_lint(self):
        """Decisión del dueño (2026-10-15): las pruebas se corren en la VPS, no en GitHub. El CI
        solo hace lint (~30 s) y release.yml lo exige en verde para el commit etiquetado. La
        separación del panel (F1-F3) añadió sus pruebas, el frontend y las imágenes panel+web, pero
        la suite completa sigue sin correr en GitHub. tzsp-go (v0.1.23): el tzsp-decap en Go, igual
        que el de Python y medido con sockets de verdad."""
        ci = self.leer("ci.yml")
        self.assertEqual(re.findall(r"(?m)^  ([\w-]+):\n", ci.split("\njobs:\n", 1)[1]),
                         ["lint", "tzsp-go", "pruebas-separacion", "frontend", "capturas", "dns-memoria",
                          "imagenes-panel-web"])
        # 2026-12-26: CI más rápido. Capturas claro/oscuro en paralelo, pruebas en 4 procesos, el banco
        # del TZSP solo si cambia y un push nuevo a una rama cancela el CI anterior (en main no)
        self.assertIn("tema: [claro, oscuro]", ci)
        self.assertIn("name: capturas-${{ matrix.tema }}", ci)
        self.assertIn("if: steps.cambios.outputs.banco == 'si'", ci)
        self.assertIn("cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}", ci)
        # v22: dns-memoria mide la memoria de Unbound y el tiempo de recarga con la zona real
        self.assertIn("auth_zone_reload rpz-ids.local", ci)
        self.assertNotIn("bash tests/run.sh", ci)          # ningún paso corre la suite
        self.assertNotIn("windows-latest", ci)
        for paso in ("pyflakes", "shellcheck", "test_ci_eol.py", "test_f3_ci.YamlReal", "nft -c"):
            self.assertIn(paso, ci)

    def test_release(self):
        rel = self.leer("release.yml")
        self.assertRegex(rel, r'tags: \["v\*"\]')
        matriz = re.search(r"(?m)^\s+img: \[([^\]]*)\]$", rel).group(1)
        self.assertEqual([x.strip() for x in matriz.split(",")], ["panel", "vpn", "suricata", "dns", "web"])
        # no repite el CI: exige que ci.yml esté en verde para el commit etiquetado
        self.assertNotIn("uses: ./.github/workflows/ci.yml", rel)
        self.assertIn("actions/workflows/ci.yml/runs?head_sha=${GITHUB_SHA}&status=success", rel)
        self.assertIn("needs: ci-verde", rel.split("\n  imagen:\n", 1)[1])
        self.assertIn("id-token: write", rel)
        self.assertIn("sign-blob --yes --bundle release.json.bundle release.json", rel)
        self.assertIn("git archive --format=tar.gz", rel)

    def test_release_publica_la_version_exacta_de_suricata(self):
        rel = self.leer("release.yml")
        # imagen: la etiqueta lleva la serie del ARG del Dockerfile, solo en la imagen suricata
        self.assertIn("sed -n 's/^ARG SURICATA_VERSION=//p' images/suricata/Dockerfile", rel)
        self.assertIn("matrix.img == 'suricata' && format('SURICATA_VERSION={0}', "
                      "steps.base.outputs.suricata_serie)", rel)
        # release: la versión exacta sale de la imagen publicada y va a release.json
        self.assertRegex(rel, r'--entrypoint cat "\$ref_suricata" \\\n\s+/usr/share/ids-maat/suricata-version')
        self.assertIn('--suricata-version "$suricata_version"', rel)

    def test_cada_imagen_de_la_matriz_llega_a_release_json_e_install(self):
        """Lo que publica la matriz es lo que release.json lleva por digest, lo que verifica la
        visibilidad, lo que install.sh valida en release.json y lo que build.sh acepta."""
        rel = self.leer("release.yml")
        inst = (REPO / "install.sh").read_text(encoding="utf-8")
        build = (REPO / "images" / "build.sh").read_text(encoding="utf-8")
        matriz = [x.strip() for x in re.search(r"(?m)^\s+img: \[([^\]]*)\]$", rel).group(1).split(",")]
        visib = re.search(r"ghcr_publico\.py --estricto \S+ (.+)$", rel, re.M).group(1).split()
        self.assertEqual(sorted(visib), sorted(matriz))
        self.assertIn("needs: release", rel.split("visibilidad:")[1])
        exigidas = re.search(r'for parte in \(([^)]*)\):\n\s+ref = d\["imagenes"\]\[parte\]', inst).group(1)
        for img in matriz:
            self.assertIn('ref_%s="ghcr.io/mtandazo35/ids-maat-%s@$(digest %s)"' % (img, img, img), rel)
            self.assertIn('--%s "$ref_%s"' % (img, img), rel)
            if img in ("dns", "web"):
                self.assertIn('if "%s" in d["imagenes"]:' % img, inst)
                self.assertIn('ids-maat-%s@sha256:' % img, inst)
            else:
                self.assertIn('"%s"' % img, exigidas)
            self.assertIn(img, re.search(r"^  ([a-z|]+)\) ;;$", build, re.M).group(1).split("|"))

    def test_cosign_igual_que_install(self):
        rel = self.leer("release.yml")
        inst = (REPO / "install.sh").read_text(encoding="utf-8")
        for var in ("COSIGN_VERSION", "COSIGN_SHA256"):
            v_rel = re.search(r"%s: (\S+)" % var, rel).group(1)
            v_inst = re.search(r"^%s=(\S+)$" % var, inst, re.M).group(1)
            self.assertEqual(v_rel, v_inst, var)
            for otro, patron in ((self.leer("promover.yml"), r"%s: (\S+)"),
                                 ((REPO / "orquestador/ids-actualizar.sh").read_text(encoding="utf-8"), r"(?m)^%s=(\S+)")):
                self.assertEqual(re.search(patron % var, otro).group(1), v_rel, var)

    def test_una_version_nace_a_prueba_y_solo_promover_la_aprueba(self):
        """Issue #34: el canal estable no recibe una versión hasta que una persona la aprueba."""
        self.assertIn("--verify-tag --prerelease", self.leer("release.yml"))
        self.assertNotIn("--prerelease=false", self.leer("release.yml"))
        prom = self.leer("promover.yml")
        self.assertIn("workflow_dispatch", prom)
        self.assertNotIn("push:", prom)
        self.assertLess(prom.index("verify-blob"), prom.index("--prerelease=false"))


if __name__ == "__main__":
    unittest.main()
