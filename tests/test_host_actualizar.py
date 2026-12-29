"""orquestador/ids-actualizar.sh (botón «Actualizar» del panel, ACTUALIZACIONES.md §4).

Se ejecuta el script REAL con IDS_RAIZ en un directorio temporal, un repositorio git local que
hace de GitHub (con ids_orq.py, plantillas, unidades y build.sh de verdad) y docker, systemctl e
ids-orq falsos que apuntan lo que se les pide. Comprueba:
- el camino bueno: imagen main-<sha7>, orquestador del commit instalado, imagenes.json con el commit,
  ids-orq reiniciado, panel recreado, respaldo sin la clave maestra y avance «ok»;
- la vuelta atrás si el panel nuevo no queda sano;
- que un commit que no es de main no se instala;
- el modo --pedido (el de la unidad): lee el pedido de ids-orq, lo borra y firma el avance con su op_id.

Tipo «capacidad nueva». Necesita Linux con bash, git, flock, tar y python3 (se corre en la VPS).
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "orquestador" / "ids-actualizar.sh"
LINUX = sys.platform.startswith("linux")
HERRAMIENTAS = all(shutil.which(h) for h in ("bash", "git", "flock", "tar", "python3"))
OP = "11111111-2222-4333-8444-555555555555"
IMG_PANEL_REL = "ghcr.io/mtandazo35/ids-maat-panel@sha256:" + "e" * 64

FALSO_DOCKER = """#!/bin/bash
echo "docker $*" >> "$LLAMADAS"
if [ "$1 $2" = "image inspect" ] && [ "$3" = "${IMAGEN_AUSENTE:-}" ]; then exit 1; fi
if [ "$1 $2 $3" = "image ls ids-maat-panel" ]; then printf 'ids-maat-panel:main-aaaaaaa\\nids-maat-panel:%s\\n' "$ETIQUETA_ACTUAL"; fi
exit 0
"""
FALSO_SYSTEMCTL = """#!/bin/bash
echo "systemctl $*" >> "$LLAMADAS"
exit 0
"""
# «panel aplicar» falla las veces que diga el fichero $FALLOS_PANEL (y luego va bien)
FALSO_ORQ = """#!/bin/bash
echo "ids-orq $*" >> "$LLAMADAS"
if [ "$1 $2" = "panel aplicar" ] && [ -s "$FALLOS_PANEL" ]; then
  n=$(cat "$FALLOS_PANEL"); [ "$n" -gt 0 ] && { echo $((n - 1)) > "$FALLOS_PANEL"; exit 1; }
fi
if [ "$1 $2" = "dns reconciliar" ] && [ "${FALLA_DNS:-0}" = 1 ]; then echo "FALLO no se pudo recrear"; exit 1; fi
exit 0
"""

# La API de GitHub (ejecuciones del CI) simulada: CI_FALSO = "<status>/<conclusion>", «vacio» (sin
# ejecuciones) o «error» (sin red). Por defecto en verde (QA T-03: «Actualizar» exige el CI en verde).
FALSO_CURL = """#!/bin/bash
echo "curl $*" >> "$LLAMADAS"
url="${@: -1}"; destino=""
while [ $# -gt 1 ]; do [ "$1" = -o ] && destino="$2"; shift; done
case "$url" in
  */releases/tags/*) [ -f "$VERSIONES/${url##*/}/api.json" ] || exit 22; cat "$VERSIONES/${url##*/}/api.json"; exit 0 ;;
  https://descargas.test/*) cp "$VERSIONES/${url#https://descargas.test/}" "$destino" || exit 22; exit 0 ;;
esac
case "${CI_FALSO:-completed/success}" in
  error) exit 22 ;;
  vacio) echo '{"workflow_runs": []}' ;;
  rama-verde) echo '{"workflow_runs": [{"path": ".github/workflows/ci.yml", "status": "completed", "conclusion": "success", "run_number": 1}, {"path": ".github/workflows/ci.yml", "status": "in_progress", "conclusion": null, "run_number": 2}]}' ;;
  *) printf '{"workflow_runs": [{"path": ".github/workflows/ci.yml", "status": "%s", "conclusion": "%s", "run_number": 1}]}\\n' "${CI_FALSO%%/*}" "${CI_FALSO#*/}" ;;
esac
"""


# cosign: falla para lo que diga $FIRMA_MALA (un trozo del argumento)
FALSO_COSIGN = """#!/bin/bash
echo "cosign $*" >> "$LLAMADAS"
[ -n "${FIRMA_MALA:-}" ] && [[ "$*" == *"$FIRMA_MALA"* ]] && exit 1
exit 0
"""


def git(cwd, *args):
    return subprocess.run(["git", "-c", "user.name=Prueba", "-c", "user.email=prueba@example.invalid",
                           "-c", "init.defaultBranch=main", *args], cwd=cwd, check=True,
                          capture_output=True, text=True).stdout.strip()


@unittest.skipUnless(LINUX and HERRAMIENTAS, "Linux con bash, git, flock, tar y python3")
class Actualizador(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp(prefix="ids-act-"))
        self.addCleanup(shutil.rmtree, self.d, True)
        self.R = self.d / "raiz"
        self.repo = self.d / "repo"
        self.falsos = self.d / "bin"
        self.llamadas = self.d / "llamadas.txt"
        self.fallos_panel = self.d / "fallos_panel"
        self.llamadas.write_text("", encoding="utf-8")
        self._repo()
        self._raiz()
        self.falsos.mkdir()
        for nombre, txt in (("docker", FALSO_DOCKER), ("systemctl", FALSO_SYSTEMCTL), ("ids-orq", FALSO_ORQ),
                            ("curl", FALSO_CURL), ("cosign", FALSO_COSIGN)):
            p = self.falsos / nombre
            p.write_text(txt, encoding="utf-8", newline="\n")
            p.chmod(0o755)

    def _repo(self):
        r = self.repo
        for rel in ("orquestador/ids_orq.py", "orquestador/ids-actualizar.sh", "images/build.sh",
                    "images/base.env", "host/logrotate/ids-maat.conf"):
            (r / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(REPO / rel, r / rel)
        for sub in ("orquestador/plantillas", "host/systemd"):
            shutil.copytree(REPO / sub, r / sub)
        for img in ("panel", "dns", "web"):   # dns (2026-12-22) y web (separación F1) los exige «validar»
            (r / "images" / img).mkdir(parents=True)
            (r / "images" / img / "Dockerfile").write_text("FROM scratch\n", encoding="utf-8")
        git(self.d, "init", "-q", str(r))
        git(r, "add", "-A")
        git(r, "commit", "-q", "-m", "Lo instalado")
        self.c1 = git(r, "rev-parse", "HEAD")
        with open(r / "orquestador" / "ids_orq.py", "a", encoding="utf-8", newline="\n") as f:
            f.write("# version nueva del orquestador\n")
        git(r, "commit", "-q", "-am", "Orquestador nuevo")
        self.c2 = git(r, "rev-parse", "HEAD")
        git(r, "checkout", "-q", "-b", "otra")
        (r / "README.md").write_text("rama\n", encoding="utf-8")
        git(r, "add", "-A")
        git(r, "commit", "-q", "-m", "Fuera de main")
        self.c_rama = git(r, "rev-parse", "HEAD")
        git(r, "checkout", "-q", "main")

    def _raiz(self):
        R = self.R
        etc = R / "etc" / "ids-maat"
        etc.mkdir(parents=True)
        self.imagenes = {"v": 1, "version": "0.1.3", "dev": False,
                         "imagenes": {"vpn": "ghcr.io/mtandazo35/ids-maat-vpn@sha256:" + "a" * 64,
                                      "suricata": "ghcr.io/mtandazo35/ids-maat-suricata@sha256:" + "b" * 64,
                                      "panel": IMG_PANEL_REL}}
        (etc / "imagenes.json").write_text(json.dumps(self.imagenes), encoding="utf-8")
        (etc / "master.key").write_text("0" * 64 + "\n", encoding="utf-8")
        (etc / "logrotate.conf").write_text("# viejo\n", encoding="utf-8")
        (etc / "ids.conf").write_text("VERSION=0.1.3\nCANAL=pruebas\n", encoding="utf-8")
        lib = R / "usr" / "local" / "lib" / "ids-orq"
        (lib / "plantillas").mkdir(parents=True)
        (lib / "ids_orq.py").write_text("# orquestador viejo\n", encoding="utf-8")
        (lib / "ids-actualizar.sh").write_text("#!/bin/bash\n# viejo\n", encoding="utf-8")
        (lib / "plantillas" / "core.yml.tmpl").write_text("# vieja\n", encoding="utf-8")
        sd = R / "etc" / "systemd" / "system"
        sd.mkdir(parents=True)
        (sd / "ids-orq.service").write_text("# unidad vieja\n", encoding="utf-8")
        for d in ("srv/ids/run", "srv/ids/estado", "srv/ids/panel/conf", "srv/ids/pki", "srv/ids/puntos",
                  "srv/ids/fw", "root/backups"):
            (R / d).mkdir(parents=True, exist_ok=True)
        (R / "srv/ids/panel/conf/usuarios.json").write_text("[]", encoding="utf-8")

    def correr(self, *args, etiqueta="", ci="completed/success", sin_ci=None, falla_dns=False,
               firma_mala=""):
        entorno = dict(os.environ, IDS_RAIZ=str(self.R), IDS_REPO_URL=str(self.repo), CI_FALSO=ci,
                       VERSIONES=str(self.d / "versiones"), IDS_URL_RELEASES="https://descargas.test",
                       IDS_API_RELEASES="https://api.test/releases", FIRMA_MALA=firma_mala,
                       IDS_COSIGN_BIN=str(self.falsos / "cosign"),
                       FALLA_DNS="1" if falla_dns else "0",
                       IDS_ORQ_BIN=str(self.falsos / "ids-orq"), IDS_ESPERA_ORQ_S="2",
                       PATH="%s:%s" % (self.falsos, os.environ.get("PATH", "")),
                       LLAMADAS=str(self.llamadas), FALLOS_PANEL=str(self.fallos_panel),
                       ETIQUETA_ACTUAL=etiqueta)
        entorno.pop("IDS_SIN_CI", None)
        if sin_ci is not None:
            entorno["IDS_SIN_CI"] = sin_ci
        return subprocess.run(["bash", str(SCRIPT), *args], capture_output=True, text=True,
                              timeout=180, env=entorno)

    def leer(self, rel):
        return (self.R / rel).read_text(encoding="utf-8")

    def avance(self):
        return json.loads(self.leer("srv/ids/run/actualizacion.json"))

    def test_camino_bueno(self):
        sha7 = self.c2[:7]
        r = self.correr(self.c2[:7], "ana", etiqueta="main-" + sha7)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        av = self.avance()
        self.assertEqual((av["estado"], av["a"], av["desde"], av["quien"]), ("ok", self.c2, "0.1.3", "ana"))
        self.assertEqual({p["estado"] for p in av["pasos"]}, {"ok"})
        img = json.loads(self.leer("etc/ids-maat/imagenes.json"))
        self.assertEqual((img["dev"], img["version"], img["commit"]), (True, "main-" + sha7, self.c2))
        self.assertEqual(img["imagenes"]["panel"], "ids-maat-panel:main-" + sha7)
        self.assertEqual(img["imagenes"]["vpn"], self.imagenes["imagenes"]["vpn"])     # los puntos, igual
        self.assertIn("# version nueva del orquestador", self.leer("usr/local/lib/ids-orq/ids_orq.py"))
        nuevo = self.R / "usr/local/lib/ids-orq/ids-actualizar.sh"
        self.assertEqual(nuevo.read_bytes(), SCRIPT.read_bytes())
        self.assertTrue(os.access(nuevo, os.X_OK))
        self.assertTrue((self.R / "etc/systemd/system/ids-actualizar.service").is_file())
        ll = self.llamadas.read_text(encoding="utf-8")
        self.assertIn("-t ids-maat-panel:main-%s panel" % sha7, ll)
        self.assertIn("-t ids-maat-dns:main-%s dns" % sha7, ll)
        self.assertIn("-t ids-maat-web:main-%s -f web/Dockerfile" % sha7, ll)
        self.assertIn("systemctl daemon-reload", ll)
        self.assertIn("systemctl restart ids-orq", ll)
        self.assertIn("ids-orq estado", ll)
        self.assertIn("ids-orq panel aplicar", ll)
        self.assertIn("ids-orq dns reconciliar", ll)              # dns nuevo y orquestador nuevo
        self.assertLess(ll.index("ids-orq panel aplicar"), ll.index("ids-orq dns reconciliar"))
        self.assertIn("recrear el DNS de los puntos", [p["nombre"] for p in av["pasos"]])
        self.assertIn("docker image rm ids-maat-panel:main-aaaaaaa", ll)       # la vieja, fuera
        self.assertNotIn("docker image rm ids-maat-panel:main-%s" % sha7, ll)
        tars = list((self.R / "root/backups").glob("ids-maat-actualizar-*.tar.gz"))
        self.assertEqual(len(tars), 1)
        with tarfile.open(tars[0]) as t:
            nombres = t.getnames()
        self.assertFalse([n for n in nombres if n.endswith("master.key")], nombres)
        self.assertTrue([n for n in nombres if n.endswith("etc/ids-maat/imagenes.json")], nombres)
        self.assertTrue([n for n in nombres if n.endswith("srv/ids/panel/conf/usuarios.json")], nombres)
        linea = json.loads(self.leer("srv/ids/estado/orq.jsonl").splitlines()[-1])
        self.assertEqual((linea["orden"], linea["codigo"], linea["a"]), ("sistema.actualizar", "OK", self.c2))
        # el user (2026-12-26): terminada bien, la copia para volver atrás no se queda en /root
        self.assertFalse((self.R / "root/ids-maat/actualizar/anterior").exists())

    def _commit_con_journald(self):
        r = self.repo
        (r / "host" / "journald").mkdir(parents=True, exist_ok=True)
        shutil.copy2(REPO / "host/journald/90-ids.conf", r / "host/journald/90-ids.conf")
        git(r, "add", "-A")
        git(r, "commit", "-q", "-m", "Con journald")
        return git(r, "rev-parse", "HEAD")

    def test_host_al_dia_no_avisa(self):
        """Corrección de defecto (revisión 2026-10-15, R1): con el host igual que en el commit, el
        mensaje de siempre."""
        c3 = self._commit_con_journald()
        dst = self.R / "etc/systemd/journald.conf.d/90-ids.conf"
        dst.parent.mkdir(parents=True)
        shutil.copy2(REPO / "host/journald/90-ids.conf", dst)
        r = self.correr(c3[:7], "ana", etiqueta="main-" + c3[:7])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.avance()["mensaje"], "Actualizado a %s." % c3[:7])

    def test_host_distinto_avisa_que_hay_que_volver_a_instalar(self):
        """Corrección de defecto (revisión 2026-10-15, R1): «Actualizar» no lleva fail2ban, journald,
        sysctl ni módulos (eso es install.sh) y no lo decía: un host con lo de antes quedaba así sin que
        nadie lo supiera. Ahora termina bien, sin tocar el host, y avisa."""
        c3 = self._commit_con_journald()
        dst = self.R / "etc/systemd/journald.conf.d/90-ids.conf"
        dst.parent.mkdir(parents=True)
        dst.write_text("# viejo\n", encoding="utf-8")
        r = self.correr(c3[:7], "ana", etiqueta="main-" + c3[:7])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        av = self.avance()
        self.assertEqual(av["estado"], "ok")
        self.assertIn("host sin actualizar (journald)", av["mensaje"])
        self.assertIn("install.sh", av["mensaje"])
        self.assertEqual(dst.read_text(encoding="utf-8"), "# viejo\n")            # el botón no lo toca
        linea = json.loads(self.leer("srv/ids/estado/orq.jsonl").splitlines()[-1])
        self.assertEqual(linea["codigo"], "OK")
        self.assertIn("host sin actualizar (journald)", linea["mensaje"])

    def test_panel_que_no_queda_sano_vuelve_atras(self):
        self.fallos_panel.write_text("1", encoding="utf-8")
        r = self.correr(self.c2, "ana")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        av = self.avance()
        self.assertEqual(av["estado"], "revertida", av)
        self.assertIn("recrear el panel", av["mensaje"])
        estados = {p["nombre"]: p["estado"] for p in av["pasos"]}
        self.assertEqual(estados["recrear el panel y la web"], "fallo")
        self.assertEqual(estados["instalar el orquestador"], "revertido")
        self.assertEqual(json.loads(self.leer("etc/ids-maat/imagenes.json")), self.imagenes)
        self.assertEqual(self.leer("usr/local/lib/ids-orq/ids_orq.py"), "# orquestador viejo\n")
        self.assertEqual(self.leer("etc/systemd/system/ids-orq.service"), "# unidad vieja\n")
        ll = self.llamadas.read_text(encoding="utf-8")
        self.assertEqual(ll.count("ids-orq panel aplicar"), 2)                  # el nuevo y el de vuelta
        self.assertEqual(ll.count("systemctl restart ids-orq"), 2)
        self.assertEqual(json.loads(self.leer("srv/ids/estado/orq.jsonl").splitlines()[-1])["codigo"], "REVERTIDA")

    # ---- solo se rehace lo que cambió (2026-12-23): panel, web, DNS y orquestador, independientes ----
    def _instalado_por_partes(self, **origen):
        """Deja instalado c2 entero; `origen` pone otro commit de procedencia a una imagen."""
        d = json.loads(self.leer("etc/ids-maat/imagenes.json"))
        d.update(dev=True, version="main-" + self.c2[:7], commit=self.c2)
        for parte in ("panel", "dns", "web"):
            d["imagenes"][parte] = "ids-maat-%s:main-%s" % (parte, origen.get(parte, self.c2)[:7])
        (self.R / "etc/ids-maat/imagenes.json").write_text(json.dumps(d), encoding="utf-8")
        lib = self.R / "usr/local/lib/ids-orq"
        shutil.copy2(self.repo / "orquestador/ids_orq.py", lib / "ids_orq.py")
        shutil.copytree(self.repo / "orquestador/plantillas", lib / "plantillas", dirs_exist_ok=True)
        shutil.copytree(self.repo / "host/systemd", self.R / "etc/systemd/system", dirs_exist_ok=True)
        return d["imagenes"]

    def _commit(self, *rutas):
        for rel in rutas:
            p = self.repo / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            with open(p, "a", encoding="utf-8", newline="\n") as f:
                f.write("# cambio\n")
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "-m", "Cambio en " + rutas[0])
        return git(self.repo, "rev-parse", "HEAD")

    def _parcial(self, commit, construidas, reinicia):
        antes = json.loads(self.leer("etc/ids-maat/imagenes.json"))["imagenes"]
        r = self.correr(commit, "ana")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        ll = self.llamadas.read_text(encoding="utf-8")
        d = json.loads(self.leer("etc/ids-maat/imagenes.json"))
        self.assertEqual(d["commit"], commit)
        for parte in ("panel", "dns", "web"):
            nueva = "ids-maat-%s:main-%s" % (parte, commit[:7])
            self.assertEqual("-t %s " % nueva in ll, parte in construidas, (parte, ll))
            self.assertEqual(d["imagenes"][parte], nueva if parte in construidas else antes[parte])
        self.assertEqual("systemctl restart ids-orq" in ll, reinicia, ll)
        self.assertEqual({p["estado"] for p in self.avance()["pasos"]}, {"ok"})
        return [p["nombre"] for p in self.avance()["pasos"]]

    def test_solo_frontend_construye_solo_la_web(self):
        self._instalado_por_partes()
        pasos = self._parcial(self._commit("frontend/src/App.tsx"), {"web"}, False)
        self.assertIn("construir solo lo que cambió: web", pasos)
        self.assertIn("recrear la web", pasos)

    def test_solo_backend_construye_solo_el_panel(self):
        self._instalado_por_partes()
        pasos = self._parcial(self._commit("images/panel/rootfs/x.py"), {"panel"}, False)
        self.assertIn("recrear el panel", pasos)

    def test_solo_dns(self):
        self._instalado_por_partes()
        pasos = self._parcial(self._commit("images/dns/rootfs/x"), {"dns"}, False)
        # imagen dns nueva: se recrea el dns de los puntos que lo tienen encendido (sin reiniciar ids-orq)
        self.assertIn("ids-orq dns reconciliar", self.llamadas.read_text(encoding="utf-8"))
        self.assertIn("recrear el DNS de los puntos", pasos)

    def test_solo_orquestador_no_construye_nada(self):
        self._instalado_por_partes()
        self._parcial(self._commit("orquestador/ids_orq.py"), set(), True)
        # el orquestador fija el compose del dns (p. ej. su mem_limit): también se reconcilia
        self.assertIn("ids-orq dns reconciliar", self.llamadas.read_text(encoding="utf-8"))

    def test_sin_dns_ni_orquestador_no_reconcilia(self):
        self._instalado_por_partes()
        pasos = self._parcial(self._commit("images/panel/rootfs/x.py"), {"panel"}, False)
        self.assertNotIn("dns reconciliar", self.llamadas.read_text(encoding="utf-8"))
        self.assertIn("DNS de los puntos: sin cambios", pasos)

    def test_fallo_al_recrear_el_dns_avisa_pero_no_revierte(self):
        """Capacidad nueva (v22): si `ids-orq dns reconciliar` falla, la actualización del panel y
        del orquestador se queda (no se vuelve atrás); el fallo queda en el paso, el avance, el log
        y orq.jsonl."""
        sha7 = self.c2[:7]
        r = self.correr(sha7, "ana", etiqueta="main-" + sha7, falla_dns=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        av = self.avance()
        self.assertEqual(av["estado"], "ok")
        estados = {p["nombre"]: p["estado"] for p in av["pasos"]}
        self.assertEqual(estados["recrear el DNS de los puntos"], "fallo")
        self.assertEqual(estados["instalar el orquestador"], "ok")              # no revertido
        self.assertIn("no se pudo recrear el DNS", av["mensaje"])
        self.assertIn("ids-orq dns reconciliar", av["mensaje"])
        img = json.loads(self.leer("etc/ids-maat/imagenes.json"))
        self.assertEqual(img["commit"], self.c2)
        ll = self.llamadas.read_text(encoding="utf-8")
        self.assertEqual(ll.count("ids-orq panel aplicar"), 1)
        self.assertEqual(ll.count("systemctl restart ids-orq"), 1)
        linea = json.loads(self.leer("srv/ids/estado/orq.jsonl").splitlines()[-1])
        self.assertEqual(linea["codigo"], "OK")
        self.assertIn("no se pudo recrear el DNS", linea["mensaje"])
        logs = sorted((self.R / "root/ids-maat/actualizar").glob("*.log"))
        self.assertIn("FALLO no se pudo recrear", logs[-1].read_text(encoding="utf-8"))

    def test_plantilla_del_orquestador_lo_reinicia(self):
        self._instalado_por_partes()
        self._parcial(self._commit("orquestador/plantillas/core.yml.tmpl"), set(), True)

    def test_solo_documentos_no_construye_ni_reinicia(self):
        self._instalado_por_partes()
        self._parcial(self._commit("docs/x.md", "tests/x.py"), set(), False)

    def test_la_base_comun_lo_construye_todo(self):
        self._instalado_por_partes()
        self._parcial(self._commit("images/base.env"), {"panel", "dns", "web"}, False)

    def test_cada_imagen_se_compara_con_su_propio_commit(self):
        # la web se quedó en un commit anterior a un cambio suyo: aunque el nuevo no la toque, toca
        viejo = self.c2
        self.c2 = self._commit("frontend/src/App.tsx")
        self._instalado_por_partes(web=viejo, panel=viejo)
        self._parcial(self._commit("docs/x.md"), {"web"}, False)

    def test_imagen_que_ya_no_esta_se_construye(self):
        imgs = self._instalado_por_partes()
        os.environ["IMAGEN_AUSENTE"] = imgs["dns"]
        self.addCleanup(os.environ.pop, "IMAGEN_AUSENTE", None)
        self._parcial(self._commit("docs/x.md"), {"dns"}, False)

    def test_repetir_el_commit_instalado_lo_rehace_todo(self):
        self._instalado_por_partes()
        self._parcial(self.c2, {"panel", "dns", "web"}, True)

    def test_un_commit_que_no_es_de_main_no_se_instala(self):
        r = self.correr(self.c_rama, "ana")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        av = self.avance()
        self.assertEqual(av["estado"], "fallo")
        self.assertIn("no es de la rama main", av["mensaje"])
        self.assertIn("No se cambió nada", av["mensaje"])
        self.assertEqual(json.loads(self.leer("etc/ids-maat/imagenes.json")), self.imagenes)
        self.assertNotIn("docker build", self.llamadas.read_text(encoding="utf-8"))
        self.assertEqual(list((self.R / "root/backups").glob("*.tar.gz")), [])

    def test_commit_que_no_existe_o_invalido(self):
        r = self.correr("abcdef0", "ana")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("no está en GitHub", self.avance()["mensaje"])
        r = self.correr("main", "ana")
        self.assertEqual(r.returncode, 2)
        self.assertIn("commit inválido", r.stderr)

    def test_modo_pedido_de_la_unidad(self):
        ped = self.R / "srv/ids/estado/actualizar-pedido.json"
        ped.write_text(json.dumps({"commit": self.c2[:7], "quien": "panel:ana", "op_id": OP, "ts": 1}),
                       encoding="utf-8")
        r = self.correr("--pedido", etiqueta="main-" + self.c2[:7])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        av = self.avance()
        self.assertEqual((av["id"], av["quien"], av["estado"]), (OP, "panel:ana", "ok"))
        self.assertFalse(ped.exists())

    def _pedido(self, commit, ci="completed/success", firma_mala=""):
        ped = self.R / "srv/ids/estado/actualizar-pedido.json"
        ped.write_text(json.dumps({"commit": commit[:7], "quien": "panel:ana", "op_id": OP, "ts": 1}),
                       encoding="utf-8")
        return self.correr("--pedido", etiqueta="main-" + commit[:7], ci=ci, firma_mala=firma_mala)

    def _instalado(self, commit):
        self.imagenes = dict(self.imagenes, commit=commit, version="main-" + commit[:7], dev=True)
        (self.R / "etc/ids-maat/imagenes.json").write_text(json.dumps(self.imagenes), encoding="utf-8")

    def test_el_panel_no_puede_volver_a_un_commit_anterior(self):
        """Corrección de defecto (QA O-01): con c2 instalado, un pedido del panel para c1 (anterior)
        aborta antes de tocar nada y dice cómo hacerlo a mano. Antes se instalaba."""
        self._instalado(self.c2)
        r = self._pedido(self.c1)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        av = self.avance()
        self.assertEqual(av["estado"], "fallo")
        self.assertIn("anterior al instalado (%s)" % self.c2[:7], av["mensaje"])
        self.assertIn("ids-actualizar.sh %s" % self.c1[:7], av["mensaje"])
        self.assertIn("No se cambió nada", av["mensaje"])
        self.assertEqual(json.loads(self.leer("etc/ids-maat/imagenes.json")), self.imagenes)
        self.assertNotIn("docker build", self.llamadas.read_text(encoding="utf-8"))
        self.assertEqual(list((self.R / "root/backups").glob("*.tar.gz")), [])

    def test_el_mismo_commit_si_se_reinstala(self):
        """Conservación: pedir desde el panel el commit que ya está instalado vale (reparar)."""
        self._instalado(self.c2)
        r = self._pedido(self.c2)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.avance()["estado"], "ok")

    def test_a_mano_si_se_puede_volver_atras(self):
        """Conservación: como root en la consola (sin --pedido) volver a un commit anterior es la
        salida de emergencia y sigue valiendo."""
        self._instalado(self.c2)
        r = self.correr(self.c1[:7], "root", etiqueta="main-" + self.c1[:7])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(json.loads(self.leer("etc/ids-maat/imagenes.json"))["commit"], self.c1)

    def test_sin_ci_en_verde_no_se_instala(self):
        """Corrección de defecto (QA T-03, decisión del dueño 2026-11-14: «solo el CI de GitHub»): un
        commit con el CI en rojo, en marcha, sin ejecución o sin poder consultarlo no se instala, y no
        se toca nada. Antes «Actualizar» instalaba cualquier commit de main."""
        for ci, texto in (("completed/failure", "no está en verde (completed/failure)"),
                          ("in_progress/", "todavía está en marcha"),
                          ("vacio", "no tiene ninguna ejecución del CI"),
                          ("error", "no se pudo consultar el CI")):
            with self.subTest(ci=ci):
                r = self._pedido(self.c2, ci=ci)
                self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
                av = self.avance()
                self.assertEqual(av["estado"], "fallo", av)
                self.assertIn(texto, av["mensaje"])
                self.assertIn("No se cambió nada", av["mensaje"])
                self.assertEqual(json.loads(self.leer("etc/ids-maat/imagenes.json")), self.imagenes)
                self.assertNotIn("docker build", self.llamadas.read_text(encoding="utf-8"))

    def test_verde_en_la_rama_basta_aunque_main_siga_en_marcha(self):
        """Mejora (el user, 2026-12-26): al pasar la rama a main GitHub repite el CI del mismo commit;
        con una ejecución ya en verde se instala sin esperar a la de main."""
        r = self._pedido(self.c2, ci="rama-verde")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.avance()["estado"], "ok")

    def test_el_ci_se_consulta_para_el_commit_completo(self):
        """Capacidad nueva: la consulta va a la API de ejecuciones con el sha completo del commit."""
        r = self.correr(self.c2[:7], "ana", etiqueta="main-" + self.c2[:7])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("actions/runs?head_sha=%s" % self.c2, self.llamadas.read_text(encoding="utf-8"))

    def test_a_mano_ids_sin_ci_lo_salta_y_lo_anota(self):
        """Conservación (salida de emergencia): a mano, IDS_SIN_CI=1 instala sin mirar el CI y queda
        anotado; desde el panel (--pedido) IDS_SIN_CI no vale."""
        r = self.correr(self.c2[:7], "root", etiqueta="main-" + self.c2[:7], ci="completed/failure", sin_ci="1")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("sin-ci", self.leer("root/ids-maat/actualizar/sin-ci.log"))
        ped = self.R / "srv/ids/estado/actualizar-pedido.json"
        ped.write_text(json.dumps({"commit": self.c2[:7], "quien": "panel:ana", "op_id": OP, "ts": 1}),
                       encoding="utf-8")
        r = self.correr("--pedido", etiqueta="main-" + self.c2[:7], ci="completed/failure", sin_ci="1")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("no está en verde", self.avance()["mensaje"])

    # ---- versiones firmadas y canales (issue #34) ----
    def _canal(self, canal):
        (self.R / "etc/ids-maat/ids.conf").write_text(
            "VERSION=0.1.3\n" + ("CANAL=%s\n" % canal if canal else ""), encoding="utf-8")

    def _version(self, ver="0.1.4", prueba=False, commit=None, **cambios):
        d = self.d / "versiones" / ("v" + ver)
        d.mkdir(parents=True)
        tar = d / ("ids-maat-host-%s.tar.gz" % ver)
        git(self.repo, "archive", "--format=tar.gz", "-o", str(tar), commit or self.c2, "orquestador", "host")
        refs = {p: "ghcr.io/mtandazo35/ids-maat-%s@sha256:%s" % (p, c * 64)
                for p, c in (("panel", "1"), ("dns", "2"), ("web", "3"), ("vpn", "4"), ("suricata", "5"))}
        rel = {"v": 1, "version": ver, "imagenes": refs, "commit": commit or self.c2, "migraciones": [],
               "host_tar": {"nombre": tar.name, "sha256": hashlib.sha256(tar.read_bytes()).hexdigest()}}
        rel.update(cambios)
        (d / "release.json").write_text(json.dumps(rel), encoding="utf-8")
        (d / "release.json.bundle").write_text("{}", encoding="utf-8")
        (d / "api.json").write_text(json.dumps({"tag_name": "v" + ver, "draft": False, "prerelease": prueba}),
                                    encoding="utf-8")
        return refs

    def _no_se_toco_nada(self, r, texto):
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        av = self.avance()
        self.assertEqual(av["estado"], "fallo", av)
        self.assertIn(texto, av["mensaje"])
        self.assertIn("No se cambió nada", av["mensaje"])
        self.assertEqual(json.loads(self.leer("etc/ids-maat/imagenes.json")), self.imagenes)
        self.assertEqual(self.leer("usr/local/lib/ids-orq/ids_orq.py"), "# orquestador viejo\n")
        self.assertNotIn("docker pull", self.llamadas.read_text(encoding="utf-8"))

    def test_estable_instala_una_version_firmada(self):
        self._canal(None)                                   # sin la clave: estable
        refs = self._version()
        r = self._pedido("v0.1.4")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        av = self.avance()
        self.assertEqual((av["estado"], av["a"], av["desde"]), ("ok", "v0.1.4", "0.1.3"))
        self.assertIn("Actualizado a v0.1.4.", av["mensaje"])
        img = json.loads(self.leer("etc/ids-maat/imagenes.json"))
        self.assertEqual((img["dev"], img["version"], img["imagenes"], "commit" in img), (False, "0.1.4", refs, False))
        self.assertIn("# version nueva del orquestador", self.leer("usr/local/lib/ids-orq/ids_orq.py"))
        ll = self.llamadas.read_text(encoding="utf-8")
        self.assertNotIn("docker build", ll)
        self.assertEqual(ll.count("docker pull"), 5)
        self.assertEqual(ll.count("cosign verify "), 5)
        self.assertIn("release.yml@refs/tags/v0.1.4 ", ll)
        self.assertLess(ll.rindex("cosign verify "), ll.index("docker pull"))        # primero la firma
        self.assertFalse((self.R / "root/ids-maat/actualizar/version").exists())
        self.assertEqual(len(list((self.R / "root/backups").glob("*.tar.gz"))), 1)

    def test_estable_y_canario_no_instalan_commits(self):
        for canal in (None, "estable", "canario", "inventado"):
            with self.subTest(canal=canal):
                self._canal(canal)
                self._no_se_toco_nada(self._pedido(self.c2), "inventado" if canal == "inventado" else
                                      "solo instala versiones firmadas")

    def test_una_version_a_prueba_solo_entra_en_canario(self):
        self._version(prueba=True)
        self._canal("estable")
        self._no_se_toco_nada(self._pedido("v0.1.4"), "todavía está a prueba")
        self._canal("canario")
        self.assertEqual(self._pedido("v0.1.4").returncode, 0)

    def test_firma_invalida_no_se_instala(self):
        self._canal("estable")
        self._version()
        self._no_se_toco_nada(self._pedido("v0.1.4", firma_mala="verify-blob"), "la firma de la versión v0.1.4 no es válida")
        self._no_se_toco_nada(self._pedido("v0.1.4", firma_mala="ids-maat-suricata@"), "ids-maat-suricata de v0.1.4 no es válida")

    def test_tar_cambiado_incompatible_o_inexistente(self):
        self._canal("estable")
        self._version()
        with open(self.d / "versiones/v0.1.4/ids-maat-host-0.1.4.tar.gz", "ab") as f:
            f.write(b"x")
        self._no_se_toco_nada(self._pedido("v0.1.4"), "no es el que firmó")
        self._version("0.1.5", migraciones=["algo"])
        self._no_se_toco_nada(self._pedido("v0.1.5"), "install.sh --version v0.1.5")
        self._version("0.1.6", version="0.1.4")             # el release.json firmado de otra versión
        self._no_se_toco_nada(self._pedido("v0.1.6"), "no tiene el formato esperado")
        self._no_se_toco_nada(self._pedido("v0.1.7"), "no se pudo consultar la versión v0.1.7")

    def test_desde_el_panel_una_version_solo_avanza(self):
        self._canal("estable")
        self._version("0.1.2")
        self._no_se_toco_nada(self._pedido("v0.1.2"), "es anterior a lo instalado (0.1.3)")
        r = self.correr("v0.1.2", "root")                   # a mano, sí
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(json.loads(self.leer("etc/ids-maat/imagenes.json"))["version"], "0.1.2")

    def test_de_un_commit_de_main_a_una_version(self):
        self._canal("estable")
        self._version("0.1.4", commit=self.c1)
        self._version("0.1.5")
        self._instalado(self.c2)
        self._no_se_toco_nada(self._pedido("v0.1.4"), "es anterior a lo instalado")
        r = self._pedido("v0.1.5")                          # lleva dentro lo instalado
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_version_que_no_queda_sana_vuelve_atras(self):
        self._canal("estable")
        self._version()
        self.fallos_panel.write_text("1", encoding="utf-8")
        r = self._pedido("v0.1.4")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertEqual(self.avance()["estado"], "revertida")
        self.assertEqual(json.loads(self.leer("etc/ids-maat/imagenes.json")), self.imagenes)
        self.assertEqual(self.leer("usr/local/lib/ids-orq/ids_orq.py"), "# orquestador viejo\n")

    def test_ayuda_y_sintaxis(self):
        self.assertEqual(subprocess.run(["bash", "-n", str(SCRIPT)]).returncode, 0)
        r = subprocess.run(["bash", str(SCRIPT), "--help"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertIn("--pedido", r.stdout)


if __name__ == "__main__":
    unittest.main()
