#!/usr/bin/env python3
"""Código fuente correspondiente e inventario de las imágenes de una versión (issue #24).

  fuentes_gpl.py preparar  --version 0.1.31 --salida DIR --imagen vpn=REF=CARPETA …  [--solo-inventario]
  fuentes_gpl.py comprobar DIR [--release release.json] [--sin-tar]

De cada imagen necesita CARPETA/status (su /var/lib/dpkg/status) y CARPETA/doc (su /usr/share/doc). Con eso baja del
archivo histórico de Debian (snapshot.debian.org) el paquete fuente de la VERSIÓN EXACTA de cada paquete instalado,
incluido lo enlazado estáticamente (Built-Using), y escribe en DIR:

  fuentes.json                  inventario: imagen por digest, paquetes, licencias, fuentes y sha256
  fuentes-ids-maat-V-N.tar      los paquetes fuente, en partes de menos de 2 GB (límite de GitHub)

Se incluyen las fuentes de TODOS los paquetes de Debian, no solo las de los GPL: así no depende de clasificar bien
cada licencia. Las excepciones están en SIN_FUENTE, con su motivo.
"""
import argparse
import hashlib
import json
import re
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

IMAGENES = ("panel", "vpn", "suricata", "dns", "web")
API = "https://snapshot.debian.org"
PARTE_MAX = 1_900_000_000
HILOS, INTENTOS, ESPERA_S = 4, 5, 5
# fuente -> por qué no se incluye. Solo licencias permisivas, que no obligan a dar el código.
SIN_FUENTE = {"rustc": "compilador de Rust: su biblioteca estándar es MIT o Apache-2.0"}
RE_DEP5 = re.compile(r"^License:[ \t]*(\S[^\n]*)$", re.M)
RE_FUENTE = re.compile(r"([a-z0-9][a-z0-9.+-]+) \(= ([^)\s]+)\)")
RE_NOMBRE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9.+~_-]*\Z")
RE_REF = re.compile(r"\Aghcr\.io/[a-z0-9-]+/ids-maat-([a-z]+)@sha256:[0-9a-f]{64}\Z")


class Fallo(Exception):
    pass


def paquetes(texto):
    """[{paquete, version, arquitectura, fuente, version_fuente, incluye}] de un /var/lib/dpkg/status."""
    salida = []
    for bloque in re.split(r"\n\s*\n", texto):
        c = dict(re.findall(r"^([A-Za-z][A-Za-z0-9-]*):[ \t]*(.*)$", bloque, re.M))
        if "Package" not in c or not c.get("Status", "").endswith(" installed"):
            continue
        # «Source: glibc (2.41-12)»: con versión solo si no es la del paquete
        m = re.fullmatch(r"(\S+)(?: \(([^)]+)\))?", c.get("Source") or c["Package"])
        if not m or not c.get("Version"):
            raise Fallo("%s: sin fuente o versión" % c["Package"])
        incluye = RE_FUENTE.findall(c.get("Built-Using", "") + ", " + c.get("Static-Built-Using", ""))
        salida.append({"paquete": c["Package"], "version": c["Version"], "arquitectura": c.get("Architecture", ""),
                       "fuente": m.group(1), "version_fuente": m.group(2) or c["Version"],
                       "incluye": sorted({"%s=%s" % x for x in incluye})})
    if not salida:
        raise Fallo("no hay ningún paquete instalado en status")
    return sorted(salida, key=lambda x: x["paquete"])


def licencias(doc, paquete):
    """Licencias que declara su copyright. [] si no hay copyright; ["ver copyright"] si no las enumera."""
    ruta = Path(doc) / paquete / "copyright"
    try:
        texto = ruta.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    return sorted({x.strip() for x in RE_DEP5.findall(texto)}) or ["ver copyright"]


def pedir(url, abrir=urllib.request.urlopen):
    for i in range(INTENTOS):
        try:
            with abrir(urllib.request.Request(url, headers={"User-Agent": "ids-maat-fuentes"}), timeout=120) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code == 404:
                raise Fallo("no existe %s" % url) from None
            error = e
        except (OSError, urllib.error.URLError) as e:
            error = e
        if i + 1 < INTENTOS:
            time.sleep(ESPERA_S * (i + 1))
    raise Fallo("no se pudo bajar %s: %s" % (url, error))


def archivos(fuente, version, abrir=urllib.request.urlopen):
    """[{nombre, sha1, bytes}] del paquete fuente exacto."""
    d = json.loads(pedir("%s/mr/package/%s/%s/srcfiles?fileinfo=1" % (
        API, urllib.parse.quote(fuente), urllib.parse.quote(version, safe="")), abrir))
    salida = {}
    for sha1, sitios in d.get("fileinfo", {}).items():
        for x in sitios:
            if RE_NOMBRE.match(x["name"]) and re.fullmatch(r"[0-9a-f]{40}", sha1):
                salida[x["name"]] = {"nombre": x["name"], "sha1": sha1, "bytes": x["size"]}
    if sum(n.endswith(".dsc") for n in salida) != 1:
        raise Fallo("%s %s: el archivo de Debian no da un paquete fuente completo" % (fuente, version))
    return [salida[n] for n in sorted(salida)]


def comprobar_dsc(carpeta, nombres):
    """El .dsc firma (sha256) todos los archivos del paquete: que estén todos y sean esos."""
    dsc = next(n for n in nombres if n.endswith(".dsc"))
    texto = (carpeta / dsc).read_text(encoding="utf-8", errors="replace")
    m = re.search(r"^Checksums-Sha256:[ \t]*\n((?:[ \t]+\S.*\n?)+)", texto, re.M)
    if not m:
        raise Fallo("%s: sin Checksums-Sha256" % dsc)
    for linea in m.group(1).strip().splitlines():
        sha, _n, nombre = linea.split()
        if nombre not in nombres:
            raise Fallo("%s: falta %s" % (dsc, nombre))
        if huella(carpeta / nombre) != sha:
            raise Fallo("%s: %s no coincide con el .dsc" % (dsc, nombre))


def huella(ruta, algoritmo="sha256"):
    h = hashlib.new(algoritmo)
    with open(ruta, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def bajar(ficha, destino, abrir=urllib.request.urlopen):
    carpeta = destino / ("%s_%s" % (ficha["fuente"], ficha["version"].replace(":", "%3a")))
    carpeta.mkdir(parents=True, exist_ok=True)
    for a in ficha["archivos"]:
        ruta = carpeta / a["nombre"]
        if not ruta.is_file() or huella(ruta, "sha1") != a["sha1"]:
            ruta.write_bytes(pedir("%s/file/%s" % (API, a["sha1"]), abrir))
            if huella(ruta, "sha1") != a["sha1"]:
                raise Fallo("%s: descarga corrupta" % a["nombre"])
        a["sha256"] = huella(ruta)
    comprobar_dsc(carpeta, [a["nombre"] for a in ficha["archivos"]])
    return carpeta


def inventariar(imagenes):
    """({imagen: {ref, paquetes}}, {(fuente, versión)})"""
    inv, fuentes = {}, set()
    for nombre, ref, carpeta in imagenes:
        m = RE_REF.match(ref)
        if not m or m.group(1) != nombre:
            raise Fallo("%s: la referencia tiene que llevar su digest: %s" % (nombre, ref))
        ps = paquetes((Path(carpeta) / "status").read_text(encoding="utf-8"))
        for p in ps:
            p["licencias"] = licencias(Path(carpeta) / "doc", p["paquete"])
            fuentes.add((p["fuente"], p["version_fuente"]))
            fuentes |= {tuple(x.split("=", 1)) for x in p["incluye"]}
        inv[nombre] = {"ref": ref, "paquetes": ps}
    return inv, fuentes


def _tar(ruta, carpetas):
    def limpio(t):
        t.uid = t.gid = 0
        t.uname = t.gname = ""
        t.mtime = 0
        t.mode = 0o755 if t.isdir() else 0o644
        return t
    with tarfile.open(ruta, "w", format=tarfile.PAX_FORMAT) as t:
        for c in carpetas:
            t.add(c, arcname="fuentes/" + c.name, filter=limpio)


def preparar(version, salida, imagenes, solo_inventario=False, abrir=urllib.request.urlopen, parte_max=PARTE_MAX):
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise Fallo("versión inválida: %s" % version)
    salida = Path(salida)
    salida.mkdir(parents=True, exist_ok=True)
    inv, todas = inventariar(imagenes)
    pares = sorted(x for x in todas if x[0] not in SIN_FUENTE)
    with ThreadPoolExecutor(HILOS) as e:
        listas = list(e.map(lambda x: archivos(x[0], x[1], abrir), pares))
    fichas = [{"fuente": f, "version": v, "archivos": a} for (f, v), a in zip(pares, listas)]
    datos = {"v": 1, "version": version, "imagenes": inv, "fuentes": fichas, "partes": [],
             "sin_fuente": {f: SIN_FUENTE[f] for f, _v in sorted(todas) if f in SIN_FUENTE}}
    if not solo_inventario:
        trabajo = salida / "fuentes"
        with ThreadPoolExecutor(HILOS) as e:
            carpetas = list(e.map(lambda x: bajar(x, trabajo, abrir), fichas))
        grupos, peso = [[]], 0
        for ficha, carpeta in zip(fichas, carpetas):
            n = sum(a["bytes"] + 2048 for a in ficha["archivos"]) + 1024
            if grupos[-1] and peso + n > parte_max:
                grupos.append([])
                peso = 0
            grupos[-1].append(carpeta)
            peso += n
            ficha["parte"] = len(grupos)
        for i, g in enumerate(grupos, 1):
            tar = salida / ("fuentes-ids-maat-%s-%d.tar" % (version, i))
            _tar(tar, g)
            datos["partes"].append({"nombre": tar.name, "sha256": huella(tar), "bytes": tar.stat().st_size})
    with open(salida / "fuentes.json", "w", encoding="utf-8", newline="\n") as f:
        json.dump(datos, f, indent=1, ensure_ascii=False)
        f.write("\n")
    return datos


def problemas(carpeta, sin_tar=False, release=None):
    """Lo que impide publicar: imagen o paquete sin inventariar, licencia desconocida, fuente ausente o alterada."""
    carpeta = Path(carpeta)
    try:
        d = json.loads((carpeta / "fuentes.json").read_text(encoding="utf-8"))
        refs = {x: None for x in IMAGENES}
        malos = []
        if release:
            r = json.loads(Path(release).read_text(encoding="utf-8"))
            refs = r["imagenes"]
            if r["version"] != d["version"]:
                malos.append("las fuentes son de la versión %s y la release es la %s" % (d["version"], r["version"]))
        for x, ref in refs.items():
            if not d["imagenes"].get(x, {}).get("paquetes"):
                malos.append("%s: sin inventario" % x)
            elif ref and d["imagenes"][x]["ref"] != ref:
                malos.append("%s: el inventario es de otra imagen" % x)
        hay = {(f["fuente"], f["version"]): f for f in d["fuentes"]}
        for img, x in d["imagenes"].items():
            for p in x["paquetes"]:
                if not p["licencias"]:
                    malos.append("%s/%s: licencia desconocida (sin copyright)" % (img, p["paquete"]))
                for par in [(p["fuente"], p["version_fuente"])] + [tuple(i.split("=", 1)) for i in p["incluye"]]:
                    if par not in hay and par[0] not in SIN_FUENTE:
                        malos.append("%s/%s: falta la fuente %s %s" % (img, p["paquete"], *par))
        if sin_tar:
            return malos
        dentro = {}
        if not d["partes"]:
            malos.append("no hay ningún archivo de fuentes")
        for parte in d["partes"]:
            ruta = carpeta / parte["nombre"]
            if not ruta.is_file() or huella(ruta) != parte["sha256"]:
                malos.append("%s: falta o está alterado" % parte["nombre"])
                continue
            with tarfile.open(ruta) as t:
                for m in t:
                    if m.isfile():
                        h = hashlib.sha256()
                        f = t.extractfile(m)
                        for b in iter(lambda: f.read(1 << 20), b""):
                            h.update(b)
                        dentro[m.name.rsplit("/", 1)[-1]] = h.hexdigest()
        for f in d["fuentes"]:
            for a in f["archivos"]:
                if not a.get("sha256") or dentro.get(a["nombre"]) != a["sha256"]:
                    malos.append("%s %s: falta %s o está alterado" % (f["fuente"], f["version"], a["nombre"]))
        return malos
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        return ["fuentes.json no se puede usar: %s: %s" % (type(e).__name__, e)]


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("preparar")
    a.add_argument("--version", required=True)
    a.add_argument("--salida", required=True)
    a.add_argument("--imagen", action="append", required=True, metavar="NOMBRE=REF=CARPETA")
    a.add_argument("--solo-inventario", action="store_true")
    c = sub.add_parser("comprobar")
    c.add_argument("carpeta")
    c.add_argument("--release", help="release.json: las imágenes tienen que ser las suyas, por digest")
    c.add_argument("--sin-tar", action="store_true", help="solo el inventario")
    a = p.parse_args(argv)
    if a.cmd == "comprobar":
        malos = problemas(a.carpeta, a.sin_tar, a.release)
        for m in malos:
            print("FALLO " + m, file=sys.stderr)
        if not malos:
            print("OK el código fuente corresponde a las imágenes")
        return 1 if malos else 0
    try:
        d = preparar(a.version, a.salida, [x.split("=", 2) for x in a.imagen], a.solo_inventario)
    except (Fallo, OSError, ValueError, KeyError) as e:
        print("FALLO %s" % e, file=sys.stderr)
        return 1
    print("OK %d paquetes fuente, %d archivos, %.0f MB" % (
        len(d["fuentes"]), sum(len(f["archivos"]) for f in d["fuentes"]),
        sum(x["bytes"] for f in d["fuentes"] for x in f["archivos"]) / 1e6))
    return 0


if __name__ == "__main__":
    sys.exit(main())
