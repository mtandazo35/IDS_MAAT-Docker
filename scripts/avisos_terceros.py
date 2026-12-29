#!/usr/bin/env python3
"""Avisos de terceros de lo que se distribuye (issue #25): THIRD-PARTY-NOTICES.md y su copia en la web.

    avisos_terceros.py generar     rehace los avisos (necesita frontend/node_modules: npm ci)
    avisos_terceros.py comprobar   falla si falta una pieza o una versión no es la del package-lock

Los paquetes de Debian llevan su aviso completo dentro de cada imagen (/usr/share/doc/<paquete>/copyright).
"""
import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SALIDA = REPO / "THIRD-PARTY-NOTICES.md"
COPIA_WEB = REPO / "frontend" / "public" / "avisos-terceros.txt"
TEXTOS = REPO / "compliance" / "textos"

# paquete de Debian -> (licencia principal según su copyright de Debian, imágenes)
DEBIAN = {
    "suricata": ("GPL-2.0", "suricata"),
    "suricata-update": ("GPL-2.0", "suricata"),
    "openvpn": ("GPL-2.0 con excepción OpenSSL", "vpn"),
    "socat": ("GPL-2.0 con excepción OpenSSL", "vpn"),
    "nftables": ("GPL-2.0", "vpn"),
    "iproute2": ("GPL-2.0", "vpn"),
    "ethtool": ("GPL-2.0", "vpn"),
    "xz-utils": ("0BSD, con partes GPL-2.0+ y LGPL-2.1+", "vpn"),
    "unbound": ("BSD-3-Clause", "dns"),
    "dns-root-data": ("ICANN-Public y Expat", "dns"),
    "ldnsutils": ("BSD-3-Clause", "dns"),
    "nginx": ("BSD-2-Clause", "web"),
    "curl": ("curl", "web"),
    "python3": ("PSF-2.0", "panel, suricata, vpn"),
    "python3-cryptography": ("Apache-2.0", "panel"),
    "python3-reportlab": ("BSD (ReportLab)", "panel"),
    "tzdata": ("Dominio público", "panel"),
    "ca-certificates": ("MPL-2.0 y GPL-2.0+", "panel, suricata"),
}
# pieza fuera de apt y npm -> (licencia, dónde va, origen, texto)
OTROS = {
    "s6-overlay": ("ISC", "imagen vpn", "https://github.com/just-containers/s6-overlay", "s6-overlay.txt"),
    "Biblioteca estándar de Go": ("BSD-3-Clause", "binario tzsp-decap-go (vpn)", "https://go.dev/LICENSE", "go.txt"),
    "topojson-client": ("ISC", "mapa", "https://github.com/topojson/topojson-client", "topojson-client.txt"),
    "world-atlas (Natural Earth)": ("ISC; datos de dominio público", "mapa",
                                    "https://github.com/topojson/world-atlas", "world-atlas.txt"),
    "MikroDash": ("MIT", "el mapa por países se basa en él", "https://github.com/SecOps-7/MikroDash", "mikrodash.txt"),
    "DB-IP Lite (IP a país)": ("CC-BY-4.0", "imagen panel", "https://db-ip.com", None),
}
SIN_APT = re.compile(r"^[a-z0-9][a-z0-9.+-]+$")


def paquetes_apt():
    """{paquete} que instala cada Dockerfile con apt-get install."""
    salida = set()
    for f in sorted((REPO / "images").glob("*/Dockerfile")):
        texto = f.read_text(encoding="utf-8").replace("\\\n", " ")
        for m in re.finditer(r"apt-get install -y --no-install-recommends ([^;&\n]+)", texto):
            salida |= {x for x in m.group(1).split() if SIN_APT.match(x)}
    return salida


def paquetes_npm():
    """[(nombre, versión, licencia, carpeta)] de lo que acaba en la web: producción y el CSS de Tailwind."""
    lock = json.loads((REPO / "frontend" / "package-lock.json").read_text(encoding="utf-8"))["packages"]
    return sorted((k.rsplit("node_modules/", 1)[1], v["version"], v.get("license", "?"), k)
                  for k, v in lock.items() if k and (not v.get("dev") or k == "node_modules/tailwindcss"))


def problemas():
    malos = []
    apt = paquetes_apt()
    malos += ["%s: se instala y no está en los avisos" % x for x in sorted(apt - set(DEBIAN))]
    malos += ["%s: está en los avisos y ya no se instala" % x for x in sorted(set(DEBIAN) - apt)]
    try:
        texto = SALIDA.read_text(encoding="utf-8")
        if COPIA_WEB.read_text(encoding="utf-8") != texto:
            malos.append("%s no es igual a %s" % (COPIA_WEB.name, SALIDA.name))
    except OSError as e:
        return malos + ["falta %s" % e.filename]
    for nombre, version, licencia, _k in paquetes_npm():
        if licencia == "?":
            malos.append("npm %s: sin licencia declarada" % nombre)
        if "| %s | %s | %s |" % (nombre, version, licencia) not in texto:
            malos.append("npm %s %s: no está en los avisos" % (nombre, version))
    malos += ["%s: no está en los avisos" % x for x in list(DEBIAN) + list(OTROS) if "| %s |" % x not in texto]
    return malos


def texto_npm(nombre, carpeta):
    for f in sorted((REPO / "frontend" / carpeta).glob("*")):
        if re.match(r"(?i)(licen[cs]e|copying|ofl)", f.name) and f.is_file():
            return f.read_text(encoding="utf-8").replace("\r\n", "\n").strip()
    if nombre.startswith("@radix-ui/"):       # no traen el fichero en el paquete
        return (TEXTOS / "radix-ui.txt").read_text(encoding="utf-8").strip()
    sys.exit("%s: sin texto de licencia (¿falta npm ci?)" % nombre)


def generar():
    npm = paquetes_npm()
    l = ["# Avisos de terceros", "",
         "IDS MAAT incluye o distribuye estas piezas de terceros. Cada una conserva su propia licencia, que",
         "prevalece para esa pieza sobre cualquier contrato de IDS MAAT. Se genera con",
         "`scripts/avisos_terceros.py`: no se edita a mano.", "",
         "Suricata es una marca de la Open Information Security Foundation (OISF). IDS MAAT no está afiliado a la",
         "OISF ni respaldado por ella.", "",
         "Geolocalización: [IP Geolocation by DB-IP](https://db-ip.com), CC-BY-4.0.", "",
         "## Código fuente", "",
         "Cada versión publicada lleva adjunto el código fuente exacto de los paquetes de Debian de sus imágenes,",
         "incluidos todos los GPL y LGPL: los archivos `fuentes-ids-maat-*.tar`, con su inventario en `fuentes.json`,",
         "en la página de esa versión: https://github.com/mtandazo35/IDS_MAAT-Docker/releases", "",
         "## Paquetes de Debian de las imágenes", "",
         "El aviso completo de cada uno, y el de sus dependencias, está en la imagen, en",
         "`/usr/share/doc/<paquete>/copyright`.", "",
         "| Paquete | Licencia principal | Imagen |", "|---|---|---|"]
    l += ["| %s | %s | %s |" % (k, *v) for k, v in sorted(DEBIAN.items())]
    l += ["", "## Otras piezas", "", "| Pieza | Licencia | Dónde | Origen |", "|---|---|---|---|"]
    l += ["| %s | %s | %s | %s |" % (k, *v[:3]) for k, v in OTROS.items()]
    l += ["", "## Librerías de la web", "", "| Paquete | Versión | Licencia |", "|---|---|---|"]
    l += ["| %s | %s | %s |" % x[:3] for x in npm]
    l += ["", "## Textos de las licencias", ""]
    textos = {}
    for k, v in OTROS.items():
        if v[3]:
            textos.setdefault((TEXTOS / v[3]).read_text(encoding="utf-8").strip(), []).append(k)
    for nombre, _v, _l, carpeta in npm:
        textos.setdefault(texto_npm(nombre, carpeta), []).append(nombre)
    for texto, quienes in textos.items():
        l += ["### " + ", ".join(sorted(set(quienes))), "", "````text", texto, "````", ""]
    salida = "\n".join(x.rstrip() for x in "\n".join(l).split("\n")).rstrip() + "\n"
    for f in (SALIDA, COPIA_WEB):
        with open(f, "w", encoding="utf-8", newline="\n") as h:
            h.write(salida)


def main(argv):
    if argv not in (["generar"], ["comprobar"]):
        print(__doc__, file=sys.stderr)
        return 2
    if argv == ["generar"]:
        generar()
    malos = problemas()
    for m in malos:
        print("FALLO " + m, file=sys.stderr)
    if not malos:
        print("OK avisos de terceros: %d de Debian, %d de npm, %d más"
              % (len(DEBIAN), len(paquetes_npm()), len(OTROS)))
    return 1 if malos else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
