#!/usr/bin/env python3
"""Registro de licencias de las fuentes de inteligencia (issue #23): copias, cobertura y control comercial.

  python scripts/licencias_feeds.py sincronizar   copia registro y política a las imágenes y rehace la tabla
  python scripts/licencias_feeds.py comprobar     falla si falta una ficha, una copia o la tabla no está al día
  python scripts/licencias_feeds.py comercial     lo anterior y además que se pueda publicar la edición comercial

`comercial` falla si una fuente que esa edición usaría (estado «aprobado») no tiene evidencia, la firma de un
responsable (aprobado_por) o una revisión de hace menos de un año. Sin dependencias.
"""
import ast
import datetime
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
REGISTRO = REPO / "compliance" / "feeds.json"
DOC = REPO / "docs" / "legal" / "THREAT-FEEDS-LICENSES.md"
PANEL = REPO / "images" / "panel" / "rootfs" / "usr" / "local"
LIB = PANEL / "lib" / "ids-panel"
SUR = REPO / "images" / "suricata" / "rootfs" / "usr" / "share" / "ids-maat"
COPIAS = ((REGISTRO, PANEL / "share" / "ids-panel" / "feeds-licencias.json"),
          (REGISTRO, SUR / "feeds-licencias.json"),
          (LIB / "licencias_feeds.py", SUR / "licencias_feeds.py"))
INICIO, FIN = "<!-- tabla: generada -->", "<!-- fin de la tabla -->"
CAMPOS = ("id", "nombre", "proveedor", "urls", "usos", "licencia", "uso_comercial", "redistribucion", "atribucion",
          "plan", "limites", "estado", "motivo", "revisado", "revisado_por", "aprobado_por", "evidencia")
REVISION_DIAS = 365

sys.dont_write_bytecode = True
sys.path.insert(0, str(LIB))
import licencias_feeds as politica  # noqa: E402


def cargar(ruta=REGISTRO):
    return json.loads(Path(ruta).read_text(encoding="utf-8"))["fuentes"]


def _asignado(arbol, nombre):
    for n in arbol.body:
        if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == nombre for t in n.targets):
            return n.value
    raise SystemExit("no se encuentra %s en el código" % nombre)


def en_uso():
    """[(id, uso, url)] de lo que el código usa de verdad: una fuente nueva sin ficha se detecta aquí."""
    salida = []
    arbol = ast.parse((LIB / "feeds_update.py").read_text(encoding="utf-8"))
    circl = _asignado(arbol, "CIRCL_URL").args[1].value
    for lista in ("IPF", "DOMF", "MISPF"):
        for t in _asignado(arbol, lista).elts:
            url = t.elts[1].args[1].value if isinstance(t.elts[1], ast.Call) else circl
            salida.append((t.elts[0].value, "panel", url))
    ss = ast.parse((LIB / "shadowserver.py").read_text(encoding="utf-8"))
    salida.append(("shadowserver", "panel", _asignado(ss, "API").value))
    for x in json.loads((SUR / "feeds.json").read_text(encoding="utf-8"))["fuentes"]:
        salida.append((x["nombre"], "reglas", x["url"]))
    salida.append(("et-open", "reglas", "https://rules.emergingthreats.net/open/"))
    dns = ast.parse((LIB / "dns_ids.py").read_text(encoding="utf-8"))
    salida.append(("hagezi-tif-medium", "dns", _asignado(dns, "URL_CONOCIDOS").value))
    salida.append(("abuseipdb", "consulta", "https://api.abuseipdb.com/api/v2/check"))
    return salida


def zonas_dnsbl():
    arbol = ast.parse((LIB / "dashboard.py").read_text(encoding="utf-8"))
    return [t.elts[0].value for t in _asignado(arbol, "DNSBL").elts]


def problemas_registro(fuentes):
    malos, reg = [], {}
    for x in fuentes:
        ident = x.get("id") or "?"
        if ident in reg:
            malos.append("%s: ficha repetida" % ident)
        reg[ident] = x
        faltan = [c for c in CAMPOS if c not in x]
        if faltan:
            malos.append("%s: faltan %s" % (ident, ", ".join(faltan)))
        if x.get("estado") not in politica.ESTADOS:
            malos.append("%s: estado desconocido %r" % (ident, x.get("estado")))
        try:
            datetime.date.fromisoformat(x.get("revisado") or "")
        except ValueError:
            malos.append("%s: fecha de revisión inválida" % ident)
    for ident, uso, url in en_uso():
        x = reg.get(ident)
        if x is None:
            malos.append("%s: se usa (%s) y no tiene ficha" % (ident, uso))
        elif uso not in x.get("usos", ()):
            malos.append("%s: la ficha no declara el uso «%s»" % (ident, uso))
        elif not politica.url_revisada(x, url):
            malos.append("%s: el código usa %s, que no es la dirección revisada" % (ident, url))
    fichas = {x.get("zona") for x in fuentes if x.get("zona")}
    malos += ["%s: lista DNSBL sin ficha" % z for z in zonas_dnsbl() if z not in fichas]
    return malos


def problemas_comercial(fuentes, hoy=None):
    hoy = hoy or datetime.date.today()
    malos = []
    for x in fuentes:
        if x.get("estado") != "aprobado":
            continue                       # la edición comercial no la usa
        if not x.get("evidencia"):
            malos.append("%s: aprobada sin evidencia" % x["id"])
        if not str(x.get("aprobado_por") or "").strip():
            malos.append("%s: aprobada sin la firma de un responsable (aprobado_por)" % x["id"])
        if (hoy - datetime.date.fromisoformat(x["revisado"])).days > REVISION_DIAS:
            malos.append("%s: la revisión tiene más de un año" % x["id"])
    if not any(x.get("id") == "et-open" and x.get("estado") == "aprobado" for x in fuentes):
        malos.append("et-open: sin aprobar no hay reglas de Suricata")
    return malos


def tabla(fuentes):
    lim = lambda t: str(t).replace("|", "\\|")
    filas = ["| Fuente | Usos | Licencia | Uso comercial | Redistribución | Estado | Motivo | Evidencia |",
             "|---|---|---|---|---|---|---|---|"]
    orden = {e: i for i, e in enumerate(politica.ESTADOS)}
    for x in sorted(fuentes, key=lambda x: (orden.get(x["estado"], 9), x["id"])):
        ev = ", ".join("[%d](%s)" % (i, e["url"]) for i, e in enumerate(x["evidencia"], 1)) or "—"
        filas.append("| %s (`%s`) | %s | %s | %s | %s | **%s** | %s | %s |" % (
            lim(x["nombre"]), x["id"], ", ".join(x["usos"]), lim(x["licencia"]), lim(x["uso_comercial"]),
            lim(x["redistribucion"]), x["estado"], lim(x["motivo"]), ev))
    return "\n".join(filas)


def doc_con_tabla(fuentes):
    texto = DOC.read_text(encoding="utf-8")
    antes, _, resto = texto.partition(INICIO)
    _, _, despues = resto.partition(FIN)
    return antes + INICIO + "\n" + tabla(fuentes) + "\n" + FIN + despues


def problemas_copias(fuentes):
    malos = ["%s no es igual a %s" % (b.relative_to(REPO).as_posix(), a.relative_to(REPO).as_posix())
             for a, b in COPIAS if not b.is_file() or a.read_bytes() != b.read_bytes()]
    if DOC.read_text(encoding="utf-8") != doc_con_tabla(fuentes):
        malos.append("%s: la tabla no está al día" % DOC.relative_to(REPO).as_posix())
    return malos


def main(argv=None):
    orden = (argv if argv is not None else sys.argv[1:])
    if len(orden) != 1 or orden[0] not in ("sincronizar", "comprobar", "comercial"):
        print(__doc__, file=sys.stderr)
        return 2
    fuentes = cargar()
    if orden[0] == "sincronizar":
        for a, b in COPIAS:
            b.write_bytes(a.read_bytes())
        DOC.write_bytes(doc_con_tabla(fuentes).encode("utf-8"))
    malos = problemas_registro(fuentes) + problemas_copias(fuentes)
    if orden[0] == "comercial":
        malos += problemas_comercial(fuentes)
    for m in malos:
        print("FALLO " + m, file=sys.stderr)
    if not malos:
        print("OK %d fuentes" % len(fuentes))
    return 1 if malos else 0


if __name__ == "__main__":
    sys.exit(main())
