"""Botón «Actualizar» del panel (docs/ACTUALIZACIONES.md §4), como el del panel original.

- `buscar()` pregunta a la API pública de GitHub (sin token) qué commits de la rama main faltan
  desde lo instalado y deja el resultado en `estado/actualizacion-busqueda.json`.
  Eso es el canal de pruebas; en los canales estable y canario (`canal` de estado.json, issue #34)
  lo que se busca es la última versión publicada y firmada, y el objetivo es su etiqueta (vX.Y.Z).
- `avance()` lee `RUN/actualizacion.json`, que escribe en el servidor ids-actualizar.sh mientras
  actualiza (y deja al acabar con el resultado).

La actualización la lanza el orquestador (orden `sistema.actualizar`): el panel no tiene permisos
para tocar el servidor. Lleva el panel y el orquestador al commit pedido; los puntos no se tocan.

Lo instalado se sabe por, en este orden: el `commit` de estado.json (lo pone ids-actualizar o
lab-actualizar en imagenes.json), la versión de la imagen del panel (`main-<sha>` o `lab-<sha>`)
o la versión de la release (`v0.1.3`, que GitHub resuelve como etiqueta).
"""

import json
import os
import re
import time
import urllib.error
import urllib.request

REPO = "mtandazo35/IDS_MAAT-Docker"
RAMA = "main"
API = "https://api.github.com/repos/" + REPO
RE_SHA = re.compile(r"\A[0-9a-f]{7,40}\Z")
RE_SHA_COMPLETO = re.compile(r"\A[0-9a-f]{40}\Z")
RE_VERSION_COMMIT = re.compile(r"\A(?:main|lab)-([0-9a-f]{7,40})\Z")
RE_VERSION_ETIQUETA = re.compile(r"\Av?([0-9]+\.[0-9]+\.[0-9]+)\Z")
RE_ETIQUETA = re.compile(r"\Av([0-9]{1,4})\.([0-9]{1,4})\.([0-9]{1,4})\Z")
CANALES_FIRMADOS = ("estable", "canario")
HISTORIAL = 15              # commits de main que salen en «Historial de cambios»
MAX_MEJORAS = 40            # novedades que se listan (el resto se cuentan)
BUSCAR_CADA_S = 1800        # búsqueda automática como mucho cada 30 min (la API da 60/h por IP)
AVANCE_COLGADO_S = 3600     # «en curso» sin moverse tanto tiempo: la actualización murió
TIMEOUT_S = 15

MAX_DETALLE = 20            # commits nuevos de los que se piden sus archivos en una búsqueda
TOPE_ARCHIVOS = 300         # GitHub corta ahí la lista de archivos: con tantos no se sabe qué falta

# Qué ruta del repo instala ids-actualizar.sh, y en qué lado. Lo que no está aquí (docs, pruebas,
# .github, install.sh, lo del host que este botón no toca) no cambia nada en el servidor.
RUTAS_FRONTEND = ("frontend/", "images/web/")
RUTAS_BACKEND = ("images/panel/", "images/dns/", "images/base.env", "images/build.sh",
                 "orquestador/", "host/systemd/", "host/logrotate/")
RUTAS_SOLO_VERSION = ("images/vpn/", "images/suricata/")   # solo llegan con las imágenes firmadas
RE_SIN_EFECTO = re.compile(r"\.md\Z|\Afrontend/(?:e2e|src/test)/|\.test\.tsx?\Z")

FICHERO_BUSQUEDA = "actualizacion-busqueda.json"
FICHERO_AVANCE = "actualizacion.json"


def canal(estado):
    """Canal del servidor. Un orquestador de antes no lo publica y sigue main: «pruebas»."""
    c = estado.get("canal") if isinstance(estado, dict) else ""
    return c if c in CANALES_FIRMADOS else "pruebas"


def objetivo_valido(texto):
    """¿Se puede pedir? Un commit o una versión publicada (el servidor decide según su canal)."""
    return bool(RE_SHA.match(texto or "") or RE_ETIQUETA.match(texto or ""))


def corto(ref):
    """Lo que se enseña: el sha corto, o la versión entera (v0.1.100 no se corta)."""
    ref = str(ref or "")
    return ref[:7] if RE_SHA.match(ref) else ref


def _numeros(etiqueta):
    m = RE_ETIQUETA.match(etiqueta if isinstance(etiqueta, str) else "")
    return tuple(int(x) for x in m.groups()) if m else None


def instalada(estado, version_imagen=""):
    """(ref, texto): `ref` es lo que se compara en GitHub (sha o etiqueta) y `texto` lo que se
    enseña. ("", texto) si no se sabe qué hay instalado."""
    estado = estado if isinstance(estado, dict) else {}
    c = estado.get("commit") or ""
    if isinstance(c, str) and RE_SHA.match(c):
        return c, c[:7]
    m = RE_VERSION_COMMIT.match(version_imagen or "")
    if m:
        return m.group(1), m.group(1)[:7]
    for v in (version_imagen, estado.get("version")):
        m = RE_VERSION_ETIQUETA.match(v if isinstance(v, str) else "")
        if m:
            return "v" + m.group(1), "v" + m.group(1)
    return "", version_imagen or ""


def area_de(archivos, firmado=False):
    """"Backend", "Frontend", "Backend y frontend", "" (nada de eso se instala) o None si no se sabe
    (GitHub no dio la lista, o la cortó). `firmado`: canales estable y canario."""
    if not isinstance(archivos, list) or len(archivos) >= TOPE_ARCHIVOS:
        return None
    detras = front = False
    for f in archivos:
        if not isinstance(f, dict) or not isinstance(f.get("filename"), str):
            return None
        for ruta in (f["filename"], f.get("previous_filename")):
            if not isinstance(ruta, str) or RE_SIN_EFECTO.search(ruta):
                continue
            front = front or ruta.startswith(RUTAS_FRONTEND)
            detras = detras or ruta.startswith(RUTAS_BACKEND + (RUTAS_SOLO_VERSION if firmado else ()))
    return _junta(detras, front)


def _junta(detras, front):
    if detras and front:
        return "Backend y frontend"
    return "Backend" if detras else "Frontend" if front else ""


def _novedades(out, cmp, commits, delante, pedir):
    """Rellena disponible/n/mejoras/etiquetas/area con lo que de verdad se instala entre lo instalado
    y lo último. Devuelve los sha que instalan algo (o de los que no se sabe). Los archivos de cada
    commit no cambian nunca: se guardan en out["archivos"] y no se vuelven a pedir. Ante la duda se
    avisa como antes."""
    firmado = out["canal"] in CANALES_FIRMADOS
    total = area_de(cmp.get("files"), firmado)
    if total == "":                                  # entre los dos puntos no cambia nada instalable
        return set()
    propios = [c for c in reversed(commits) if not _es_merge(c) and _asunto(c)]
    cache, sabidos, pedidos, sin_red = out["archivos"], {}, 0, False
    for c in propios:
        sha = str(c.get("sha", ""))
        area = cache.get(sha)
        if area is None and not sin_red and pedidos < MAX_DETALLE and RE_SHA.match(sha):
            pedidos += 1
            try:
                area = area_de((pedir("%s/commits/%s" % (API, sha)) or {}).get("files"), firmado)
            except Exception:  # noqa: BLE001 - límite de la API o sin red: el resto sin etiqueta
                sin_red = True
        if area is not None:
            sabidos[sha] = area
    out["archivos"] = sabidos
    utiles = [c for c in propios if sabidos.get(str(c.get("sha", ""))) != ""]
    if total is None:
        areas = [sabidos.get(str(c.get("sha", ""))) for c in utiles]
        if None not in areas and utiles:
            total = _junta(any("ackend" in a for a in areas), any("rontend" in a for a in areas))
        elif not utiles and propios and len(commits) >= delante:
            return set()
    out["disponible"] = True
    out["area"] = total or ""
    # con más commits de los que GitHub lista, o sin commits sueltos, vale la cuenta de GitHub
    out["n"] = len(utiles) + max(0, delante - len(commits)) if propios else delante
    out["mejoras"] = [_asunto(c) for c in utiles][:MAX_MEJORAS]
    out["etiquetas"] = [sabidos.get(str(c.get("sha", "")), "") for c in utiles][:MAX_MEJORAS]
    return {c.get("sha") for c in utiles}


def pedir_github(url, timeout=TIMEOUT_S):
    """JSON de la API de GitHub. Lanza las excepciones de urllib (las traduce `motivo`)."""
    req = urllib.request.Request(url, headers={"User-Agent": "ids-maat-panel",
                                               "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read(4 * 1024 * 1024).decode("utf-8"))


def motivo(e):
    """Texto corto para el administrador de un fallo al hablar con GitHub."""
    if isinstance(e, urllib.error.HTTPError):
        if e.code in (403, 429):
            return "GitHub limita las consultas sin cuenta (60 por hora): prueba dentro de un rato"
        if e.code == 404:
            return "GitHub no encuentra el repositorio o la versión (404)"
        return "GitHub contestó HTTP %d" % e.code
    if isinstance(e, urllib.error.URLError):
        return "sin conexión con GitHub (%s)" % (getattr(e, "reason", "") or e)
    if isinstance(e, ValueError):
        return "GitHub contestó algo que no se entiende"
    return str(e)[:200] or e.__class__.__name__


def _asunto(c):
    return ((c.get("commit") or {}).get("message") or "").split("\n", 1)[0].strip()[:200]


def _fecha(c):
    """La marca ISO de GitHub tal cual (en UTC, «…Z»): el panel la pasa a la hora de la empresa al
    pintarla (fecha_ec). Cortada aquí, un commit de las 22:10 del 15 en Ecuador salía del 16."""
    d = ((c.get("commit") or {}).get("committer") or {}).get("date") \
        or ((c.get("commit") or {}).get("author") or {}).get("date") or ""
    return d if isinstance(d, str) else ""


def _es_merge(c):
    return len(c.get("parents") or []) > 1 or _asunto(c).lower().startswith("merge")


def _buscar_version(out, ref, texto, pedir):
    """La última versión firmada del canal: en «estable», sin las que están a prueba (pre-release)."""
    try:
        lista = pedir("%s/releases?per_page=30" % API)
        if not isinstance(lista, list):
            raise ValueError("lista de versiones ilegible")
    except Exception as e:  # noqa: BLE001 - se enseña el motivo, no se cae la página
        out["error"] = motivo(e)
        return out
    def firmada(r):
        return {"release.json", "release.json.bundle"} <= {a.get("name") for a in r.get("assets") or []
                                                          if isinstance(a, dict)}
    vers = sorted((r for r in lista if isinstance(r, dict) and _numeros(r.get("tag_name"))
                   and r.get("draft") is False and firmada(r)
                   and (r.get("prerelease") is False or out["canal"] == "canario")),
                  key=lambda r: _numeros(r["tag_name"]), reverse=True)
    if not vers:
        out["error"] = "todavía no hay ninguna versión firmada publicada"
        return out
    ultima, puesta = vers[0]["tag_name"], _numeros(ref)

    def linea(r):
        return "Versión %s%s" % (r["tag_name"], " (a prueba)" if r.get("prerelease") else "")
    out.update(objetivo=ultima, ultimo=linea(vers[0]), fecha=str(vers[0].get("published_at") or ""))
    if puesta is None or _numeros(ultima) > puesta:
        cmp = None
        if not ref:
            out["disponible"] = True
            out["error"] = "no se sabe qué versión hay instalada: se puede actualizar igual a la última"
        else:
            try:
                cmp = pedir("%s/compare/%s...%s" % (API, ref, ultima))
                if not isinstance(cmp, dict):
                    raise ValueError("comparación ilegible")
            except Exception as e:  # noqa: BLE001
                out["error"] = "no se pudo comparar %s con %s: %s" % (texto or ref, ultima, motivo(e))
                out["disponible"] = True
        # con un commit de main instalado, solo si la versión lo lleva dentro («ahead»): nunca atrás
        if cmp is not None and (puesta is not None or cmp.get("status") == "ahead"):
            commits = [c for c in (cmp.get("commits") or []) if isinstance(c, dict)]
            delante = cmp.get("ahead_by") if isinstance(cmp.get("ahead_by"), int) else len(commits)
            _novedades(out, cmp, commits, delante, pedir)
    out["historial"] = [{"sha": r["tag_name"], "asunto": linea(r), "fecha": str(r.get("published_at") or ""),
                         "nuevo": out["disponible"] and (_numeros(r["tag_name"]) > puesta if puesta
                                                         else r is vers[0])}
                        for r in vers[:HISTORIAL]]
    return out


def buscar(estado, version_imagen="", pedir=None, ahora=None, previa=None):
    """Lo que hay nuevo en main respecto a lo instalado. Nunca lanza: un fallo vuelve en «error».

    {"v", "checked", "instalada", "ref", "disponible", "objetivo" (sha de 40 del último commit de
     main), "ultimo" (su asunto), "fecha" (ISO en UTC), "n" (commits nuevos), "mejoras" [asuntos,
     del más nuevo al más viejo], "etiquetas" [lado de cada una], "area" (lado del total), "historial"
     [{"sha", "asunto", "fecha", "nuevo"}], "archivos" {sha: lado}, "error"}

    Solo cuentan los cambios que ids-actualizar.sh instala (area_de); `previa` es la búsqueda
    anterior, de la que se aprovechan los archivos ya consultados."""
    pedir = pedir or pedir_github
    ahora = int(ahora if ahora is not None else time.time())
    ref, texto = instalada(estado, version_imagen)
    out = {"v": 1, "checked": ahora, "instalada": texto, "ref": ref, "disponible": False,
           "objetivo": "", "ultimo": "", "fecha": "", "n": 0, "mejoras": [], "historial": [],
           "error": "", "canal": canal(estado), "area": "", "etiquetas": [], "archivos": {}}
    guardados = (previa or {}).get("archivos")
    # las rutas que cuentan cambian con el canal: lo consultado en otro no vale
    if isinstance(guardados, dict) and previa.get("canal") == out["canal"]:
        out["archivos"] = {k: v for k, v in guardados.items() if isinstance(v, str)}
    if out["canal"] in CANALES_FIRMADOS:
        return _buscar_version(out, ref, texto, pedir)
    try:
        lista = pedir("%s/commits?sha=%s&per_page=%d" % (API, RAMA, HISTORIAL))
        if not isinstance(lista, list) or not lista or not RE_SHA_COMPLETO.match(str(lista[0].get("sha", ""))):
            raise ValueError("lista de commits vacía")
    except Exception as e:  # noqa: BLE001 - se enseña el motivo, no se cae la página
        out["error"] = motivo(e)
        return out
    cabeza = lista[0]["sha"]
    out.update(objetivo=cabeza, ultimo=_asunto(lista[0]), fecha=_fecha(lista[0]))
    nuevos, sin_efecto = set(), set()    # commits posteriores a lo instalado: con y sin algo que instalar
    if not ref:
        out["error"] = "no se sabe qué versión hay instalada: se puede actualizar igual a la última de main"
        out["disponible"] = True
    elif cabeza.startswith(ref) or ref == cabeza:
        pass                                                   # al día
    else:
        try:
            cmp = pedir("%s/compare/%s...%s" % (API, ref, cabeza))
            if not isinstance(cmp, dict):
                raise ValueError("comparación ilegible")
        except Exception as e:  # noqa: BLE001
            out["error"] = "no se pudo comparar %s con main: %s" % (texto or ref, motivo(e))
            out["disponible"] = True
            cmp = None
        if cmp is not None:
            base = (cmp.get("base_commit") or {}).get("sha") or ""
            if RE_SHA_COMPLETO.match(base):
                out["instalada_sha"] = base
            commits = [c for c in (cmp.get("commits") or []) if isinstance(c, dict)]
            delante = cmp.get("ahead_by") if isinstance(cmp.get("ahead_by"), int) else len(commits)
            if cmp.get("status") in ("ahead", "diverged") and delante > 0:
                nuevos = _novedades(out, cmp, commits, delante, pedir)
                sin_efecto = {c.get("sha") for c in commits} - nuevos
    out["historial"] = [{"sha": str(c.get("sha", ""))[:7], "asunto": _asunto(c), "fecha": _fecha(c),
                         "nuevo": c.get("sha") in nuevos, "sin_efecto": c.get("sha") in sin_efecto}
                        for c in lista if isinstance(c, dict) and not _es_merge(c) and _asunto(c)]
    return out


def leer_busqueda(dir_estado):
    try:
        with open(os.path.join(dir_estado, FICHERO_BUSQUEDA), encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def guardar_busqueda(dir_estado, datos):
    from idspanel import util
    os.makedirs(dir_estado, mode=0o700, exist_ok=True)
    util.escribir_json(os.path.join(dir_estado, FICHERO_BUSQUEDA), datos)


def vigente(busqueda, estado, version_imagen=""):
    """`busqueda` si se hizo con lo que hay instalado ahora (mismo `ref`); si no, {}: después de
    una actualización la guardada describe la versión de antes (instalada vieja, mejoras que ya
    están puestas)."""
    if not busqueda:
        return {}
    ref, _ = instalada(estado, version_imagen)
    mismo_canal = busqueda.get("canal", "pruebas") == canal(estado)
    return busqueda if busqueda.get("ref") == ref and mismo_canal else {}


def toca_buscar(busqueda, ahora=None):
    """¿Ha pasado BUSCAR_CADA_S desde la última búsqueda (o no hay ninguna)?"""
    ahora = ahora if ahora is not None else time.time()
    try:
        return ahora - int(busqueda.get("checked") or 0) >= BUSCAR_CADA_S
    except (TypeError, ValueError):
        return True


def avance(dir_run, ahora=None):
    """El de RUN/actualizacion.json (ver ids-actualizar.sh) o {}. Uno «en_curso» que no se mueve
    desde hace AVANCE_COLGADO_S sale como «colgada»: la unidad murió sin escribir el final."""
    try:
        with open(os.path.join(dir_run, FICHERO_AVANCE), encoding="utf-8") as f:
            d = json.load(f)
    except (OSError, ValueError):
        return {}
    if not isinstance(d, dict):
        return {}
    ahora = ahora if ahora is not None else time.time()
    try:
        ts = int(d.get("ts") or 0)
    except (TypeError, ValueError):
        ts = 0
    if d.get("estado") == "en_curso" and ahora - ts > AVANCE_COLGADO_S:
        d = dict(d, estado="colgada")
    return d


def en_curso(av):
    return bool(av) and av.get("estado") == "en_curso"
