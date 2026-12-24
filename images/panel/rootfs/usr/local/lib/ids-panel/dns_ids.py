"""Listas de dominios que alimentan la zona RPZ del DNS del IDS."""
import http.client
import json
import os
import re
import tempfile
import threading
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request

import nodos

ARCHIVO = "dns-ids.json"
URL_CONOCIDOS = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.medium-onlydomains.txt"
TOPE_PUBLICADOS = 350000   # medido (CI dns-memoria): 283.000 dominios = 339 MB en Unbound; mem_limit del dns 512m
MAX_BYTES = 40 * 1024 * 1024
REINTENTO_ERROR_S = 3600   # tras una descarga fallida se reintenta a la hora, no a las intervalo_h
NOMBRE_FEEDS = "Feeds de dominios (URLhaus, ThreatFox)"
_lock = threading.RLock()
_descargas = threading.Lock()
_etiqueta = re.compile(r"^[a-z0-9_-]{1,63}$")
_slug = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")


def ruta():
    return os.path.join(nodos.CONF, ARCHIVO)


def dominio_valido(d):
    if not isinstance(d, str) or not d or d != d.lower() or len(d) > 253 or d.endswith("."):
        return False
    partes = d.split(".")
    return len(partes) >= 2 and not partes[-1].isdigit() and all(_etiqueta.fullmatch(p) for p in partes)


def interpretar_lista(lineas):
    """Lee RPZ, hosts, adblock simple o texto plano; cuenta entradas inválidas."""
    dominios, invalidos = set(), 0
    for linea in lineas:
        linea = linea.strip()
        if not linea or linea.startswith(("#", "!", ";", "$")):
            continue
        linea = linea.split("#", 1)[0].split(";", 1)[0].strip()
        campos = linea.split()
        if not campos:
            continue
        if linea.startswith("||"):
            candidatos = [linea[2:-1]] if linea.endswith("^") else [""]
        elif len(campos) >= 3 and campos[-2].upper() == "CNAME" and campos[-1] == ".":
            candidatos = [campos[0].removeprefix("*.").removesuffix(".")]
        elif campos[0] in ("0.0.0.0", "127.0.0.1", "::", "::1"):
            candidatos = campos[1:] or [""]
        elif len(campos) == 1:
            candidatos = [campos[0].removeprefix("*.")]
        else:
            candidatos = [""]
        for candidato in candidatos:
            candidato = candidato.lower()
            if dominio_valido(candidato):
                dominios.add(candidato)
            else:
                invalidos += 1
    return dominios, invalidos


def _serie():
    return {"id": "hagezi-tif-medium", "nombre": "HaGeZi Threat Intelligence (medium)",
            "url": URL_CONOCIDOS, "activa": True, "intervalo_h": 12, "de_serie": True,
            "agregada_por": "", "agregada": None, "dominios": 0, "invalidos": 0,
            "actualizada": None, "estado": "pendiente", "error": "", "intento": None}


def _vacio():
    return {"activo": False, "dns_propio": False, "feeds_activa": True, "listas": [_serie()],
            "zona": {"dominios": 0, "generada": None, "recortada": False}}


def cargar():
    with _lock:
        return _cargar()


def _cargar():
    try:
        with open(ruta(), encoding="utf-8") as f:
            datos = json.load(f)
    except (OSError, ValueError):
        return _vacio()
    if not isinstance(datos, dict):
        return _vacio()
    st = _vacio()
    st["activo"] = datos.get("activo") is True
    st["dns_propio"] = datos.get("dns_propio", datos.get("propio")) is True
    st["feeds_activa"] = datos.get("feeds_activa", True) is True
    if isinstance(datos.get("zona"), dict):
        st["zona"].update({k: datos["zona"][k] for k in st["zona"] if k in datos["zona"]})
    if isinstance(datos.get("listas"), list):
        listas = []
        for lista in datos["listas"]:
            if not isinstance(lista, dict) or not isinstance(lista.get("id"), str) or not _slug.fullmatch(lista["id"]):
                continue
            base = _serie() if lista["id"] == "hagezi-tif-medium" else {}
            base.update(lista)
            if lista["id"] == "hagezi-tif-medium":
                base["de_serie"] = True
                base["agregada_por"] = ""
                base["agregada"] = None
            listas.append(base)
        if not any(x["id"] == "hagezi-tif-medium" for x in listas):
            listas.insert(0, _serie())
        st["listas"] = listas
    if any(k in datos for k in ("token_hash", "token_cifrado", "dominios", "propuestos", "aprobados", "rechazados", "token")):
        try:
            guardar(st)       # migración: si no se puede escribir, se sigue con lo leído
        except OSError:
            pass
    return st


def guardar(st):
    os.makedirs(nodos.CONF, mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".dns-ids-", dir=nodos.CONF)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            os.fchmod(f.fileno(), 0o600)
            json.dump(st, f, ensure_ascii=False, separators=(",", ":"))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, ruta())
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def poner_activo(valor):
    with _lock:
        st = cargar()
        st["activo"] = bool(valor)
        guardar(st)


def activo():
    return cargar()["activo"]


def poner_propio(valor):
    with _lock:
        st = cargar()
        st["dns_propio"] = bool(valor)
        guardar(st)


def _ruta_lista(identificador):
    return os.path.join(nodos.FEEDS, "src", "rpz-" + identificador + ".lst")


def agregar(nombre, url, usuario):
    if not isinstance(nombre, str) or not nombre.strip() or not isinstance(url, str):
        raise ValueError("Indica el nombre y la URL de la lista.")
    nombre, url = nombre.strip(), url.strip()
    try:
        partes = urllib.parse.urlsplit(url)
        if partes.scheme.lower() not in ("http", "https") or not partes.hostname or partes.username or partes.password:
            raise ValueError()
        partes.port
    except ValueError:
        raise ValueError("La URL debe ser HTTP o HTTPS válida.") from None
    with _lock:
        st = cargar()
        if nombre.casefold() in ("feeds de dominios de feeds y reputación", NOMBRE_FEEDS.casefold()) or any(
                x.get("nombre", "").casefold() == nombre.casefold() for x in st["listas"]):
            raise ValueError("Ya existe una lista con ese nombre.")
        normal = unicodedata.normalize("NFKD", nombre).encode("ascii", "ignore").decode().lower()
        base = re.sub(r"[^a-z0-9]+", "-", normal).strip("-")[:60].strip("-") or "lista"
        usado = {x["id"] for x in st["listas"]} | {"feeds", "actualizar"}
        ident, n = base, 2
        while ident in usado:
            ident, n = "%s-%d" % (base, n), n + 1
        lista = {"id": ident, "nombre": nombre, "url": url, "activa": True, "intervalo_h": 12,
                 "de_serie": False, "agregada_por": str(usuario or ""), "agregada": int(time.time()),
                 "dominios": 0, "invalidos": 0, "actualizada": None, "estado": "pendiente", "error": "",
                 "intento": None}
        st["listas"].append(lista)
        guardar(st)
        return _fuente_lista(lista)


def cambiar_lista(ident, activa=None, borrar=False):
    with _lock:
        st = cargar()
        if ident == "feeds":
            if borrar:
                raise ValueError("La fuente de feeds no se puede borrar.")
            st["feeds_activa"] = activa
            guardar(st)
            return NOMBRE_FEEDS
        lista = next((x for x in st["listas"] if x["id"] == ident), None)
        if lista is None:
            raise KeyError(ident)
        if borrar:
            if lista.get("de_serie"):
                raise ValueError("Una lista de serie no se puede borrar.")
            st["listas"].remove(lista)
        else:
            lista["activa"] = activa
        guardar(st)
        if borrar:
            try:
                os.unlink(_ruta_lista(ident))
            except FileNotFoundError:
                pass
        return lista["nombre"]


class _RedirHttp(urllib.request.HTTPRedirectHandler):
    """Solo sigue redirecciones a http/https (nada de ftp:, file: ni otros esquemas)."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl).scheme.lower() not in ("http", "https"):
            raise urllib.error.HTTPError(newurl, code, "Redirección a un esquema no permitido.", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _abridor():
    """Opener propio: HTTP/HTTPS y redirecciones solo a http/https (como feeds_update)."""
    return urllib.request.build_opener(_RedirHttp).open


def _toca(lista, ahora):
    """¿Toca descargar? Cada intervalo_h; si la última quedó en error, a la hora."""
    intento = lista.get("intento") or 0
    espera = max(1, lista.get("intervalo_h", 12)) * 3600
    if lista.get("estado") == "error":
        espera = min(espera, REINTENTO_ERROR_S)
    return ahora - intento >= espera


def descargar_listas(forzar=False, abrir=None):
    """Descarga sin solapar ejecuciones; conserva la copia anterior si falla."""
    _descargas.acquire()
    try:
        abrir = abrir or _abridor()
        for lista in cargar()["listas"]:
            if not lista.get("activa"):
                continue
            ahora = int(time.time())
            if not forzar and not _toca(lista, ahora):
                continue
            ident = lista["id"]
            with _lock:
                st = cargar()
                actual = next((x for x in st["listas"] if x["id"] == ident), None)
                if (actual is None or not actual.get("activa") or actual.get("url") != lista.get("url")
                        or actual.get("agregada") != lista.get("agregada")):
                    continue
                actual["intento"] = ahora
                guardar(st)
            try:
                pet = urllib.request.Request(lista["url"], headers={"User-Agent": "suricata-feeds/2.0",
                                                                  "Accept": "text/plain, application/json"})
                with abrir(pet, timeout=30) as respuesta:
                    datos = respuesta.read(MAX_BYTES + 1)
                    if len(datos) > MAX_BYTES:
                        raise ValueError("La lista supera el tamaño máximo.")
                    esperado = respuesta.headers.get("Content-Length")
                    if esperado and esperado.isdigit() and int(esperado) != len(datos):
                        raise ValueError("La descarga está incompleta.")
                dominios, invalidos = interpretar_lista(datos.decode("utf-8", "replace").splitlines())
                with _lock:
                    st = cargar()
                    actual = next((x for x in st["listas"] if x["id"] == ident), None)
                    if (actual is None or actual.get("url") != lista.get("url")
                            or actual.get("agregada") != lista.get("agregada")):
                        continue
                    destino = _ruta_lista(ident)
                    os.makedirs(os.path.dirname(destino), mode=0o700, exist_ok=True)
                    fd, tmp = tempfile.mkstemp(prefix=".rpz-", dir=os.path.dirname(destino))
                    try:
                        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
                            f.write("".join(d + "\n" for d in sorted(dominios)))
                        os.replace(tmp, destino)
                    finally:
                        if os.path.exists(tmp):
                            os.unlink(tmp)
                    actual.update(dominios=len(dominios), invalidos=invalidos, actualizada=ahora,
                                  estado="ok" if dominios else "vacia", error="")
                    guardar(st)
            except (OSError, ValueError, urllib.error.URLError, http.client.HTTPException) as ex:
                with _lock:
                    st = cargar()
                    actual = next((x for x in st["listas"] if x["id"] == ident), None)
                    if (actual is not None and actual.get("url") == lista.get("url")
                            and actual.get("agregada") == lista.get("agregada")):
                        detalle = ("Error HTTP %s al descargar la lista." % ex.code
                                   if isinstance(ex, urllib.error.HTTPError) else
                                   "No se pudo descargar o guardar la lista.")
                        actual.update(estado="error", error=detalle)
                        guardar(st)
    finally:
        _descargas.release()


def _leer(ruta_archivo, feeds=False):
    try:
        with open(ruta_archivo, encoding="utf-8") as f:
            return {d for linea in f if dominio_valido(d := linea.strip().split("\t", 1)[0].lower())}
    except OSError:
        return set()


def _fuente_lista(lista):
    campos = ("id", "nombre", "url", "activa", "dominios", "invalidos", "actualizada", "estado", "error",
              "de_serie", "agregada_por", "agregada")
    return {"tipo": "lista", **{k: lista.get(k) for k in campos}}


def fuentes(st=None):
    st = st or cargar()
    try:
        with open(os.path.join(nodos.FEEDS, "reputation.meta"), encoding="utf-8") as f:
            meta = json.load(f)
    except (OSError, ValueError):
        meta = {}
    fuente_meta = {k: v for k, v in meta.get("sources", {}).items() if k in ("urlhaus", "threatfox")}
    doms = _leer(os.path.join(nodos.FEEDS, "domains.lst"))
    estados = {x.get("estado") for x in fuente_meta.values()}
    fallidas = [k for k, v in fuente_meta.items() if v.get("estado") == "error"]
    estado = ("error" if fallidas else "sin-clave" if "sin-clave" in estados else "ok" if doms else "vacia")
    feed = {"id": "feeds", "tipo": "feeds", "nombre": NOMBRE_FEEDS,
            "detalle": "urlhaus, threatfox", "activa": st["feeds_activa"], "dominios": len(doms),
            "actualizada": meta.get("generated") or None, "estado": estado,
            "error": "Error en: " + ", ".join(fallidas) if fallidas else ""}
    return [feed] + [_fuente_lista(x) for x in st["listas"]]


def regenerar(ruta_zona=None):
    """Escribe solo si cambian los dominios. Devuelve (éxito, cambió)."""
    destino = ruta_zona or os.environ.get("IDS_DNS_ZONA", "/srv/ids/dns/ids.zone")
    with _lock:
        st = cargar()
        # primero los feeds; si hay que recortar, se recorta de las listas, nunca de los feeds
        feeds = sorted(_leer(os.path.join(nodos.FEEDS, "domains.lst"))) if st["feeds_activa"] else []
        de_listas = set()
        for lista in st["listas"]:
            if lista.get("activa"):
                de_listas.update(_leer(_ruta_lista(lista["id"])))
        de_listas.difference_update(feeds)
        extra = sorted(de_listas)
        hueco = max(0, TOPE_PUBLICADOS - len(feeds))
        recortada = len(feeds) + len(extra) > TOPE_PUBLICADOS
        ordenados = sorted(feeds[:TOPE_PUBLICADOS] + extra[:hueco])
        cuerpo = "".join(d + " CNAME .\n*." + d + " CNAME .\n" for d in ordenados)
        try:
            try:
                with open(destino, encoding="utf-8") as f:
                    anterior = f.read()
            except FileNotFoundError:
                anterior = ""
            partes = anterior.split("@ NS localhost.\n", 1)
            cambio = len(partes) != 2 or partes[1] != cuerpo
            ahora = int(time.time())
            if cambio:
                cabecera = ("$ORIGIN rpz-ids.local.\n$TTL 60\n"
                            "@ SOA localhost. root.localhost. ( %d 3600 1200 604800 60 )\n"
                            "@ NS localhost.\n" % ahora)
                fd, tmp = tempfile.mkstemp(prefix=".ids-zone-", dir=os.path.dirname(os.path.abspath(destino)))
                try:
                    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
                        f.write(cabecera + cuerpo)
                        f.flush()
                        os.fchmod(f.fileno(), 0o644)
                        os.fsync(f.fileno())
                    os.replace(tmp, destino)
                finally:
                    if os.path.exists(tmp):
                        os.unlink(tmp)
            generada = ahora if cambio else (st["zona"].get("generada") or int(os.path.getmtime(destino)))
            zona = {"dominios": len(ordenados), "generada": generada,
                    "recortada": recortada}
            if zona != st["zona"]:
                st["zona"] = zona
                guardar(st)
            return True, cambio
        except OSError:
            return False, False


def escribir_zona(ruta=None):
    return regenerar(ruta)[0]
