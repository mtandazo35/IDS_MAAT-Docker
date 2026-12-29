"""Ciudad, región y operador (ASN) de una IP, para la ficha del atacante.

Son las bases gratuitas de DB-IP (CC-BY-4.0, el enlace que exige va en el pie de la web), en su formato
MMDB. El panel las baja al arrancar y una vez al mes; no van en la imagen porque la de ciudades pesa
~125 MB. Se leen con mmap: no ocupan memoria del panel, solo caché de disco. Sin ellas la ficha sigue
saliendo con el país, que viene de geo_base.

La ciudad es una estimación de la empresa que publica la base: sirve para orientar, no para señalar
una dirección.
"""
import ipaddress
import mmap
import os
import shutil
import struct
import threading
import time
import urllib.request
import zlib

import nodos

URL = "https://download.db-ip.com/free/dbip-%s-lite-%s.mmdb.gz"
BASES = ("asn", "city")                 # la pequeña primero: ya da el operador mientras baja la otra
REFRESCO_S = 30 * 86400
REINTENTO_S = 6 * 3600
MAX_BYTES = 600 * 1024 * 1024           # descomprimida: más que esto no es la base que se espera
MARGEN_DISCO = 1024 * 1024 * 1024       # si el disco quedaría con menos de 1 GB libre, no se baja
TIMEOUT_S = 60
_MARCA = b"\xab\xcd\xefMaxMind.com"


class BaseInvalida(ValueError):
    """El fichero no es una base MMDB que se pueda usar."""


class Lector:
    """Lector de MMDB (formato 2.0) con lo que usan estas bases."""

    def __init__(self, ruta):
        with open(ruta, "rb") as f:
            try:
                self.m = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
            except ValueError as e:
                raise BaseInvalida("fichero vacío") from e
        try:
            i = self.m.rfind(_MARCA)
            if i < 0:
                raise BaseInvalida("sin cabecera MMDB")
            self.datos = i + len(_MARCA)
            meta = self._valor(self.datos)[0]
            self.nodos = int(meta["node_count"])
            self.bits = int(meta["record_size"])
            self.v6 = int(meta["ip_version"]) == 6
            self.fecha = int(meta.get("build_epoch") or 0)
            if self.bits not in (24, 28, 32) or self.nodos < 1:
                raise BaseInvalida("tamaño de registro no admitido")
            self.ancho = self.bits // 4
            self.datos = self.nodos * self.ancho + 16
            if self.datos >= i:
                raise BaseInvalida("base cortada")
        except BaseInvalida:
            self.m.close()
            raise
        except (KeyError, IndexError, TypeError, ValueError, struct.error, RecursionError) as e:
            self.m.close()
            raise BaseInvalida("cabecera ilegible") from e

    def cerrar(self):
        self.m.close()

    def _registro(self, nodo, lado):
        p = nodo * self.ancho
        b = self.m[p:p + self.ancho]
        if self.bits == 24:
            return int.from_bytes(b[lado * 3:lado * 3 + 3], "big")
        if self.bits == 28:
            if lado:
                return ((b[3] & 0x0F) << 24) | int.from_bytes(b[4:7], "big")
            return ((b[3] & 0xF0) << 20) | int.from_bytes(b[0:3], "big")
        return int.from_bytes(b[lado * 4:lado * 4 + 4], "big")

    def buscar(self, ip):
        """Los datos de esa IP, o None si la base no la tiene."""
        a = ipaddress.ip_address(ip)
        if a.version == 6 and not self.v6:
            return None
        largo = 128 if self.v6 else 32       # en una base IPv6 las IPv4 cuelgan de ::/96
        n = int(a)
        nodo = 0
        for i in range(largo - 1, -1, -1):
            if nodo >= self.nodos:
                break
            nodo = self._registro(nodo, (n >> i) & 1)
        if nodo <= self.nodos:
            return None
        return self._valor(self.datos + nodo - self.nodos - 16)[0]

    def _valor(self, p, nivel=0):
        """(valor, posición siguiente) del campo que empieza en p."""
        if nivel > 32:
            raise BaseInvalida("campos anidados sin fin")
        c = self.m[p]
        p += 1
        tipo = c >> 5
        if tipo == 1:                                             # puntero
            t = (c >> 3) & 3
            crudo = int.from_bytes(self.m[p:p + t + 1], "big")
            if t < 3:
                crudo |= (c & 7) << (8 * (t + 1))
            destino = crudo + (0, 2048, 526336, 0)[t]
            return self._valor(self.datos + destino, nivel + 1)[0], p + t + 1
        if tipo == 0:
            tipo = 7 + self.m[p]
            p += 1
        n = c & 31
        if n > 28:
            extra = n - 28
            n = (29, 285, 65821)[extra - 1] + int.from_bytes(self.m[p:p + extra], "big")
            p += extra
        if tipo == 7:                                             # mapa
            out = {}
            for _ in range(n):
                k, p = self._valor(p, nivel + 1)
                out[k], p = self._valor(p, nivel + 1)
            return out, p
        if tipo == 11:                                            # lista
            lista = []
            for _ in range(n):
                v, p = self._valor(p, nivel + 1)
                lista.append(v)
            return lista, p
        if tipo == 14:
            return bool(n), p
        b = self.m[p:p + n]
        if len(b) != n:
            raise BaseInvalida("campo cortado")
        p += n
        if tipo == 2:
            return b.decode("utf-8", "replace"), p
        if tipo == 3:
            return struct.unpack(">d", b)[0], p
        if tipo == 15:
            return struct.unpack(">f", b)[0], p
        if tipo == 8:
            return int.from_bytes(b.rjust(4, b"\0"), "big", signed=True), p
        if tipo in (5, 6, 9, 10):
            return int.from_bytes(b, "big"), p
        return b, p


# --- las bases en uso ------------------------------------------------------------------------
_LOCK = threading.Lock()
_ABIERTAS = {}               # base -> ((mtime, tamaño), Lector)


def ruta(base):
    return os.path.join(nodos.GEO, "dbip-%s.mmdb" % base)


def _lector(base):
    """El lector de esa base, o None si no está. Se vuelve a abrir cuando cambia el fichero."""
    r = ruta(base)
    try:
        st = os.stat(r)
    except OSError:
        return None
    sello = (st.st_mtime_ns, st.st_size)
    with _LOCK:
        previo = _ABIERTAS.get(base)
        if previo and previo[0] == sello:
            return previo[1]
        try:
            lector = Lector(r)
        except (OSError, BaseInvalida):
            lector = None
        # el anterior no se cierra: otro hilo puede estar leyéndolo; se libera al soltarlo todos
        _ABIERTAS[base] = (sello, lector)
        return lector


def _nombre(d):
    n = (d or {}).get("names") if isinstance(d, dict) else None
    return str((n or {}).get("es") or (n or {}).get("en") or "") if isinstance(n, dict) else ""


def ubicar(ip):
    """{pais, region, ciudad, lat, lon, asn, red, fecha} con lo que se sepa de esa IP pública; lo que
    no se sabe no sale. {} si no hay bases o la IP no es pública."""
    try:
        if not ipaddress.ip_address(ip).is_global:
            return {}
    except ValueError:
        return {}
    out = {}
    for base in BASES:
        lector = _lector(base)
        if lector is None:
            continue
        try:
            d = lector.buscar(ip)
        except (BaseInvalida, IndexError, struct.error, TypeError, ValueError):
            continue
        if not isinstance(d, dict):
            continue
        if base == "asn":
            if d.get("autonomous_system_number"):
                out["asn"] = int(d["autonomous_system_number"])
            if d.get("autonomous_system_organization"):
                out["red"] = str(d["autonomous_system_organization"])[:80]
            continue
        subdiv = d.get("subdivisions") or [{}]
        for clave, v in (("pais", str((d.get("country") or {}).get("iso_code") or "")),
                         ("region", _nombre(subdiv[0])), ("ciudad", _nombre(d.get("city")))):
            if v:
                out[clave] = v[:80]
        loc = d.get("location") or {}
        if isinstance(loc.get("latitude"), (int, float)) and isinstance(loc.get("longitude"), (int, float)):
            out["lat"], out["lon"] = round(loc["latitude"], 2), round(loc["longitude"], 2)
        out["fecha"] = lector.fecha
    return out


def disponible():
    """{"asn": bool, "city": bool}: qué bases se pueden usar ya."""
    return {b: _lector(b) is not None for b in BASES}


# --- descarga ----------------------------------------------------------------------------------
def _meses(ahora):
    """Este mes y el anterior: el día 1 la base nueva puede no estar todavía."""
    t = time.gmtime(ahora)
    ant = (t.tm_year, t.tm_mon - 1) if t.tm_mon > 1 else (t.tm_year - 1, 12)
    return ["%04d-%02d" % (t.tm_year, t.tm_mon), "%04d-%02d" % ant]


def _bajar(url, destino):
    """Baja y descomprime al vuelo en `destino`, con tope de tamaño y sin llenar el disco."""
    req = urllib.request.Request(url, headers={"User-Agent": "ids-maat-report/1.0"})
    z = zlib.decompressobj(31)
    total = 0
    with urllib.request.urlopen(req, timeout=TIMEOUT_S) as r, open(destino, "wb") as f:
        while True:
            trozo = r.read(1 << 18)
            if not trozo:
                break
            datos = z.decompress(trozo)
            total += len(datos)
            if total > MAX_BYTES:
                raise BaseInvalida("demasiado grande")
            f.write(datos)
        f.write(z.flush())
    if not z.eof:
        raise BaseInvalida("descarga cortada")


def _hay_sitio():
    return shutil.disk_usage(nodos.GEO).free > MARGEN_DISCO


def renovar(ahora=None):
    """Baja las bases que falten o tengan más de REFRESCO_S. Devuelve [avisos] ([] = todo al día).
    La anterior sigue en uso hasta que la nueva está entera y se puede leer."""
    ahora = time.time() if ahora is None else ahora
    os.makedirs(nodos.GEO, exist_ok=True)
    avisos = []
    for base in BASES:
        r = ruta(base)
        try:
            if ahora - os.path.getmtime(r) < REFRESCO_S and _lector(base) is not None:
                continue
        except OSError:
            pass
        if not _hay_sitio():
            avisos.append("%s: queda poco disco" % base)
            continue
        tmp = r + ".tmp"
        error = ""
        for mes in _meses(ahora):
            try:
                _bajar(URL % (base, mes), tmp)
                Lector(tmp).cerrar()
                os.replace(tmp, r)
                error = ""
                break
            except (OSError, ValueError, zlib.error) as e:
                error = "%s: %s" % (base, e)
        if error:
            avisos.append(error)
            try:
                os.unlink(tmp)
            except OSError:
                pass
    return avisos
